// Package mind implements MIND, the pull-only, unicast replacement for ALFRED.
//
// Every exchange is one request and one reply between two nodes, carried by
// batman-adv as an ordinary unicast client frame on EtherType 0x88B5. A
// frame is the 14-byte Ethernet header, a fixed 40-byte MIND header in
// clear, then a protobuf body. Mesh-scope bodies travel as is (SAE protects
// every 802.11s hop, WireGuard every BLOS hop); group-scope bodies are
// sealed with XChaCha20-Poly1305 under the group key, with the header as
// associated data.
//
// Nothing in this package logs key material, and no error it returns
// contains key bytes.
package mind

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/openmanet/openmanetd/internal/meshgroup"
)

const (
	// EtherType is MIND's EtherType: IEEE 802 local experimental 1.
	EtherType = 0x88B5
	// Version is the only header version this package sends or accepts.
	Version = 1

	// MACLen is the length of a MAC address.
	MACLen = 6
	// EthernetHeaderLen is the destination MAC, source MAC and EtherType.
	EthernetHeaderLen = 14
	// HeaderLen is the MIND header after the Ethernet header: version,
	// type, key scope, key ID, group ID, sequence, boot ID and nonce.
	HeaderLen = 40
	// BodyOffset is where the body starts in a frame (bytes 0-53 are the
	// Ethernet and MIND headers, the group-scope associated data).
	BodyOffset = EthernetHeaderLen + HeaderLen
	// BootIDLen is the length of the boot ID.
	BootIDLen = 8
	// NonceLen is the length of the nonce: the XChaCha20-Poly1305 nonce in
	// group scope, the request ID in mesh scope.
	NonceLen = 24
	// TagLen is the Poly1305 tag that follows a group-scope body.
	TagLen = 16

	// MaxPayloadLen is the most a frame carries after the Ethernet header,
	// inside the 1,460-byte bat0 MTU.
	MaxPayloadLen = 1400
	// MaxFrameLen is the longest frame, Ethernet header included.
	MaxFrameLen = EthernetHeaderLen + MaxPayloadLen
	// MaxBodyLen is the longest plaintext body in either scope: what is
	// left of MaxPayloadLen after the header and a group-scope tag. Mesh
	// scope uses the same limit so a body fits whichever scope it is sent
	// in.
	MaxBodyLen = MaxPayloadLen - HeaderLen - TagLen
	// MinFrameLen is the Ethernet minimum frame length (FCS excluded). A
	// NIC pads a shorter frame with zero bytes up to it, and the header has
	// no body length, so a mesh-scope frame of exactly this length may
	// carry padding after its body; see BodyCodec.DecodeReceived. Group
	// scope frames are always longer (BodyOffset + TagLen = 70).
	MinFrameLen = 60

	// header field offsets, from the start of the frame.
	offEtherType = 12
	offVersion   = 14
	offType      = 15
	offScope     = 16
	offKeyID     = 17
	offGroup     = 18
	offSeq       = 20
	offBoot      = 22
	offNonce     = 30
)

// MessageType is the header's message type byte. The values are those of
// openmanet.mind.v1.MessageType.
type MessageType uint8

// Message types. 5 and 6 were the emulator's NEIGH_REQ and NEIGH_RESP and
// are never reused.
const (
	TypeGatewayRequest  MessageType = 1
	TypeGatewayResponse MessageType = 2
	TypeNodeRequest     MessageType = 3
	TypeNodeResponse    MessageType = 4
	TypeClaim           MessageType = 7
	TypeClaimAck        MessageType = 8
	TypeGroupMismatch   MessageType = 9
	TypeLinkRequest     MessageType = 10
	TypeLinkResponse    MessageType = 11
	TypeClaimNotice     MessageType = 12
)

// KeyScope is the header's key scope byte. The values are those of
// openmanet.mind.v1.KeyScope; 0 is invalid.
type KeyScope uint8

// Key scopes.
const (
	ScopeMesh  KeyScope = 1
	ScopeGroup KeyScope = 2
)

// MAC is a 6-byte MAC address. It is comparable, so it serves as a map key.
type MAC [MACLen]byte

// BootID is a random value chosen when openmanetd starts. A peer that sees
// it change knows the sender has lost its state.
type BootID [BootIDLen]byte

// Nonce is a frame's 24-byte nonce, drawn from crypto/rand for every frame
// (each retry included).
type Nonce [NonceLen]byte

// Header is a parsed MIND frame header, Ethernet header included.
type Header struct {
	Dst   MAC
	Src   MAC
	Type  MessageType
	Scope KeyScope
	// KeyID is the first byte of SHA-256 of the group key in group scope,
	// 0 in mesh scope.
	KeyID uint8
	// Group is the group's ID in group scope, 0 in mesh scope.
	Group meshgroup.GroupID
	// Seq is the sender's per-request counter; a reply repeats it.
	Seq   uint16
	Boot  BootID
	Nonce Nonce
}

var (
	// ErrShortFrame is returned for a frame shorter than the headers (plus
	// the tag in group scope).
	ErrShortFrame = errors.New("mind: frame too short")
	// ErrLongFrame is returned for a frame longer than MaxFrameLen, or a
	// body longer than MaxBodyLen.
	ErrLongFrame = errors.New("mind: frame too long")
	// ErrEtherType is returned for a frame that is not EtherType 0x88B5.
	ErrEtherType = errors.New("mind: wrong EtherType")
	// ErrVersion is returned for a header version other than 1.
	ErrVersion = errors.New("mind: unsupported version")
	// ErrUnknownType is returned for a message type this version does not
	// define, the reserved 5 and 6 included.
	ErrUnknownType = errors.New("mind: unknown message type")
	// ErrScope is returned for a key scope that is invalid or does not
	// match the message type.
	ErrScope = errors.New("mind: key scope does not match message type")
	// ErrMeshFields is returned for a mesh-scope frame whose key ID or
	// group ID is not 0.
	ErrMeshFields = errors.New("mind: mesh-scope frame with a key ID or group ID")
	// ErrZeroGroup is returned for a group-scope frame with group ID 0.
	ErrZeroGroup = errors.New("mind: group-scope frame with group ID 0")
	// ErrSourceMAC is returned for a frame whose source MAC is multicast or
	// all zero, which no node's bat0 has.
	ErrSourceMAC = errors.New("mind: invalid source MAC")
)

// ParseMAC parses a MAC in any form net.ParseMAC accepts, as long as it is
// 6 bytes.
func ParseMAC(s string) (MAC, error) {
	hw, err := net.ParseMAC(s)
	if err != nil {
		return MAC{}, fmt.Errorf("mind: parse MAC: %w", err)
	}

	return MACFromBytes(hw)
}

// MACFromBytes copies a 6-byte slice into a MAC.
func MACFromBytes(b []byte) (MAC, error) {
	if len(b) != MACLen {
		return MAC{}, fmt.Errorf("mind: MAC must be %d bytes, got %d", MACLen, len(b))
	}

	var m MAC
	copy(m[:], b)

	return m, nil
}

// String formats the MAC as lowercase, colon-separated hex.
func (m MAC) String() string { return net.HardwareAddr(m[:]).String() }

// Hex formats the MAC as 12 lowercase hex digits with no separators, the
// form the slot hash and rendezvous score hash.
func (m MAC) Hex() string { return hex.EncodeToString(m[:]) }

// HardwareAddr returns a copy of the MAC as a net.HardwareAddr.
func (m MAC) HardwareAddr() net.HardwareAddr {
	hw := make(net.HardwareAddr, MACLen)
	copy(hw, m[:])

	return hw
}

// IsZero reports whether the MAC is all zero.
func (m MAC) IsZero() bool { return m == MAC{} }

// IsMulticast reports whether the MAC has the group bit set.
func (m MAC) IsMulticast() bool { return m[0]&1 == 1 }

// NewBootID draws a boot ID from r, normally crypto/rand.Reader.
func NewBootID(r io.Reader) (BootID, error) {
	var b BootID
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return BootID{}, fmt.Errorf("mind: read boot ID: %w", err)
	}

	return b, nil
}

// NewNonce draws a nonce from r, normally crypto/rand.Reader.
func NewNonce(r io.Reader) (Nonce, error) {
	var n Nonce
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return Nonce{}, fmt.Errorf("mind: read nonce: %w", err)
	}

	return n, nil
}

// Known reports whether t is a message type this version defines.
func (t MessageType) Known() bool {
	switch t {
	case TypeGatewayRequest, TypeGatewayResponse, TypeNodeRequest, TypeNodeResponse,
		TypeClaim, TypeClaimAck, TypeGroupMismatch, TypeLinkRequest, TypeLinkResponse,
		TypeClaimNotice:
		return true
	default:
		return false
	}
}

// IsRequest reports whether t is a request a responder answers. CLAIM_NOTICE
// is not: it is never answered.
func (t MessageType) IsRequest() bool {
	switch t {
	case TypeGatewayRequest, TypeNodeRequest, TypeClaim, TypeLinkRequest:
		return true
	default:
		return false
	}
}

// IsReply reports whether reply is a valid answer to the request t.
// Gateway and node requests may also be answered with GROUP_MISMATCH.
func (t MessageType) IsReply(reply MessageType) bool {
	switch t {
	case TypeGatewayRequest:
		return reply == TypeGatewayResponse || reply == TypeGroupMismatch
	case TypeNodeRequest:
		return reply == TypeNodeResponse || reply == TypeGroupMismatch
	case TypeClaim:
		return reply == TypeClaimAck
	case TypeLinkRequest:
		return reply == TypeLinkResponse
	default:
		return false
	}
}

// AllowsScope reports whether a frame of type t may be sent in scope s.
// Gateway and node messages are group scope for a node in a group and mesh
// scope for a node with no group, so they are valid in either. Everything
// else is mesh scope only.
func (t MessageType) AllowsScope(s KeyScope) bool {
	switch t {
	case TypeGatewayRequest, TypeGatewayResponse, TypeNodeRequest, TypeNodeResponse:
		return s == ScopeMesh || s == ScopeGroup
	case TypeClaim, TypeClaimAck, TypeGroupMismatch, TypeLinkRequest, TypeLinkResponse, TypeClaimNotice:
		return s == ScopeMesh
	default:
		return false
	}
}

// String names the message type as the spec does.
func (t MessageType) String() string {
	switch t {
	case TypeGatewayRequest:
		return "GW_REQ"
	case TypeGatewayResponse:
		return "GW_RESP"
	case TypeNodeRequest:
		return "NODE_REQ"
	case TypeNodeResponse:
		return "NODE_RESP"
	case TypeClaim:
		return "CLAIM"
	case TypeClaimAck:
		return "CLAIM_ACK"
	case TypeGroupMismatch:
		return "GROUP_MISMATCH"
	case TypeLinkRequest:
		return "LINK_REQ"
	case TypeLinkResponse:
		return "LINK_RESP"
	case TypeClaimNotice:
		return "CLAIM_NOTICE"
	default:
		return "type(" + hex.EncodeToString([]byte{byte(t)}) + ")"
	}
}

// AppendHeader appends the 54-byte Ethernet and MIND headers for h to b.
// It does not check h; ParseHeader on the receiving side does.
func AppendHeader(b []byte, h *Header) []byte {
	b = append(b, h.Dst[:]...)
	b = append(b, h.Src[:]...)
	b = binary.BigEndian.AppendUint16(b, EtherType)
	b = append(b, Version, byte(h.Type), byte(h.Scope), h.KeyID)
	b = append(b, h.Group[:]...)
	b = binary.BigEndian.AppendUint16(b, h.Seq)
	b = append(b, h.Boot[:]...)

	return append(b, h.Nonce[:]...)
}

// ParseHeader parses and checks a frame's headers and returns the header
// and the rest of the frame (the plain body in mesh scope, ciphertext and
// tag in group scope). The body aliases frame.
//
// It drops (returns an error for) a frame that is shorter than the headers
// or longer than MaxFrameLen; is not EtherType 0x88B5; has a version other
// than 1; has an unknown type; has a scope that is invalid or does not
// match the type; is mesh scope with a non-zero key ID or group ID; is
// group scope with group ID 0 or no room for the tag; has a body over
// MaxBodyLen; or has a multicast or zero source MAC. The checks that need
// the node's state (destination, group and key IDs, replay) are the
// responder's.
func ParseHeader(frame []byte) (Header, []byte, error) {
	if len(frame) < BodyOffset {
		return Header{}, nil, ErrShortFrame
	}

	if len(frame) > MaxFrameLen {
		return Header{}, nil, ErrLongFrame
	}

	if binary.BigEndian.Uint16(frame[offEtherType:]) != EtherType {
		return Header{}, nil, ErrEtherType
	}

	if frame[offVersion] != Version {
		return Header{}, nil, ErrVersion
	}

	var h Header
	copy(h.Dst[:], frame[0:MACLen])
	copy(h.Src[:], frame[MACLen:2*MACLen])
	h.Type = MessageType(frame[offType])
	h.Scope = KeyScope(frame[offScope])
	h.KeyID = frame[offKeyID]
	copy(h.Group[:], frame[offGroup:offSeq])
	h.Seq = binary.BigEndian.Uint16(frame[offSeq:])
	copy(h.Boot[:], frame[offBoot:offNonce])
	copy(h.Nonce[:], frame[offNonce:BodyOffset])

	if err := checkHeader(&h); err != nil {
		return Header{}, nil, err
	}

	body := frame[BodyOffset:]
	maxBody := MaxBodyLen

	if h.Scope == ScopeGroup {
		if len(body) < TagLen {
			return Header{}, nil, ErrShortFrame
		}

		maxBody += TagLen
	}

	if len(body) > maxBody {
		return Header{}, nil, ErrLongFrame
	}

	return h, body, nil
}

func checkHeader(h *Header) error {
	if !h.Type.Known() {
		return ErrUnknownType
	}

	if !h.Type.AllowsScope(h.Scope) {
		return ErrScope
	}

	switch h.Scope {
	case ScopeMesh:
		if h.KeyID != 0 || !h.Group.IsZero() {
			return ErrMeshFields
		}
	case ScopeGroup:
		if h.Group.IsZero() {
			return ErrZeroGroup
		}
	}

	if h.Src.IsZero() || h.Src.IsMulticast() {
		return ErrSourceMAC
	}

	return nil
}
