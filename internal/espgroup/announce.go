package espgroup

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Wire format of announces and requests, shared with the mesh emulator.
const (
	// Version is the announce format version: 3 adds ESN (2 was AES-256
	// without ESN, 1 AES-128). Frames of any other version are rejected.
	Version = 3
	// Port is the UDP port announces and requests are sent to.
	Port = 4244

	bodyLen = 1 + 1 + 2 + 4 + 4 + 4 + NonceLen + 8 + 8
	macLen  = 16
	// FrameLen is the size of one encoded announce or request.
	FrameLen = bodyLen + macLen
)

// Kind says whether a frame announces an SA or asks for one.
type Kind uint8

// Frame kinds.
const (
	// KindAnnounce carries an outbound SA from its sender (Src) to Dst.
	KindAnnounce Kind = 1
	// KindRequest asks Dst's SA sender for an announce: Src is the
	// requester, Nonce and Seq are zero.
	KindRequest Kind = 2
	// KindAnnounceTunnel carries a gateway tunnel SA from its sender (Src)
	// to Dst: a follower's to its group's gateway, or the gateway's back.
	// Older receivers reject it as an unknown kind.
	KindAnnounceTunnel Kind = 3
)

func (k Kind) valid() bool {
	return k == KindAnnounce || k == KindRequest || k == KindAnnounceTunnel
}

// Decode errors.
var (
	ErrFrameLength = errors.New("espgroup: frame has the wrong length")
	ErrMAC         = errors.New("espgroup: frame MAC does not verify")
	ErrVersion     = errors.New("espgroup: unsupported frame version")
	ErrKind        = errors.New("espgroup: unknown frame kind")
	ErrGroup       = errors.New("espgroup: frame is for another group")
)

// Message is one decoded announce or request.
type Message struct {
	Src netip.Addr
	Dst netip.Addr
	// Seq is the sender's current outbound sequence number (64-bit, ESN).
	Seq uint64
	// TimeMs is the sender's clock in Unix milliseconds.
	TimeMs uint64
	SPI    uint32
	Kind   Kind
	Group  GroupID
	Nonce  Nonce
}

// Encode returns m as a frame authenticated with helloKey (from HelloKey).
func Encode(helloKey []byte, m Message) ([]byte, error) {
	if len(helloKey) != HelloKeyLen {
		return nil, fmt.Errorf("espgroup: hello key must be %d bytes", HelloKeyLen)
	}

	if !m.Src.Is4() || !m.Dst.Is4() {
		return nil, ErrNotIPv4
	}

	if !m.Kind.valid() {
		return nil, ErrKind
	}

	frame := make([]byte, bodyLen, FrameLen)
	frame[0] = Version
	frame[1] = byte(m.Kind)
	copy(frame[2:4], m.Group[:])
	src, dst := m.Src.As4(), m.Dst.As4()
	copy(frame[4:8], src[:])
	copy(frame[8:12], dst[:])
	binary.BigEndian.PutUint32(frame[12:16], m.SPI)
	copy(frame[16:32], m.Nonce[:])
	binary.BigEndian.PutUint64(frame[32:40], m.Seq)
	binary.BigEndian.PutUint64(frame[40:48], m.TimeMs)

	return append(frame, tag(helloKey, frame)...), nil
}

// Decode verifies frame with helloKey and returns its message. Frames of
// another version, kind or group are rejected before the MAC is computed;
// no other field is read until the MAC holds.
func Decode(helloKey []byte, gid GroupID, frame []byte) (Message, error) {
	if len(frame) != FrameLen {
		return Message{}, ErrFrameLength
	}

	// Version, kind and group are public: rejecting on them first spares the
	// MAC computation for frames that cannot be ours.
	body := frame[:bodyLen]
	if body[0] != Version {
		return Message{}, ErrVersion
	}

	m := Message{Kind: Kind(body[1])}
	if !m.Kind.valid() {
		return Message{}, ErrKind
	}

	copy(m.Group[:], body[2:4])

	if m.Group != gid {
		return Message{}, ErrGroup
	}

	if !hmac.Equal(tag(helloKey, body), frame[bodyLen:]) {
		return Message{}, ErrMAC
	}

	m.Src = netip.AddrFrom4([4]byte(body[4:8]))
	m.Dst = netip.AddrFrom4([4]byte(body[8:12]))
	m.SPI = binary.BigEndian.Uint32(body[12:16])
	copy(m.Nonce[:], body[16:32])
	m.Seq = binary.BigEndian.Uint64(body[32:40])
	m.TimeMs = binary.BigEndian.Uint64(body[40:48])

	return m, nil
}

func tag(key, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(body) // hash.Hash.Write never returns an error

	return mac.Sum(nil)[:macLen]
}
