package mind

import (
	"errors"
	"fmt"

	"buf.build/go/protovalidate"
	"google.golang.org/protobuf/proto"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
)

// Message is a MIND body: a generated openmanet.mind.v1 message with its
// vtprotobuf methods.
type Message interface {
	proto.Message
	MarshalVT() ([]byte, error)
	UnmarshalVT(b []byte) error
	SizeVT() int
}

// ErrBodyType is returned when a body's message does not belong to the
// frame's message type.
var ErrBodyType = errors.New("mind: body does not match message type")

// NewBody returns an empty body message for t.
func NewBody(t MessageType) (Message, error) {
	switch t {
	case TypeGatewayRequest:
		return &mindv1.GatewayRequest{}, nil
	case TypeGatewayResponse:
		return &mindv1.GatewayResponse{}, nil
	case TypeNodeRequest:
		return &mindv1.NodeRequest{}, nil
	case TypeNodeResponse:
		return &mindv1.NodeResponse{}, nil
	case TypeClaim:
		return &mindv1.Claim{}, nil
	case TypeClaimAck:
		return &mindv1.ClaimAck{}, nil
	case TypeGroupMismatch:
		return &mindv1.GroupMismatch{}, nil
	case TypeLinkRequest:
		return &mindv1.LinkRequest{}, nil
	case TypeLinkResponse:
		return &mindv1.LinkResponse{}, nil
	case TypeClaimNotice:
		return &mindv1.ClaimNotice{}, nil
	default:
		return nil, ErrUnknownType
	}
}

// BodyCodec marshals and unmarshals bodies, enforcing the protovalidate
// rules in mind.proto both ways. It is safe for concurrent use.
type BodyCodec struct {
	v protovalidate.Validator
}

// NewBodyCodec returns a codec with its own validator.
func NewBodyCodec() (*BodyCodec, error) {
	v, err := protovalidate.New()
	if err != nil {
		return nil, fmt.Errorf("mind: body validator: %w", err)
	}

	return &BodyCodec{v: v}, nil
}

// Decode unmarshals and validates a plaintext body of type t.
func (c *BodyCodec) Decode(t MessageType, b []byte) (Message, error) {
	m, err := NewBody(t)
	if err != nil {
		return nil, err
	}

	if err := m.UnmarshalVT(b); err != nil {
		return nil, fmt.Errorf("mind: decode %s: %w", t, err)
	}

	if err := c.v.Validate(m); err != nil {
		return nil, fmt.Errorf("mind: invalid %s: %w", t, err)
	}

	return m, nil
}

// DecodeReceived decodes the plaintext body of a received frame with
// header h: the body ParseHeader returned in mesh scope, or the one
// OpenFrame returned in group scope.
//
// A mesh-scope frame shorter than MinFrameLen (an empty-body request is 54
// bytes) arrives padded with zero bytes if any hop pads it, and the header
// carries no body length. Stripping every trailing zero would be wrong: a
// valid body can end in 0x00 (a bytes field such as an IPv4 address ending
// in .0). Instead, when a mesh-scope frame is exactly MinFrameLen long and
// fails to decode, the trailing zero bytes are dropped one at a time and
// the longest prefix that decodes wins. That prefix is the real body: the
// real body decodes, and any longer prefix is the real body followed by a
// zero byte, which protobuf reads as field number 0 and rejects. Group
// scope needs none of this, being at least 70 bytes and authenticated.
func (c *BodyCodec) DecodeReceived(h *Header, body []byte) (Message, error) {
	m, err := c.Decode(h.Type, body)
	if err == nil || h.Scope != ScopeMesh || BodyOffset+len(body) != MinFrameLen {
		return m, err
	}

	for trimmed := body; len(trimmed) > 0 && trimmed[len(trimmed)-1] == 0; {
		trimmed = trimmed[:len(trimmed)-1]

		if m, padErr := c.Decode(h.Type, trimmed); padErr == nil {
			return m, nil
		}
	}

	return nil, err
}

// Encode validates and marshals m as the body of a frame of type t. It
// refuses a body over MaxBodyLen; callers that list rows (neighbours,
// originators) trim them and count the rest before encoding.
func (c *BodyCodec) Encode(t MessageType, m Message) ([]byte, error) {
	want, err := NewBody(t)
	if err != nil {
		return nil, err
	}

	if m == nil || m.ProtoReflect().Descriptor().FullName() != want.ProtoReflect().Descriptor().FullName() {
		return nil, ErrBodyType
	}

	if validErr := c.v.Validate(m); validErr != nil {
		return nil, fmt.Errorf("mind: invalid %s: %w", t, validErr)
	}

	if m.SizeVT() > MaxBodyLen {
		return nil, ErrLongFrame
	}

	b, err := m.MarshalVT()
	if err != nil {
		return nil, fmt.Errorf("mind: encode %s: %w", t, err)
	}

	return b, nil
}
