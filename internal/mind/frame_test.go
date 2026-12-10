package mind_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

func mustMAC(t *testing.T, s string) mind.MAC {
	t.Helper()

	m, err := mind.ParseMAC(s)
	require.NoError(t, err)

	return m
}

func seqBytes(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}

	return b
}

func sampleHeader(t *testing.T) mind.Header {
	t.Helper()

	h := mind.Header{
		Dst:   mustMAC(t, "02:00:00:00:00:01"),
		Src:   mustMAC(t, "02:00:00:00:00:02"),
		Type:  mind.TypeLinkRequest,
		Scope: mind.ScopeMesh,
		Seq:   0xBEEF,
	}
	copy(h.Boot[:], seqBytes(mind.BootIDLen, 0x10))
	copy(h.Nonce[:], seqBytes(mind.NonceLen, 0x40))

	return h
}

func TestAppendHeader_layout(t *testing.T) {
	h := sampleHeader(t)
	h.Type = mind.TypeGatewayRequest
	h.Scope = mind.ScopeGroup
	h.KeyID = 0x39
	h.Group = meshgroup.GroupID{0x12, 0x34}

	b := mind.AppendHeader(nil, &h)
	require.Len(t, b, mind.BodyOffset)
	assert.Equal(t, 54, mind.BodyOffset)
	assert.Equal(t, 40, mind.HeaderLen)

	assert.Equal(t, h.Dst[:], b[0:6])
	assert.Equal(t, h.Src[:], b[6:12])
	assert.Equal(t, uint16(0x88B5), binary.BigEndian.Uint16(b[12:14]))
	assert.Equal(t, byte(1), b[14], "version")
	assert.Equal(t, byte(1), b[15], "type")
	assert.Equal(t, byte(2), b[16], "scope")
	assert.Equal(t, byte(0x39), b[17], "key ID")
	assert.Equal(t, []byte{0x12, 0x34}, b[18:20], "group ID")
	assert.Equal(t, []byte{0xBE, 0xEF}, b[20:22], "sequence, big-endian")
	assert.Equal(t, h.Boot[:], b[22:30])
	assert.Equal(t, h.Nonce[:], b[30:54])
}

func TestParseHeader_roundTrip(t *testing.T) {
	h := sampleHeader(t)
	frame := append(mind.AppendHeader(nil, &h), 0xAA, 0xBB)

	got, body, err := mind.ParseHeader(frame)
	require.NoError(t, err)
	assert.Equal(t, h, got)
	assert.Equal(t, []byte{0xAA, 0xBB}, body)
}

func TestParseHeader_drops(t *testing.T) {
	h := sampleHeader(t)
	base := mind.AppendHeader(nil, &h)

	// Each case is the sample mesh LINK_REQ header with body bytes appended
	// (or, when cut is set, the frame cut to that length) and some bytes
	// overwritten.
	tests := []struct {
		name string
		body int
		cut  int
		set  map[int]byte
		want error
	}{
		{name: "short", cut: mind.BodyOffset - 1, want: mind.ErrShortFrame},
		{name: "too long", body: mind.MaxFrameLen - mind.BodyOffset + 1, want: mind.ErrLongFrame},
		{name: "mesh body over limit", body: mind.MaxBodyLen + 1, want: mind.ErrLongFrame},
		{name: "ethertype", set: map[int]byte{12: 0x08, 13: 0x00}, want: mind.ErrEtherType},
		{name: "version 0", set: map[int]byte{14: 0}, want: mind.ErrVersion},
		{name: "version 2", set: map[int]byte{14: 2}, want: mind.ErrVersion},
		{name: "type 0", set: map[int]byte{15: 0}, want: mind.ErrUnknownType},
		{name: "reserved type 5", set: map[int]byte{15: 5}, want: mind.ErrUnknownType},
		{name: "reserved type 6", set: map[int]byte{15: 6}, want: mind.ErrUnknownType},
		{name: "type 13", set: map[int]byte{15: 13}, want: mind.ErrUnknownType},
		{name: "scope 0", set: map[int]byte{16: 0}, want: mind.ErrScope},
		{name: "scope 3", set: map[int]byte{16: 3}, want: mind.ErrScope},
		{name: "link request in group scope", body: mind.TagLen, set: map[int]byte{16: 2, 18: 1}, want: mind.ErrScope},
		{name: "mesh with key ID", set: map[int]byte{17: 1}, want: mind.ErrMeshFields},
		{name: "mesh with group ID", set: map[int]byte{19: 1}, want: mind.ErrMeshFields},
		{name: "group with group ID 0", body: mind.TagLen, set: map[int]byte{15: byte(mind.TypeGatewayRequest), 16: 2}, want: mind.ErrZeroGroup},
		{name: "group without tag", body: mind.TagLen - 1, set: map[int]byte{15: byte(mind.TypeGatewayRequest), 16: 2, 18: 1}, want: mind.ErrShortFrame},
		{name: "multicast source", set: map[int]byte{6: 0x01}, want: mind.ErrSourceMAC},
		{name: "zero source", set: map[int]byte{6: 0, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0}, want: mind.ErrSourceMAC},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			frame := append(bytes.Clone(base), make([]byte, tc.body)...)
			if tc.cut > 0 {
				frame = frame[:tc.cut]
			}

			for off, v := range tc.set {
				frame[off] = v
			}

			_, _, err := mind.ParseHeader(frame)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestParseHeader_groupScopeLimits(t *testing.T) {
	h := sampleHeader(t)
	h.Type = mind.TypeNodeResponse
	h.Scope = mind.ScopeGroup
	h.Group = meshgroup.GroupID{0, 1}

	hdr := mind.AppendHeader(nil, &h)

	_, body, err := mind.ParseHeader(append(bytes.Clone(hdr), make([]byte, mind.MaxBodyLen+mind.TagLen)...))
	require.NoError(t, err, "largest body plus tag fits")
	assert.Len(t, body, mind.MaxBodyLen+mind.TagLen)
	assert.Equal(t, mind.MaxPayloadLen, mind.HeaderLen+mind.MaxBodyLen+mind.TagLen)
	assert.Equal(t, 1344, mind.MaxBodyLen)

	_, _, err = mind.ParseHeader(append(bytes.Clone(hdr), make([]byte, mind.MaxBodyLen+mind.TagLen+1)...))
	assert.ErrorIs(t, err, mind.ErrLongFrame)
}

func TestMessageType_scopesAndReplies(t *testing.T) {
	for _, typ := range []mind.MessageType{mind.TypeGatewayRequest, mind.TypeGatewayResponse, mind.TypeNodeRequest, mind.TypeNodeResponse} {
		assert.True(t, typ.AllowsScope(mind.ScopeMesh), typ.String())
		assert.True(t, typ.AllowsScope(mind.ScopeGroup), typ.String())
	}

	for _, typ := range []mind.MessageType{mind.TypeClaim, mind.TypeClaimAck, mind.TypeGroupMismatch, mind.TypeLinkRequest, mind.TypeLinkResponse, mind.TypeClaimNotice} {
		assert.True(t, typ.AllowsScope(mind.ScopeMesh), typ.String())
		assert.False(t, typ.AllowsScope(mind.ScopeGroup), typ.String())
	}

	assert.True(t, mind.TypeGatewayRequest.IsReply(mind.TypeGatewayResponse))
	assert.True(t, mind.TypeGatewayRequest.IsReply(mind.TypeGroupMismatch))
	assert.False(t, mind.TypeGatewayRequest.IsReply(mind.TypeNodeResponse))
	assert.True(t, mind.TypeNodeRequest.IsReply(mind.TypeGroupMismatch))
	assert.True(t, mind.TypeClaim.IsReply(mind.TypeClaimAck))
	assert.False(t, mind.TypeClaim.IsReply(mind.TypeGroupMismatch))
	assert.True(t, mind.TypeLinkRequest.IsReply(mind.TypeLinkResponse))
	assert.False(t, mind.TypeClaimNotice.IsRequest(), "a notice is never answered")
	assert.False(t, mind.TypeClaimNotice.IsReply(mind.TypeClaimAck))
}

// The header bytes and the proto enums must agree, so other languages that
// read the proto see the same values on the wire.
func TestEnums_matchProto(t *testing.T) {
	types := map[mind.MessageType]mindv1.MessageType{
		mind.TypeGatewayRequest:  mindv1.MessageType_MESSAGE_TYPE_GATEWAY_REQUEST,
		mind.TypeGatewayResponse: mindv1.MessageType_MESSAGE_TYPE_GATEWAY_RESPONSE,
		mind.TypeNodeRequest:     mindv1.MessageType_MESSAGE_TYPE_NODE_REQUEST,
		mind.TypeNodeResponse:    mindv1.MessageType_MESSAGE_TYPE_NODE_RESPONSE,
		mind.TypeClaim:           mindv1.MessageType_MESSAGE_TYPE_CLAIM,
		mind.TypeClaimAck:        mindv1.MessageType_MESSAGE_TYPE_CLAIM_ACK,
		mind.TypeGroupMismatch:   mindv1.MessageType_MESSAGE_TYPE_GROUP_MISMATCH,
		mind.TypeLinkRequest:     mindv1.MessageType_MESSAGE_TYPE_LINK_REQUEST,
		mind.TypeLinkResponse:    mindv1.MessageType_MESSAGE_TYPE_LINK_RESPONSE,
		mind.TypeClaimNotice:     mindv1.MessageType_MESSAGE_TYPE_CLAIM_NOTICE,
	}
	for got, want := range types {
		assert.Equal(t, int32(want), int32(got), want.String())
		assert.True(t, got.Known())
	}

	assert.Len(t, mindv1.MessageType_name, len(types)+1, "every proto type has a header constant")
	assert.Equal(t, int32(mindv1.KeyScope_KEY_SCOPE_MESH), int32(mind.ScopeMesh))
	assert.Equal(t, int32(mindv1.KeyScope_KEY_SCOPE_GROUP), int32(mind.ScopeGroup))
	assert.Equal(t, int32(mindv1.SlotSpace_SLOT_SPACE_GATEWAY), int32(mind.SpaceGateway))
	assert.Equal(t, int32(mindv1.SlotSpace_SLOT_SPACE_NODE), int32(mind.SpaceNode))
}

func TestMAC_formats(t *testing.T) {
	m := mustMAC(t, "02:AA:bb:CC:dd:EE")
	assert.Equal(t, "02:aa:bb:cc:dd:ee", m.String())
	assert.Equal(t, "02aabbccddee", m.Hex())
	assert.False(t, m.IsMulticast())
	assert.True(t, mustMAC(t, "01:00:5e:00:00:01").IsMulticast())

	_, err := mind.ParseMAC("02:00:00:00:00:00:00:01")
	require.Error(t, err, "8-byte EUI-64 is not a MAC here")

	_, err = mind.MACFromBytes([]byte{1, 2, 3})
	require.Error(t, err)
}

func TestNewNonceAndBootID(t *testing.T) {
	n, err := mind.NewNonce(bytes.NewReader(seqBytes(mind.NonceLen, 1)))
	require.NoError(t, err)
	assert.Equal(t, seqBytes(mind.NonceLen, 1), n[:])

	_, err = mind.NewNonce(bytes.NewReader(nil))
	require.Error(t, err)

	b, err := mind.NewBootID(bytes.NewReader(seqBytes(mind.BootIDLen, 9)))
	require.NoError(t, err)
	assert.Equal(t, seqBytes(mind.BootIDLen, 9), b[:])

	_, err = mind.NewBootID(bytes.NewReader(nil))
	require.Error(t, err)
}
