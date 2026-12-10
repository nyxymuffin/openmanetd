package mind_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

func newCodec(t *testing.T) *mind.BodyCodec {
	t.Helper()

	c, err := mind.NewBodyCodec()
	require.NoError(t, err)

	return c
}

func TestBodyCodec_roundTrip(t *testing.T) {
	c := newCodec(t)

	in := &mindv1.GatewayResponse{
		Hostname:      "gw-1",
		Ipv4:          []byte{10, 41, 0, 1},
		DnsServers:    [][]byte{{10, 41, 0, 1}, {1, 1, 1, 1}},
		ConfigVersion: 7,
	}

	b, err := c.Encode(mind.TypeGatewayResponse, in)
	require.NoError(t, err)

	out, err := c.Decode(mind.TypeGatewayResponse, b)
	require.NoError(t, err)
	assert.True(t, in.EqualVT(out.(*mindv1.GatewayResponse)))

	_, err = c.Encode(mind.TypeNodeResponse, in)
	require.ErrorIs(t, err, mind.ErrBodyType)

	_, err = c.Encode(mind.TypeGatewayResponse, nil)
	require.ErrorIs(t, err, mind.ErrBodyType)

	_, err = c.Decode(mind.MessageType(5), nil)
	require.ErrorIs(t, err, mind.ErrUnknownType)

	_, err = c.Decode(mind.TypeClaim, []byte{0xff})
	require.Error(t, err, "not protobuf")
}

func TestBodyCodec_everyTypeHasABody(t *testing.T) {
	for typ := range mind.MessageType(13) {
		if !typ.Known() {
			_, err := mind.NewBody(typ)
			require.ErrorIs(t, err, mind.ErrUnknownType, typ.String())

			continue
		}

		m, err := mind.NewBody(typ)
		require.NoError(t, err, typ.String())
		assert.NotNil(t, m)
	}
}

func TestBodyCodec_validation(t *testing.T) {
	c := newCodec(t)
	mac := []byte{2, 0, 0, 0, 0, 1}

	tests := []struct {
		name  string
		typ   mind.MessageType
		msg   mind.Message
		valid bool
	}{
		{"claim node max slot", mind.TypeClaim, &mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 3555, Ipv4: []byte{10, 41, 14, 254}}, true},
		{"claim node slot over", mind.TypeClaim, &mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 3556, Ipv4: []byte{10, 41, 14, 254}}, false},
		{"claim gateway max slot", mind.TypeClaim, &mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_GATEWAY, Slot: 127, Ipv4: []byte{10, 41, 0, 128}}, true},
		{"claim gateway slot over", mind.TypeClaim, &mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_GATEWAY, Slot: 128, Ipv4: []byte{10, 41, 0, 129}}, false},
		{"claim no space", mind.TypeClaim, &mindv1.Claim{Slot: 1, Ipv4: []byte{10, 41, 1, 2}}, false},
		{"claim unknown space", mind.TypeClaim, &mindv1.Claim{Space: 3, Slot: 1, Ipv4: []byte{10, 41, 1, 2}}, false},
		{"claim short ipv4", mind.TypeClaim, &mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Ipv4: []byte{10, 41, 1}}, false},
		{"claim empty ipv4", mind.TypeClaim, &mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_NODE}, false},
		{"ack ok", mind.TypeClaimAck, &mindv1.ClaimAck{Status: mindv1.ClaimStatus_CLAIM_STATUS_OK, Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 4}, true},
		{"ack ok with winner", mind.TypeClaimAck, &mindv1.ClaimAck{Status: mindv1.ClaimStatus_CLAIM_STATUS_OK, Space: mindv1.SlotSpace_SLOT_SPACE_NODE, WinnerMac: mac}, false},
		{"ack conflict with winner", mind.TypeClaimAck, &mindv1.ClaimAck{Status: mindv1.ClaimStatus_CLAIM_STATUS_CONFLICT, Space: mindv1.SlotSpace_SLOT_SPACE_NODE, WinnerMac: mac}, true},
		{"ack conflict without winner", mind.TypeClaimAck, &mindv1.ClaimAck{Status: mindv1.ClaimStatus_CLAIM_STATUS_CONFLICT, Space: mindv1.SlotSpace_SLOT_SPACE_NODE}, false},
		{"ack no status", mind.TypeClaimAck, &mindv1.ClaimAck{Space: mindv1.SlotSpace_SLOT_SPACE_NODE}, false},
		{"notice", mind.TypeClaimNotice, &mindv1.ClaimNotice{Space: mindv1.SlotSpace_SLOT_SPACE_GATEWAY, Slot: 3, WinnerMac: mac}, true},
		{"notice short winner", mind.TypeClaimNotice, &mindv1.ClaimNotice{Space: mindv1.SlotSpace_SLOT_SPACE_GATEWAY, WinnerMac: mac[:5]}, false},
		{"gw resp hostname 63", mind.TypeGatewayResponse, &mindv1.GatewayResponse{Hostname: strings.Repeat("a", 63), Ipv4: []byte{10, 41, 0, 1}}, true},
		{"gw resp hostname 64", mind.TypeGatewayResponse, &mindv1.GatewayResponse{Hostname: strings.Repeat("a", 64), Ipv4: []byte{10, 41, 0, 1}}, false},
		{"gw resp 3 dns", mind.TypeGatewayResponse, &mindv1.GatewayResponse{Ipv4: []byte{10, 41, 0, 1}, DnsServers: [][]byte{{1, 1, 1, 1}, {1, 1, 1, 1}, {1, 1, 1, 1}}}, false},
		{"gw resp bad dns", mind.TypeGatewayResponse, &mindv1.GatewayResponse{Ipv4: []byte{10, 41, 0, 1}, DnsServers: [][]byte{{1, 1, 1}}}, false},
		{"node resp minimal", mind.TypeNodeResponse, &mindv1.NodeResponse{Ipv4: []byte{10, 41, 1, 1}}, true},
		{"node resp slot over", mind.TypeNodeResponse, &mindv1.NodeResponse{Ipv4: []byte{10, 41, 1, 1}, Slot: &mindv1.Slot{Space: mindv1.SlotSpace_SLOT_SPACE_GATEWAY, Number: 128}}, false},
		{"node resp 9 interfaces", mind.TypeNodeResponse, &mindv1.NodeResponse{Ipv4: []byte{10, 41, 1, 1}, Interfaces: func() []*mindv1.Interface {
			out := make([]*mindv1.Interface, 9)
			for i := range out {
				out[i] = &mindv1.Interface{Mac: mac, Name: "wlan0"}
			}

			return out
		}()}, false},
		{"node resp latitude 91", mind.TypeNodeResponse, &mindv1.NodeResponse{Ipv4: []byte{10, 41, 1, 1}, Position: &mindv1.Position{Latitude: 91}}, false},
		{"node resp tq 256", mind.TypeNodeResponse, &mindv1.NodeResponse{Ipv4: []byte{10, 41, 1, 1}, Neighbors: []*mindv1.Neighbor{{Mac: mac, Tq: 256}}}, false},
		{"link resp blos row", mind.TypeLinkResponse, &mindv1.LinkResponse{BlosOriginators: []*mindv1.BlosOriginator{{Originator: mac, NextHop: mac, Interface: "vxlan0"}}}, true},
		{"link resp short next hop", mind.TypeLinkResponse, &mindv1.LinkResponse{BlosOriginators: []*mindv1.BlosOriginator{{Originator: mac, NextHop: mac[:2]}}}, false},
		{"empty request", mind.TypeLinkRequest, &mindv1.LinkRequest{}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := c.Encode(tc.typ, tc.msg)
			if tc.valid {
				require.NoError(t, err)

				_, err = c.Decode(tc.typ, b)
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)

			// The receive path enforces the same rules.
			raw, marshalErr := tc.msg.MarshalVT()
			require.NoError(t, marshalErr)

			_, err = c.Decode(tc.typ, raw)
			assert.Error(t, err)
		})
	}
}

func TestBodyCodec_refusesOversizedBody(t *testing.T) {
	c := newCodec(t)

	neighbors := make([]*mindv1.Neighbor, 64)
	for i := range neighbors {
		neighbors[i] = &mindv1.Neighbor{
			Mac: []byte{2, 0, 0, 0, 0, byte(i)}, Interface: strings.Repeat("w", 15),
			ThroughputKbps: 1 << 31, LastSeenMs: 1 << 31, Blos: true,
		}
	}

	_, err := c.Encode(mind.TypeNodeResponse, &mindv1.NodeResponse{Ipv4: []byte{10, 41, 1, 1}, Neighbors: neighbors})
	require.ErrorIs(t, err, mind.ErrLongFrame)
}

func TestBodyCodec_decodeReceivedPadding(t *testing.T) {
	c := newCodec(t)
	body, err := c.Encode(mind.TypeLinkResponse, &mindv1.LinkResponse{Omitted: 3})
	require.NoError(t, err)
	require.Less(t, mind.BodyOffset+len(body), mind.MinFrameLen)

	padded := append(append([]byte(nil), body...), make([]byte, mind.MinFrameLen-mind.BodyOffset-len(body))...)
	mesh := &mind.Header{Type: mind.TypeLinkResponse, Scope: mind.ScopeMesh}

	_, err = c.Decode(mind.TypeLinkResponse, padded)
	require.Error(t, err, "padding is not a valid protobuf tail")

	m, err := c.DecodeReceived(mesh, padded)
	require.NoError(t, err)
	assert.Equal(t, uint32(3), m.(*mindv1.LinkResponse).GetOmitted())

	m, err = c.DecodeReceived(mesh, body)
	require.NoError(t, err, "an unpadded body decodes as is")
	assert.Equal(t, uint32(3), m.(*mindv1.LinkResponse).GetOmitted())

	_, err = c.DecodeReceived(mesh, append(padded, 0))
	require.Error(t, err, "only a frame of exactly MinFrameLen can be padded")

	group := &mind.Header{Type: mind.TypeLinkResponse, Scope: mind.ScopeGroup}
	_, err = c.DecodeReceived(group, padded)
	require.Error(t, err, "group scope is never padded")

	// A real body ending in 0x00 in a 60-byte frame is not trimmed: the
	// whole body decodes first.
	claim := &mindv1.ClaimNotice{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, WinnerMac: []byte{2, 0, 0, 0, 0, 0}}
	cb, err := c.Encode(mind.TypeClaimNotice, claim)
	require.NoError(t, err)
	require.Equal(t, byte(0), cb[len(cb)-1])

	m, err = c.DecodeReceived(&mind.Header{Type: mind.TypeClaimNotice, Scope: mind.ScopeMesh}, cb)
	require.NoError(t, err)
	assert.Equal(t, claim.GetWinnerMac(), m.(*mindv1.ClaimNotice).GetWinnerMac())
}
