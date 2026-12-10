package mind_test

import (
	"math"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

func nmac(b byte) mind.MAC { return mind.MAC{2, 0, 0, 0, 1, b} }

func sampleLocal() mind.LocalInfo {
	return mind.LocalInfo{
		Hostname: "node-a",
		IPv4:     netip.MustParseAddr("10.41.1.1"),
		Interfaces: []mind.LocalInterface{
			{Name: "bat0", MAC: nmac(0xa0)},
			{Name: "wlh0", MAC: nmac(0xa0)},
			{Name: "br-ahwlan", MAC: nmac(0xa1)},
		},
		LocalLinks: mind.LocalLinks{
			Algorithm: mindv1.Algorithm_ALGORITHM_BATMAN_V,
			Neighbors: []mind.LocalNeighbor{
				{MAC: nmac(1), Interface: "wlh0", ThroughputKbps: 1000, LastSeenMs: 40},
				{MAC: nmac(2), Interface: "wlh0", ThroughputKbps: 5000, LastSeenMs: 10},
				{MAC: nmac(3), Interface: mind.BLOSInterface, ThroughputKbps: 3000},
			},
			Originators: []mind.LocalOriginator{
				{Originator: nmac(1), NextHop: nmac(1), Interface: "wlh0", Best: true},
				{Originator: nmac(4), NextHop: nmac(1), Interface: "wlh0", Best: true},
				{Originator: nmac(9), NextHop: nmac(3), Interface: mind.BLOSInterface, Best: true},
				{Originator: nmac(3), NextHop: nmac(3), Interface: mind.BLOSInterface, Best: true},
				{Originator: nmac(9), NextHop: nmac(2), Interface: mind.BLOSInterface}, // not best: not a BLOS row
			},
		},
		ConfigVersion: 7,
	}
}

func TestBuildLinkResponse(t *testing.T) {
	l := sampleLocal()
	resp := mind.BuildLinkResponse(&l)

	require.Len(t, resp.GetNeighbors(), 3)
	assert.Equal(t, macBytes(nmac(2)), resp.GetNeighbors()[0].GetMac(), "best throughput first")
	assert.Equal(t, macBytes(nmac(3)), resp.GetNeighbors()[1].GetMac())
	assert.Equal(t, uint32(5000), resp.GetNeighbors()[0].GetThroughputKbps())

	require.Len(t, resp.GetBlosOriginators(), 2, "only rows over BLOS")
	assert.Equal(t, macBytes(nmac(3)), resp.GetBlosOriginators()[0].GetOriginator())
	assert.Equal(t, macBytes(nmac(3)), resp.GetBlosOriginators()[1].GetNextHop())
	assert.Equal(t, mind.BLOSInterface, resp.GetBlosOriginators()[1].GetInterface())
	assert.Zero(t, resp.GetOmitted())
	assert.Nil(t, resp.GetSlot(), "the handler adds the slot")

	codec, err := mind.NewBodyCodec()
	require.NoError(t, err)

	_, err = codec.Encode(mind.TypeLinkResponse, resp)
	require.NoError(t, err)
}

func TestBuildLinkResponse_truncates(t *testing.T) {
	l := mind.LocalInfo{}
	for i := range 100 {
		l.Neighbors = append(l.Neighbors, mind.LocalNeighbor{
			MAC: mind.MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}, Interface: "phy0-mesh0", ThroughputKbps: uint32(i + 1),
		})
		l.Originators = append(l.Originators, mind.LocalOriginator{
			Originator: mind.MAC{2, 0, 0, 1, 0, byte(i)}, NextHop: mind.MAC{2, 0, 0, 2, 0, byte(i)}, Interface: mind.BLOSInterface, Best: true,
		})
	}

	resp := mind.BuildLinkResponse(&l)

	assert.LessOrEqual(t, resp.SizeVT(), mind.MaxBodyLen-7)
	assert.Empty(t, resp.GetBlosOriginators(), "BLOS rows go first")
	assert.Equal(t, uint32(200), uint32(len(resp.GetNeighbors()))+resp.GetOmitted(), "every row is listed or counted")
	assert.Equal(t, []byte{2, 0, 0, 0, 0, 99}, resp.GetNeighbors()[0].GetMac(), "the best links stay")

	// With the largest slot added the body still encodes.
	resp.Slot = &mindv1.Slot{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Number: 3555}

	codec, err := mind.NewBodyCodec()
	require.NoError(t, err)

	_, err = codec.Encode(mind.TypeLinkResponse, resp)
	require.NoError(t, err)
}

func TestBuildNodeResponse(t *testing.T) {
	l := sampleLocal()
	l.Position = &mind.Position{Latitude: 52.2, Longitude: 21.0, Altitude: 100}

	resp := mind.BuildNodeResponse(&l)

	assert.Equal(t, "node-a", resp.GetHostname())
	assert.Equal(t, []byte{10, 41, 1, 1}, resp.GetIpv4())
	assert.Equal(t, mindv1.Algorithm_ALGORITHM_BATMAN_V, resp.GetAlgorithm())
	assert.Equal(t, uint32(7), resp.GetConfigVersion())
	require.Len(t, resp.GetInterfaces(), 3)
	assert.Equal(t, "bat0", resp.GetInterfaces()[0].GetName())
	require.NotNil(t, resp.GetPosition())
	assert.InDelta(t, 52.2, resp.GetPosition().GetLatitude(), 1e-9)
	require.Len(t, resp.GetNeighbors(), 3)
	assert.True(t, resp.GetNeighbors()[1].GetBlos(), "the vxlan0 neighbour is flagged BLOS")
	assert.Equal(t, uint32(10), resp.GetNeighbors()[0].GetLastSeenMs())

	codec, err := mind.NewBodyCodec()
	require.NoError(t, err)

	_, err = codec.Encode(mind.TypeNodeResponse, resp)
	require.NoError(t, err)
}

func TestBuildNodeResponse_noFixNoAddress(t *testing.T) {
	l := sampleLocal()
	l.IPv4 = netip.Addr{}
	l.Position = &mind.Position{Latitude: math.NaN()}
	l.Neighbors = nil

	resp := mind.BuildNodeResponse(&l)

	assert.Nil(t, resp.GetPosition(), "an invalid fix is left out")
	assert.Empty(t, resp.GetIpv4(), "the viewer's handler sends nothing then")
}

func TestBuildNodeResponse_truncates(t *testing.T) {
	l := sampleLocal()
	l.Neighbors = nil

	for i := range 80 {
		l.Neighbors = append(l.Neighbors, mind.LocalNeighbor{MAC: mind.MAC{2, 0, 0, 0, 0, byte(i)}, Interface: "phy0-mesh0", ThroughputKbps: 9000000})
	}

	resp := mind.BuildNodeResponse(&l)

	assert.LessOrEqual(t, len(resp.GetNeighbors()), 64)
	assert.Equal(t, uint32(80), uint32(len(resp.GetNeighbors()))+resp.GetNeighborsOmitted())
	assert.LessOrEqual(t, resp.SizeVT(), mind.MaxBodyLen-7)
}

func TestOrderInterfaces(t *testing.T) {
	in := []mind.LocalInterface{
		{Name: "eth0", MAC: nmac(1)}, {Name: "wlh0", MAC: nmac(2)}, {Name: "bat0", MAC: nmac(3)},
		{Name: "br-ahwlan", MAC: nmac(4)}, {Name: "e1"}, {Name: "e2"}, {Name: "e3"}, {Name: "e4"}, {Name: "e5"},
	}

	out := mind.OrderInterfaces(in, "bat0", []string{"wlh0"})

	require.Len(t, out, 8)
	assert.Equal(t, "bat0", out[0].Name)
	assert.Equal(t, "wlh0", out[1].Name)
	assert.Equal(t, "br-ahwlan", out[2].Name)
}

func macBytes(m mind.MAC) []byte { return m[:] }
