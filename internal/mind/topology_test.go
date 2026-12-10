package mind_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

func TestTopology_freshness(t *testing.T) {
	clock := newFakeClock()
	topo := mind.NewTopology(clock)

	topo.SetLink(nmac(1), &mindv1.LinkResponse{})
	topo.SetLink(nmac(2), &mindv1.LinkResponse{})
	clock.Advance(300 * time.Second)
	topo.SetNode(nmac(1), &mindv1.NodeResponse{Hostname: "b"})

	v := topo.Version()

	clock.Advance(301 * time.Second) // node 1's link and node 2 are past 600 s

	peers := topo.Peers()
	require.Len(t, peers, 1)
	assert.Equal(t, nmac(1), peers[0].MAC)
	assert.Nil(t, peers[0].Link, "the stale link edges are dropped")
	assert.NotNil(t, peers[0].Node)

	assert.False(t, topo.Prune(), "no node info went")
	assert.Greater(t, topo.Version(), v)

	clock.Advance(300 * time.Second)
	assert.True(t, topo.Prune(), "node 1's info went")
	assert.Empty(t, topo.Peers())
}

func TestTopology_peersExcludeSelf(t *testing.T) {
	topo := mind.NewTopology(newFakeClock())
	topo.SetLocal(nmac(0xa0), mind.LocalInfo{Hostname: "a"})
	topo.SetLink(nmac(0xa0), &mindv1.LinkResponse{})

	assert.Empty(t, topo.Peers())

	self, local, ok := topo.Local()
	require.True(t, ok)
	assert.Equal(t, nmac(0xa0), self)
	assert.Equal(t, "a", local.Hostname)
}

func TestRenderBatHosts(t *testing.T) {
	l := sampleLocal()
	peers := []mind.PeerInfo{
		{MAC: nmac(1), Node: &mindv1.NodeResponse{Hostname: "node-b", Interfaces: []*mindv1.Interface{
			{Mac: nmac(1).HardwareAddr(), Name: "bat0"},
			{Mac: nmac(1).HardwareAddr(), Name: "wlh0"},
			{Mac: nmac(0x11).HardwareAddr(), Name: "eth0"},
		}}},
		{MAC: nmac(2), Link: &mindv1.LinkResponse{}}, // another group: no name
		{MAC: nmac(3), Node: &mindv1.NodeResponse{Hostname: "bad name", Interfaces: []*mindv1.Interface{
			{Mac: nmac(3).HardwareAddr(), Name: "bat0"},
		}}},
		{MAC: nmac(4), Node: &mindv1.NodeResponse{Hostname: "evil\r\x1b[2J", Interfaces: []*mindv1.Interface{
			{Mac: nmac(4).HardwareAddr(), Name: "bat0"},
		}}},
		{MAC: nmac(5), Node: &mindv1.NodeResponse{Hostname: "node-e", Interfaces: []*mindv1.Interface{
			{Mac: nmac(5).HardwareAddr(), Name: "a\n# Node zz"}, // would start a fake node block
			{Mac: nmac(0x15).HardwareAddr(), Name: "wlh0"},
		}}},
	}

	got := string(mind.RenderBatHosts(nmac(0xa0), &l, peers))

	want := "# Node 02:00:00:00:01:a0\n" +
		"02:00:00:00:01:a0 node-a_bat0\n" +
		"02:00:00:00:01:a1 node-a_br-ahwlan\n" +
		"# Node 02:00:00:00:01:01\n" +
		"02:00:00:00:01:01 node-b_bat0\n" +
		"02:00:00:00:01:11 node-b_eth0\n" +
		"# Node 02:00:00:00:01:05\n" +
		"02:00:00:00:01:15 node-e_wlh0\n"
	assert.Equal(t, want, got)
}

func TestTopology_interfaceOwners(t *testing.T) {
	clock := newFakeClock()
	topo := mind.NewTopology(clock)
	topo.SetLocal(nmac(0xa0), mind.LocalInfo{})
	topo.SetNode(nmac(1), &mindv1.NodeResponse{Interfaces: []*mindv1.Interface{
		{Mac: nmac(1).HardwareAddr(), Name: "bat0"},
		{Mac: nmac(0x11).HardwareAddr(), Name: "mesh1"},
		{Mac: nmac(0x12).HardwareAddr(), Name: "vxlan0"},
	}})
	topo.SetNode(nmac(0xa0), &mindv1.NodeResponse{Interfaces: []*mindv1.Interface{
		{Mac: nmac(0xa1).HardwareAddr(), Name: "mesh1"},
	}})

	assert.Equal(t, map[mind.MAC]mind.MAC{nmac(0x11): nmac(1), nmac(0x12): nmac(1)}, topo.InterfaceOwners(),
		"secondary interfaces map to their node; its own MAC and this node's answers are left out")

	clock.Advance(mind.TopologyFreshness)
	assert.Empty(t, topo.InterfaceOwners(), "stale answers name no owners")
}
