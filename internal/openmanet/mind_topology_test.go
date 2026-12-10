package openmanet

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/mind"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
)

func tmac(b byte) mind.MAC { return mind.MAC{2, 0, 0, 0, 0, b} }

func tbytes(b byte) []byte {
	m := tmac(b)

	return m[:]
}

func sampleTopology() *mind.Topology {
	topo := mind.NewTopology(nil)
	topo.SetLocal(tmac(0x0a), mind.LocalInfo{
		Hostname:   "self",
		IPv4:       netip.MustParseAddr("10.41.1.1"),
		Interfaces: []mind.LocalInterface{{Name: "bat0", MAC: tmac(0x0a)}},
		LocalLinks: mind.LocalLinks{
			Algorithm: mindv1.Algorithm_ALGORITHM_BATMAN_V,
			Neighbors: []mind.LocalNeighbor{{MAC: tmac(0x0b), Interface: "wlh0", ThroughputKbps: 2500}},
		},
	})

	// A node of this group: links and node info.
	topo.SetLink(tmac(0x0b), &mindv1.LinkResponse{
		Neighbors:       []*mindv1.LinkNeighbor{{Mac: tbytes(0x0a), Interface: "wlh0", ThroughputKbps: 2000}},
		BlosOriginators: []*mindv1.BlosOriginator{{Originator: tbytes(0x0e), NextHop: tbytes(0x0d), Interface: "vxlan0"}},
	})
	topo.SetNode(tmac(0x0b), &mindv1.NodeResponse{
		Hostname: "peer",
		Interfaces: []*mindv1.Interface{
			{Mac: tbytes(0x0b), Name: "bat0"},
			{Mac: tbytes(0x1b), Name: "br-ahwlan"},
		},
		Neighbors: []*mindv1.Neighbor{
			{Mac: tbytes(0x0a), Interface: "wlh0", ThroughputKbps: 2000, LastSeenMs: 30},
			{Mac: tbytes(0x0d), Interface: "vxlan0", ThroughputKbps: 900, Blos: true},
		},
	})

	// A node of another group: links only.
	topo.SetLink(tmac(0x0c), &mindv1.LinkResponse{
		Neighbors: []*mindv1.LinkNeighbor{{Mac: tbytes(0x0b), Interface: "wlh0", ThroughputKbps: 1500}},
	})

	return topo
}

func TestMindTopology_neighborsProvider(t *testing.T) {
	p := newMindTopology(sampleTopology())

	rec, ok := p.Lookup("02:00:00:00:00:0B")
	require.True(t, ok)
	assert.Equal(t, "peer", rec.Payload.GetHostname())
	assert.Equal(t, visAlgorithmV, rec.Payload.GetAlgorithm())
	require.Len(t, rec.Payload.GetNeighbors(), 2, "node info carries the detailed table")
	assert.True(t, rec.Payload.GetNeighbors()[1].GetBlos())
	require.Len(t, rec.Payload.GetOriginators(), 1, "BLOS originator rows from LINK_RESP")
	assert.Equal(t, "02:00:00:00:00:0e", rec.Payload.GetOriginators()[0].GetOrigMac())
	assert.Equal(t, "02:00:00:00:00:0d", rec.Payload.GetOriginators()[0].GetNextHopMac())
	assert.NotNil(t, rec.Payload.GetCollectedAt())

	byIface, ok := p.Lookup("02:00:00:00:00:1b")
	require.True(t, ok, "any interface MAC finds the node")
	assert.Same(t, rec, byIface)

	other, ok := p.Lookup("02:00:00:00:00:0c")
	require.True(t, ok, "nodes of other groups are kept, from their links")
	assert.Empty(t, other.Payload.GetHostname())
	require.Len(t, other.Payload.GetNeighbors(), 1)
	assert.Equal(t, int64(1500), other.Payload.GetNeighbors()[0].GetThroughputKbps())

	byName, ok := p.LookupByHostname("PEER")
	require.True(t, ok)
	assert.Same(t, rec, byName)

	_, ok = p.LookupByHostname("")
	assert.False(t, ok)

	all := p.All()
	assert.Len(t, all, 3, "self, peer and the other group's node")
	assert.Contains(t, all, "02:00:00:00:00:0a")
}

func TestMindTopology_vis(t *testing.T) {
	p := newMindTopology(sampleTopology())

	doc, err := p.GetMeshVis(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 15, doc.Algorithm)
	assert.Equal(t, batmanadv.AlgorithmBATMANV, doc.AlgorithmLabel())
	require.Len(t, doc.Vis, 3)

	byPrimary := map[string]batmanadv.VisNode{}
	for _, n := range doc.Vis {
		byPrimary[n.Primary] = n
	}

	peer := byPrimary["02:00:00:00:00:0b"]
	assert.Equal(t, []string{"02:00:00:00:00:1b"}, peer.Secondary)
	require.Len(t, peer.Neighbors, 1, "edges come from LINK_RESP")
	assert.Equal(t, "02:00:00:00:00:0a", peer.Neighbors[0].Neighbor)
	assert.InDelta(t, 2.0, batmanadv.ParseMetric(peer.Neighbors[0].Metric), 1e-9, "Mbit/s under BATMAN_V")

	self := byPrimary["02:00:00:00:00:0a"]
	require.Len(t, self.Neighbors, 1)
	assert.Equal(t, "02:00:00:00:00:0b", self.Neighbors[0].Neighbor)
}

func TestMindTopology_visUnavailableBeforeLocal(t *testing.T) {
	p := newMindTopology(mind.NewTopology(nil))

	_, err := p.GetMeshVis(context.Background())
	require.ErrorIs(t, err, batmanadv.ErrVisUnavailable)

	_, ok := p.Lookup("02:00:00:00:00:0b")
	assert.False(t, ok)
}

func TestMindTopology_rebuildsOnChange(t *testing.T) {
	topo := sampleTopology()
	p := newMindTopology(topo)

	_, ok := p.Lookup("02:00:00:00:00:0f")
	require.False(t, ok)

	topo.SetLink(tmac(0x0f), &mindv1.LinkResponse{})

	_, ok = p.Lookup("02:00:00:00:00:0f")
	assert.True(t, ok)
}

func TestVisMetric(t *testing.T) {
	assert.Equal(t, "1.500", visMetric(visAlgorithmV, 1500, 0))
	assert.Equal(t, "1.000", visMetric(visAlgorithmIV, 0, 255))
	assert.Empty(t, visMetric(visAlgorithmIV, 1500, 0), "no TQ under BATMAN_IV: no metric")
	assert.Empty(t, visMetric(0, 1500, 200))
}

func TestMindLinks(t *testing.T) {
	snap := &fakeMindBatman{
		origs: []batmanadv.Originator{
			{OrigAddress: "02:00:00:00:00:0b", BestNeigh: "02:00:00:00:00:0b", HardIfname: "wlh0", TQ: 200, Best: true},
			{OrigAddress: "02:00:00:00:00:0b", BestNeigh: "02:00:00:00:00:0c", HardIfname: "wlh0", TQ: 100},
			{OrigAddress: "02:00:00:00:00:0e", BestNeigh: "02:00:00:00:00:0b", HardIfname: "wlh0", TQ: 150, Best: true},
			// 0f is heard only on its secondary interface 1f (vxlan0): the
			// next hop is the interface MAC, not the originator.
			{OrigAddress: "02:00:00:00:00:0f", BestNeigh: "02:00:00:00:00:1f", HardIfname: "vxlan0", TQ: 180, Best: true},
			{OrigAddress: "02:00:00:00:00:0e", BestNeigh: "02:00:00:00:00:1f", HardIfname: "vxlan0", TQ: 90},
			{OrigAddress: "bogus", BestNeigh: "02:00:00:00:00:0b", Best: true},
		},
		neighbors: &batmanadv.Neighbors{
			{NeighAddress: "02:00:00:00:00:0b", HardIfname: "wlh0", LastSeenMsecs: 20},
			{NeighAddress: "02:00:00:00:00:1f", HardIfname: "vxlan0"},
			{NeighAddress: "nope"},
		},
		meshCfg: &batmanadv.MeshConfig{AlgoName: batmanadv.AlgorithmBATMANIV},
	}

	links, err := mindLinks(snap)
	require.NoError(t, err)
	assert.Equal(t, mindv1.Algorithm_ALGORITHM_BATMAN_IV, links.Algorithm)
	require.Len(t, links.Originators, 5, "every valid row, best or not")
	assert.Equal(t, mind.LocalOriginator{Originator: tmac(0x0b), NextHop: tmac(0x0b), Interface: "wlh0", Metric: 200, Best: true}, links.Originators[0])
	assert.Equal(t, mind.LocalOriginator{Originator: tmac(0x0b), NextHop: tmac(0x0c), Interface: "wlh0", Metric: 100}, links.Originators[1])
	require.Len(t, links.Neighbors, 2)
	assert.Equal(t, uint32(200), links.Neighbors[0].TQ, "TQ from the best row through the neighbour")
	assert.Equal(t, uint32(20), links.Neighbors[0].LastSeenMs)
	assert.Equal(t, uint32(180), links.Neighbors[1].TQ, "a secondary-interface neighbour gets its TQ by next hop")

	snap.meshCfg = nil
	links, err = mindLinks(snap)
	require.NoError(t, err)
	assert.Equal(t, mindv1.Algorithm_ALGORITHM_UNSPECIFIED, links.Algorithm)

	snap.neighErr = errors.New("nj failed")
	_, err = mindLinks(snap)
	require.Error(t, err)
}

func TestNewMindNodeInfo(t *testing.T) {
	topo := mind.NewTopology(nil)
	info := newMindNodeInfo(topo, nil, nil)

	assert.Same(t, topo, info.Topology)
	assert.NotNil(t, info.Watch)
	assert.Nil(t, info.Nodes, "no database: nothing written")
	assert.Nil(t, info.Position, "no gnss: no position")
}

func TestMeshProviders(t *testing.T) {
	alfred := &batmanadv.MeshNeighborsSnapshotter{}
	vis := batmanadv.BatadvVisProvider{}

	n, v := meshProviders(alfred, vis, nil)
	assert.Same(t, alfred, n)
	assert.Equal(t, vis, v)

	p := newMindTopology(mind.NewTopology(nil))
	n, v = meshProviders(alfred, vis, p)
	assert.Same(t, p, n)
	assert.Same(t, p, v)
}

func TestNewMindProviders(t *testing.T) {
	snap := handlers.NewBatctlSnapshotter(zerolog.Nop(), "bat0", 0)

	topo, p := newMindProviders(false, snap)
	assert.Nil(t, topo)
	assert.Nil(t, p)
	assert.Nil(t, snap.FetchVis)

	topo, p = newMindProviders(true, snap)
	require.NotNil(t, topo)
	require.NotNil(t, p)

	_, err := snap.FetchVis(context.Background())
	require.ErrorIs(t, err, batmanadv.ErrVisUnavailable, "vis now comes from MIND, not batadv-vis")
}

func TestMindNodeInfo_watcher(t *testing.T) {
	assert.Nil(t, mindNodeInfo{}.watcher(), "MIND off: a nil interface")
	assert.Equal(t, mindNodeInfo{}, newMindNodeInfo(nil, nil, nil))

	info := newMindNodeInfo(mind.NewTopology(nil), nil, nil)
	assert.NotNil(t, info.watcher())
}
