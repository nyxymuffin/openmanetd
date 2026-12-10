package mind_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

// nodeInfoDeps returns manager deps for a node with the node info role on,
// on the hub, whose originator table has peer as a direct neighbour.
func nodeInfoDeps(t *testing.T, self, peer mind.MAC, addr string, hub *fakeHub, clock *fakeClock) mind.Deps {
	t.Helper()

	deps := baseDeps(t, self, clock, newFakeNode())
	tr := hub.Open(self)
	deps.Listen = func(string) (mind.Transport, error) { return tr, nil }
	deps.Addrs = func(string) ([]netip.Addr, error) { return addrs(addr), nil }
	deps.Interfaces = func(string, []string) ([]mind.LocalInterface, error) {
		return []mind.LocalInterface{{Name: "bat0", MAC: self}}, nil
	}
	deps.Links = func(context.Context) (mind.LocalLinks, error) {
		return mind.LocalLinks{
			Algorithm:   mindv1.Algorithm_ALGORITHM_BATMAN_V,
			Neighbors:   []mind.LocalNeighbor{{MAC: peer, Interface: "wlh0", ThroughputKbps: 2000}},
			Originators: []mind.LocalOriginator{{Originator: peer, NextHop: peer, Interface: "wlh0"}},
		}, nil
	}

	return deps
}

// TestManager_nodeInfoEndToEnd runs two managers over an in-memory bridge:
// a watched node pulls the other's links and node info, writes its
// mesh_nodes row and lists it in the topology.
func TestManager_nodeInfoEndToEnd(t *testing.T) {
	hub := newFakeHub()
	a, b := nmac(0x0a), nmac(0x0b)
	aClock := newFakeClock()

	aDeps := nodeInfoDeps(t, a, b, "10.41.1.1", hub, aClock)
	store := newFakeNodeStore()
	aDeps.Nodes = store
	aDeps.Topology = mind.NewTopology(aClock)
	aDeps.Watch = mind.NewWatchTracker(aClock)
	aDeps.Watch.Watch()

	am, err := mind.New(true, aDeps)
	require.NoError(t, err)
	require.NotNil(t, am.Viewer())

	bm, err := mind.New(true, nodeInfoDeps(t, b, a, "10.41.1.2", hub, newFakeClock()))
	require.NoError(t, err)

	runManager(t, bm)

	// B answers LINK_REQ with its edges once its viewer has read its links.
	require.Eventually(t, func() bool {
		reply, linkErr := bm.Viewer().HandleLink(context.Background(), mind.Request{})
		link, ok := reply.Body.(*mindv1.LinkResponse)

		return linkErr == nil && ok && len(link.GetNeighbors()) == 1
	}, 5*time.Second, 10*time.Millisecond)

	runManager(t, am)

	require.Eventually(t, func() bool {
		aClock.Advance(100 * time.Millisecond) // the node pull follows the link pull 200 ms later

		p := aDeps.Topology.Peers()

		return len(p) == 1 && p[0].Link != nil && p[0].Node != nil
	}, 5*time.Second, 10*time.Millisecond)

	peer := aDeps.Topology.Peers()[0]
	assert.Equal(t, b, peer.MAC)
	assert.Equal(t, "node", peer.Node.GetHostname())
	assert.Equal(t, []byte{10, 41, 1, 2}, peer.Node.GetIpv4())
	require.Len(t, peer.Link.GetNeighbors(), 1)
	assert.Equal(t, macBytes(a), peer.Link.GetNeighbors()[0].GetMac())

	require.Eventually(t, func() bool { return len(store.Rows()) > 0 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, b, store.Rows()[0].MAC)
}

func TestManager_sweepsMeshNodes(t *testing.T) {
	clock := newFakeClock()
	deps := baseDeps(t, nmac(0x0a), clock, newFakeNode())
	store := newFakeNodeStore()
	deps.Nodes = store
	deps.NodeExpiry = 24 * time.Hour

	m, err := mind.New(true, deps)
	require.NoError(t, err)

	runManager(t, m)

	waitSweep := func() {
		t.Helper()

		select {
		case <-store.expired:
		case <-time.After(5 * time.Second): // safety net
			t.Fatal("no sweep")
		}
	}

	waitSweep()

	// The next sweep comes NodeSweep later; advance until its timer is armed.
	require.Eventually(t, func() bool {
		clock.Advance(mind.NodeSweep)

		return len(store.Expires()) >= 2
	}, 5*time.Second, 10*time.Millisecond)

	for _, d := range store.Expires() {
		assert.Equal(t, 24*time.Hour, d)
	}
}
