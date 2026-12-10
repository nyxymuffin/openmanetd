package mind_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

type viewerRig struct {
	v      *mind.Viewer
	clock  *fakeClock
	asker  *fakeInfoAsker
	links  *fakeLinks
	nodes  *fakeNodeStore
	hosts  *fakeBatHosts
	watch  *mind.WatchTracker
	topo   *mind.Topology
	holder *fakeClaimHolder
}

// newViewerRig builds a viewer for node a0 whose originator table has a
// direct neighbour 01 and a two-hop originator 04 behind it.
func newViewerRig(t *testing.T) *viewerRig {
	t.Helper()

	r := &viewerRig{
		clock:  newFakeClock(),
		asker:  newFakeInfoAsker(),
		links:  &fakeLinks{},
		nodes:  newFakeNodeStore(),
		hosts:  &fakeBatHosts{},
		holder: &fakeClaimHolder{space: mind.SpaceNode, slot: 5, held: true},
	}
	r.watch = mind.NewWatchTracker(r.clock)
	r.topo = mind.NewTopology(r.clock)
	r.links.Set(mind.LocalLinks{
		Algorithm: mindv1.Algorithm_ALGORITHM_BATMAN_V,
		Neighbors: []mind.LocalNeighbor{{MAC: nmac(1), Interface: "wlh0", ThroughputKbps: 1000}},
		Originators: []mind.LocalOriginator{
			{Originator: nmac(1), NextHop: nmac(1), Interface: "wlh0"},
			{Originator: nmac(4), NextHop: nmac(1), Interface: "wlh0"},
		},
	})

	v, err := mind.NewViewer(mind.ViewerDeps{
		Log:   zerolog.Nop(),
		Links: r.links.Links,
		Interfaces: func(string, []string) ([]mind.LocalInterface, error) {
			return []mind.LocalInterface{{Name: "bat0", MAC: nmac(0xa0)}}, nil
		},
		Hostname:      func() (string, error) { return "node-a", nil },
		Addrs:         func(string) ([]netip.Addr, error) { return addrs("10.41.1.6"), nil },
		Asker:         r.asker,
		Holder:        r.holder,
		Topology:      r.topo,
		Watch:         r.watch,
		Nodes:         r.nodes,
		WriteBatHosts: r.hosts.Write,
		Clock:         r.clock,
		Subnet:        testSubnet(t),
		Interface:     "br-ahwlan",
		BatInterface:  "bat0",
		Self:          nmac(0xa0),
	})
	require.NoError(t, err)

	r.v = v

	return r
}

// tick runs one Tick and waits for its pulls.
func (r *viewerRig) tick(t *testing.T) time.Time {
	t.Helper()

	next := r.v.Tick(context.Background())
	r.v.Wait()

	return next
}

func TestWatchTracker_linger(t *testing.T) {
	clock := newFakeClock()
	w := mind.NewWatchTracker(clock)

	assert.False(t, w.Watching())

	w.Watch()
	assert.True(t, w.Watching())

	select {
	case <-w.Wake():
	default:
		t.Fatal("watching start does not wake the viewer")
	}

	clock.Advance(299 * time.Second)
	w.Watch() // still watching: no wake
	assert.True(t, w.Watching())

	select {
	case <-w.Wake():
		t.Fatal("a repeated watch woke the viewer")
	default:
	}

	clock.Advance(mind.ViewerLinger)
	assert.False(t, w.Watching(), "300 s after the last call the node stops being a viewer")
}

func TestViewer_unwatchedPullsDirectNeighborsOnly(t *testing.T) {
	r := newViewerRig(t)

	r.tick(t)

	links, nodes := r.asker.Calls()
	assert.Empty(t, links, "nobody watches: no link pulls")
	assert.Equal(t, []mind.MAC{nmac(1)}, nodes, "the direct neighbour is pulled for its name")

	// The neighbour pull comes back every 300 s.
	r.clock.Advance(mind.NeighborPull)
	r.tick(t)

	_, nodes = r.asker.Calls()
	assert.Equal(t, []mind.MAC{nmac(1)}, nodes)
}

func TestViewer_roundSpreadAndLinger(t *testing.T) {
	r := newViewerRig(t)

	r.tick(t)
	r.asker.Calls()

	r.clock.Advance(time.Second)
	r.watch.Watch()

	step := mind.ViewerSpread / 4 // L01, N01, L04, N04

	var gotLinks, gotNodes []mind.MAC

	for i := range 4 {
		if i > 0 {
			r.clock.Advance(step)
		}

		r.tick(t)

		links, nodes := r.asker.Calls()
		require.Len(t, append(links, nodes...), 1, "one pull every %s", step)

		gotLinks = append(gotLinks, links...)
		gotNodes = append(gotNodes, nodes...)
	}

	assert.Equal(t, []mind.MAC{nmac(1), nmac(4)}, gotLinks)
	assert.Equal(t, []mind.MAC{nmac(1), nmac(4)}, gotNodes)

	// The next round starts ViewerRound after the first.
	r.clock.Advance(mind.ViewerRound - 3*step)
	r.watch.Watch()
	r.tick(t)

	links, _ := r.asker.Calls()
	assert.Equal(t, []mind.MAC{nmac(1)}, links, "the second round starts")

	// The round's remaining pulls are dropped once the linger runs out.
	r.clock.Advance(mind.ViewerLinger)
	r.tick(t)
	r.clock.Advance(mind.ViewerSpread)
	r.tick(t)

	links, nodes := r.asker.Calls()
	assert.Empty(t, links, "no viewer pulls after the linger")
	assert.Equal(t, []mind.MAC{nmac(1)}, nodes, "only the neighbour pull")
}

func TestViewer_newOriginatorsRateLimited(t *testing.T) {
	r := newViewerRig(t)
	r.watch.Watch()
	r.tick(t)

	// Let the first round finish.
	for range 4 {
		r.clock.Advance(mind.ViewerSpread / 4)
		r.tick(t)
	}

	r.asker.Calls()

	l, err := r.links.Links(context.Background())
	require.NoError(t, err)

	for i := range 3 {
		l.Originators = append(l.Originators, mind.LocalOriginator{Originator: nmac(byte(0x20 + i)), NextHop: nmac(1), Interface: "wlh0"})
	}

	r.links.Set(l)
	r.watch.Watch()
	r.clock.Advance(mind.LocalRefresh)

	next := r.tick(t)

	links, nodes := r.asker.Calls()
	assert.Equal(t, []mind.MAC{nmac(0x20)}, links, "only the first new pull goes at once")
	assert.Empty(t, nodes)
	assert.Equal(t, r.clock.Now().Add(200*time.Millisecond), next, "at most 5 pulls per second")

	total := 1
	for total < 6 {
		r.clock.Advance(200 * time.Millisecond)
		r.tick(t)

		links, nodes = r.asker.Calls()
		require.Len(t, append(links, nodes...), 1)

		total++
	}

	assert.Equal(t, 6, total, "LINK_REQ and NODE_REQ for each of 3 new nodes within %s", time.Second+200*time.Millisecond)
}

func TestViewer_groupMismatchSkipsNodePulls(t *testing.T) {
	r := newViewerRig(t)
	r.asker.SetNodeErr(nmac(4), mind.ErrGroupMismatch)
	r.watch.Watch()

	runRound := func() (links, nodes []mind.MAC) {
		r.tick(t)

		l, n := r.asker.Calls()
		links, nodes = append(links, l...), append(nodes, n...)

		for range 4 {
			r.clock.Advance(mind.ViewerSpread / 4)
			r.tick(t)

			l, n = r.asker.Calls()
			links, nodes = append(links, l...), append(nodes, n...)
		}

		return links, nodes
	}

	links, nodes := runRound()
	assert.Contains(t, nodes, nmac(4))
	assert.ElementsMatch(t, []mind.MAC{nmac(1), nmac(4)}, links)

	r.clock.Advance(mind.ViewerRound - mind.ViewerSpread)
	r.watch.Watch()

	links, nodes = runRound()
	assert.NotContains(t, nodes, nmac(4), "a not-my-group node gets no NODE_REQ")
	assert.Contains(t, links, nmac(4), "but still gets LINK_REQ")
}

func TestViewer_writesNodesTopologyAndBatHosts(t *testing.T) {
	r := newViewerRig(t)
	r.asker.SetNode(nmac(1), &mindv1.NodeResponse{
		Hostname:   "node-b",
		Ipv4:       []byte{10, 41, 1, 2},
		Slot:       &mindv1.Slot{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Number: 1},
		Position:   &mindv1.Position{Latitude: 1, Longitude: 2, Altitude: 3},
		Interfaces: []*mindv1.Interface{{Mac: nmac(1).HardwareAddr(), Name: "bat0"}},
	})

	r.tick(t)

	rows := r.nodes.Rows()
	require.Len(t, rows, 1)
	assert.Equal(t, nmac(1), rows[0].MAC)
	assert.Equal(t, "node-b", rows[0].Hostname)
	assert.Equal(t, netip.MustParseAddr("10.41.1.2"), rows[0].IPv4)
	assert.True(t, rows[0].HasDHCP)
	assert.Equal(t, 16<<8+16, rows[0].DHCPStart, "slot 1's window starts at .16.16")
	assert.Equal(t, 16, rows[0].DHCPLimit)
	require.NotNil(t, rows[0].Position)

	peers := r.topo.Peers()
	require.Len(t, peers, 1)
	assert.Equal(t, "node-b", peers[0].Node.GetHostname())

	// The first refresh wrote only this node; the next one adds the peer.
	writes := r.hosts.Writes()
	require.Len(t, writes, 1)
	assert.Equal(t, "# Node 02:00:00:00:01:a0\n02:00:00:00:01:a0 node-a_bat0\n", writes[0])

	r.clock.Advance(mind.LocalRefresh)
	r.tick(t)

	writes = r.hosts.Writes()
	require.Len(t, writes, 2)
	assert.True(t, strings.HasSuffix(writes[1], "# Node 02:00:00:00:01:01\n02:00:00:00:01:01 node-b_bat0\n"))

	// Nothing changed: no rewrite.
	r.clock.Advance(mind.LocalRefresh)
	r.tick(t)
	assert.Len(t, r.hosts.Writes(), 2)
}

func TestViewer_handlers(t *testing.T) {
	r := newViewerRig(t)

	reply, err := r.v.HandleNode(context.Background(), mind.Request{})
	require.NoError(t, err)
	assert.Nil(t, reply.Body, "no node info before the first refresh")

	reply, err = r.v.HandleLink(context.Background(), mind.Request{})
	require.NoError(t, err)

	link, ok := reply.Body.(*mindv1.LinkResponse)
	require.True(t, ok)
	assert.Equal(t, uint32(5), link.GetSlot().GetNumber(), "the yield check reads the slot from the start")
	assert.Empty(t, link.GetNeighbors())

	r.tick(t)

	reply, err = r.v.HandleLink(context.Background(), mind.Request{})
	require.NoError(t, err)

	link, ok = reply.Body.(*mindv1.LinkResponse)
	require.True(t, ok)
	assert.Len(t, link.GetNeighbors(), 1)

	reply, err = r.v.HandleNode(context.Background(), mind.Request{})
	require.NoError(t, err)

	node, ok := reply.Body.(*mindv1.NodeResponse)
	require.True(t, ok)
	assert.Equal(t, mind.TypeNodeResponse, reply.Type)
	assert.Equal(t, "node-a", node.GetHostname())
	assert.Equal(t, []byte{10, 41, 1, 6}, node.GetIpv4())
	assert.Equal(t, mindv1.SlotSpace_SLOT_SPACE_NODE, node.GetSlot().GetSpace())

	r.holder.mu.Lock()
	r.holder.held = false
	r.holder.mu.Unlock()

	reply, err = r.v.HandleNode(context.Background(), mind.Request{})
	require.NoError(t, err)

	node, ok = reply.Body.(*mindv1.NodeResponse)
	require.True(t, ok)
	assert.Nil(t, node.GetSlot())
}

func TestViewer_handleNodeWithoutAddress(t *testing.T) {
	r := newViewerRig(t)

	v, err := mind.NewViewer(mind.ViewerDeps{
		Log:        zerolog.Nop(),
		Links:      r.links.Links,
		Interfaces: func(string, []string) ([]mind.LocalInterface, error) { return nil, nil },
		Hostname:   func() (string, error) { return "node-a", nil },
		Addrs:      func(string) ([]netip.Addr, error) { return nil, nil },
		Asker:      r.asker,
		Topology:   r.topo,
		Watch:      r.watch,
		Clock:      r.clock,
		Self:       nmac(0xa0),
	})
	require.NoError(t, err)

	v.Tick(context.Background())
	v.Wait()

	reply, err := v.HandleNode(context.Background(), mind.Request{})
	require.NoError(t, err)
	assert.Nil(t, reply.Body, "no IPv4 address yet: no answer")
}
