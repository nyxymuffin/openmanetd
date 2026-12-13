//go:build mindnetns && linux

// The tests in this file run MIND managers over real packet sockets on veth
// pairs joined by a Linux bridge. They need CAP_NET_ADMIN and CAP_NET_RAW
// in a network namespace of their own, which an unprivileged user gets
// from a user and network namespace:
//
//	scripts/mind-netns-test.sh (or bash scripts/mind-netns-test.sh)
//
// which builds the test binary with -tags mindnetns and runs it under
// unshare -rn. They skip when the namespace holds any link but lo and the
// kernel's fallback tunnel devices (sit0, gre0 and the like, which the
// kernel puts down and unaddressed in every new namespace), so they never
// touch a host's interfaces. The script sets MIND_NETNS=1, which turns
// every skip into a failure, so a run that tested nothing cannot pass.
//
// Everything below the packet socket is real (veths, bridge, AF_PACKET on
// EtherType 0x88B5, sealing, the responder and requester); batman-adv,
// UCI, the reboot and mesh_nodes are fakes, and each manager runs on its
// own fake clock.

package mind_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

// netnsWait bounds every wait on the managers. It is a safety net, not a
// delay: the waits poll and return as soon as the condition holds.
const netnsWait = 30 * time.Second

// netnsLab is a bridge in the test's network namespace with one veth pair
// per node: the node's end carries its bat0 MAC and its manager's socket,
// the peer end is a bridge port. A frame a manager sends to another node's
// MAC crosses the bridge to that node's veth, as a frame to a bat0 MAC
// crosses batman-adv's translation table to the target's br-ahwlan.
type netnsLab struct {
	bridge *netlink.Bridge
}

// newNetnsLab creates the bridge, or skips the test when the namespace is
// not a fresh one. Every link it makes is deleted when the test ends,
// after the managers (registered later) have stopped.
func newNetnsLab(t *testing.T, name string) *netnsLab {
	t.Helper()

	links, err := netlink.LinkList()
	require.NoError(t, err)

	for _, l := range links {
		if !freshNamespaceLink(l) {
			netnsSkip(t, "network namespace has link %s: run scripts/mind-netns-test.sh (unshare -rn)", l.Attrs().Name)
		}
	}

	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(br); err != nil {
		netnsSkip(t, "cannot create a bridge (%v): run scripts/mind-netns-test.sh (unshare -rn)", err)
	}

	t.Cleanup(func() { _ = netlink.LinkDel(br) })
	require.NoError(t, netlink.LinkSetUp(br))

	return &netnsLab{bridge: br}
}

// fallbackTunnels are the devices the kernel creates in every new network
// namespace when their tunnel module is loaded and
// net.core.fb_tunnels_only_for_init_net is 0 (the default).
var fallbackTunnels = map[string]bool{ //nolint:gochecknoglobals // fixed kernel device names
	"sit0": true, "tunl0": true, "gre0": true, "gretap0": true, "erspan0": true,
	"ip6tnl0": true, "ip6gre0": true, "ip_vti0": true, "ip6_vti0": true,
}

// freshNamespaceLink reports whether l is one a fresh namespace holds: lo,
// or a fallback tunnel device that is still down (never configured).
func freshNamespaceLink(l netlink.Link) bool {
	a := l.Attrs()
	if a.Name == "lo" {
		return true
	}

	return fallbackTunnels[a.Name] && a.Flags&net.FlagUp == 0
}

// netnsSkip skips the test, or fails it under MIND_NETNS=1 (set by
// scripts/mind-netns-test.sh), where a skip would let a run that tested
// nothing pass.
func netnsSkip(t *testing.T, format string, args ...any) {
	t.Helper()

	if os.Getenv("MIND_NETNS") == "1" {
		t.Fatalf(format, args...)
	}

	t.Skipf(format, args...)
}

// port creates the veth pair for a node: name (with the node's MAC) and
// name+"p" on the bridge, both up.
func (l *netnsLab) port(t *testing.T, name string, mac mind.MAC) {
	t.Helper()

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}
	require.NoError(t, netlink.LinkAdd(veth))
	t.Cleanup(func() { _ = netlink.LinkDel(veth) }) // deletes the peer too

	node, err := netlink.LinkByName(name)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetHardwareAddr(node, mac.HardwareAddr()))

	peer, err := netlink.LinkByName(name + "p")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetMaster(peer, l.bridge))
	require.NoError(t, netlink.LinkSetUp(peer))
	require.NoError(t, netlink.LinkSetUp(node))
}

// netnsNode is one node's manager inputs.
type netnsNode struct {
	clock *fakeClock
	node  *fakeNode
	deps  mind.Deps
	iface string
	mac   mind.MAC
}

// node adds a port and returns deps for a configured node on it with the
// given mesh address. Listen and IfIndex are left unset, so the manager
// opens the real packet socket on the veth; Rand is unset (crypto/rand),
// since nonces must not repeat across the many frames these tests send.
// Every other side effect is faked, the claims and node info roles are
// off, and the node has no group.
func (l *netnsLab) node(t *testing.T, name string, mac mind.MAC, addr string) *netnsNode {
	t.Helper()

	l.port(t, name, mac)

	clock, node := newFakeClock(), newFakeNode()

	return &netnsNode{
		clock: clock,
		node:  node,
		iface: name,
		mac:   mac,
		deps: mind.Deps{
			Log:            zerolog.Nop(),
			Self:           mac,
			Interface:      name,
			BatInterface:   "bat0",
			Subnet:         testSubnet(t),
			Clock:          clock,
			NoJitter:       true,
			GatewayMode:    gatewayMode(false),
			Gateways:       node.Gateways,
			DHCPConfigured: func() (bool, error) { return true, nil },
			Addrs:          func(string) ([]netip.Addr, error) { return addrs(addr), nil },
			Hostname:       func() (string, error) { return name, nil },
			Route:          node.Route,
			DNS:            node.DNS,
			Renumber:       &fakeRenumberer{},
			RenumberMark:   &fakeRenumberMark{},
		},
	}
}

// start builds and runs the node's manager until the test ends.
func (n *netnsNode) start(t *testing.T) *mind.Manager {
	t.Helper()

	m, err := mind.New(true, n.deps)
	require.NoError(t, err)
	runManager(t, m)

	return m
}

// groupKeys returns a keyring holding the group name's key, derived from a
// test CAK (bytes seed, seed+1, ...), as LoadKeyring builds it from the
// group store.
func groupKeys(t *testing.T, name string, seed byte) *mind.Keyring {
	t.Helper()

	gid, err := meshgroup.DeriveID(name)
	require.NoError(t, err)

	ring, err := mind.LoadKeyring(fakeGroupLoader{rec: meshgroup.Record{Name: name, CAK: seqCAK(t, seed), Enabled: true}}, time.Now())
	require.NoError(t, err)
	require.Equal(t, gid, ring.Group())

	return ring
}

// netnsMAC is a test node's bat0 MAC.
func netnsMAC(b byte) mind.MAC { return mind.MAC{2, 0, 0, 0, 0x4e, b} }

// TestNetns_gatewayLookupAcrossGroups runs two gateways and two clients in
// two groups. Each client's batman-adv prefers the other group's gateway,
// so each asks it first, gets GROUP_MISMATCH over the wire, moves on to its
// own group's gateway at once and points its default route at that
// gateway's slot address.
func TestNetns_gatewayLookupAcrossGroups(t *testing.T) {
	lab := newNetnsLab(t, "mgw")

	gwA := lab.node(t, "mgw-ga", netnsMAC(0x01), "10.41.0.1")
	gwB := lab.node(t, "mgw-gb", netnsMAC(0x02), "10.41.0.2")
	clA := lab.node(t, "mgw-ca", netnsMAC(0x0a), "10.41.1.10")
	clB := lab.node(t, "mgw-cb", netnsMAC(0x0b), "10.41.1.11")

	for _, n := range []*netnsNode{gwA, clA} {
		n.deps.Keys = groupKeys(t, "alpha", 1)
	}

	for _, n := range []*netnsNode{gwB, clB} {
		n.deps.Keys = groupKeys(t, "bravo", 101)
	}

	gwA.deps.GatewayMode = gatewayMode(true)
	gwA.deps.Claims = &fakeClaimHolder{space: mind.SpaceGateway, slot: 0, held: true}
	gwB.deps.GatewayMode = gatewayMode(true)
	gwB.deps.Claims = &fakeClaimHolder{space: mind.SpaceGateway, slot: 1, held: true}

	// Each client's gwj lists the other group's gateway as batman-adv's
	// choice.
	clA.node.SetGateways(
		mind.BatmanGateway{OrigAddress: gwB.mac.String(), Throughput: 5000, Best: true},
		mind.BatmanGateway{OrigAddress: gwA.mac.String(), Throughput: 1000},
	)
	clB.node.SetGateways(
		mind.BatmanGateway{OrigAddress: gwA.mac.String(), Throughput: 5000, Best: true},
		mind.BatmanGateway{OrigAddress: gwB.mac.String(), Throughput: 1000},
	)

	gwAm, gwBm := gwA.start(t), gwB.start(t)

	// The gateways' first ticks have run once their gates are open; a
	// client asking earlier would find its own gateway closed.
	require.Eventually(t, func() bool {
		return len(gwAm.GatewayResponder().Closed()) == 0 && len(gwBm.GatewayResponder().Closed()) == 0
	}, netnsWait, 10*time.Millisecond, "gateway gates open")

	clAm, clBm := clA.start(t), clB.start(t)

	// The clients' first rounds run once their sockets are open; no clock
	// moves, so no request can time out.
	waitRoute := func(n *netnsNode) routeCall {
		t.Helper()

		select {
		case r := <-n.node.routed:
			return r
		case <-time.After(netnsWait): // safety net
			t.Fatalf("%s: no default route", n.iface)

			return routeCall{}
		}
	}

	assert.Equal(t, routeCall{gw: "10.41.0.1", iface: clA.iface}, waitRoute(clA))
	assert.Equal(t, routeCall{gw: "10.41.0.2", iface: clB.iface}, waitRoute(clB))
	assert.Equal(t, gwA.mac, clAm.Follower().Status().Gateway)
	assert.Equal(t, gwB.mac, clBm.Follower().Status().Gateway)
	assert.Equal(t, [][]netip.Addr{addrs("10.41.0.1")}, clA.node.DNSCalls())
	assert.Equal(t, [][]netip.Addr{addrs("10.41.0.2")}, clB.node.DNSCalls())

	// Each gateway answered the other group's client with GROUP_MISMATCH
	// and its own client with its address.
	for _, gw := range []*mind.Manager{gwAm, gwBm} {
		s := gw.Responder().Stats()
		assert.Equal(t, uint64(1), s.Mismatches)
		assert.Equal(t, uint64(2), s.Answered)
		assert.Zero(t, s.OpenFailed)
	}

	assert.Empty(t, gwA.node.Routes(), "a gateway does not follow")
}

// netnsReboots counts UCIRenumber reboots.
type netnsReboots struct{ n atomic.Int32 }

func (r *netnsReboots) reboot() error {
	r.n.Add(1)

	return nil
}

// TestNetns_slotConflictLoserRenumbers runs three established nodes. A and
// B were both numbered 10.41.1.5 (node slot 4), R holds slot 19. Their
// rendezvous pair for slot 4 sees both claims; A, the lower bat0 MAC,
// wins. B yields once every rendezvous node names A and A confirms the
// slot over LINK_REQ. Being established, it then claims its first-choice
// slot twice, ConfirmDelayMin apart, and renumbers: the real UCIRenumber
// writes that slot's address and DHCP window to fake UCI trees and calls a
// fake reboot.
func TestNetns_slotConflictLoserRenumbers(t *testing.T) {
	lab := newNetnsLab(t, "mcl")

	a := lab.node(t, "mcl-a", netnsMAC(0x21), "10.41.1.5")
	b := lab.node(t, "mcl-b", netnsMAC(0x22), "10.41.1.5")
	r := lab.node(t, "mcl-r", netnsMAC(0x23), "10.41.1.20")
	nodes := []*netnsNode{a, b, r}

	type uciTrees struct {
		network, dhcp, openmanet *fakeConfigReader
		reboots                  *netnsReboots
	}

	trees := make(map[mind.MAC]uciTrees, len(nodes))

	for _, n := range nodes {
		peers := make([]mind.MAC, 0, len(nodes)-1)

		for _, o := range nodes {
			if o != n {
				peers = append(peers, o.mac)
			}
		}

		n.deps.Originators = func(context.Context) ([]mind.MAC, error) { return peers, nil }

		tr := uciTrees{
			network: newFakeConfigReader(), dhcp: newFakeConfigReader(), openmanet: newFakeConfigReader(),
			reboots: &netnsReboots{},
		}
		trees[n.mac] = tr
		n.deps.Renumber = mind.UCIRenumber{
			Network:       tr.network,
			DHCP:          tr.dhcp,
			OpenMANET:     tr.openmanet,
			ReloadNetwork: func(context.Context) error { return nil },
			Reboot:        tr.reboots.reboot,
			Log:           n.deps.Log,
			Interface:     n.iface,
			Subnet:        n.deps.Subnet,
		}
	}

	ms := make([]*mind.Manager, 0, len(nodes))
	for _, n := range nodes {
		ms = append(ms, n.start(t))
	}

	am, bm, rm := ms[0], ms[1], ms[2]

	// Drive the claim checks, the yield and the confirm delay. The
	// clocks move a little each poll so requests in flight are not timed
	// out under them.
	require.Eventually(t, func() bool {
		for _, n := range nodes {
			n.clock.Advance(250 * time.Millisecond)
		}

		return trees[b.mac].reboots.n.Load() > 0
	}, netnsWait, 10*time.Millisecond, "B renumbers")

	// B is established, so it moves to its first choice rather than slot+1.
	// The test MACs keep that clear of A's and R's slots.
	want, err := mind.FirstChoice(mind.SpaceNode, b.mac)
	require.NoError(t, err)
	require.NotContains(t, []uint32{4, 19}, want, "B's first choice must be a free slot")

	wantAddr, err := b.deps.Subnet.Address(mind.SpaceNode, want)
	require.NoError(t, err)
	wantStart, err := b.deps.Subnet.DHCPStart(mind.SpaceNode, want)
	require.NoError(t, err)

	bTrees := trees[b.mac]
	assert.Equal(t, []string{wantAddr.String()}, bTrees.network.OnDisk("network", b.iface, "ipaddr"), "B moves to its first choice")
	assert.Equal(t, []string{strconv.Itoa(wantStart)}, bTrees.dhcp.OnDisk("dhcp", b.iface, "start"))
	assert.Equal(t, []string{"1"}, bTrees.openmanet.OnDisk("openmanetd", "config", "dhcpconfigured"))
	assert.Equal(t, int32(1), bTrees.reboots.n.Load())

	held := func(m *mind.Manager, want uint32) bool {
		space, slot, ok := m.Claimant().HeldClaim()

		return ok && space == mind.SpaceNode && slot == want
	}

	assert.True(t, held(am, 4), "A keeps slot 4")
	assert.Eventually(t, func() bool { return held(rm, 19) }, netnsWait, 10*time.Millisecond, "R keeps slot 19")

	for _, n := range []*netnsNode{a, r} {
		assert.Zero(t, trees[n.mac].reboots.n.Load(), "%s does not renumber", n.iface)
		assert.Nil(t, trees[n.mac].network.OnDisk("network", n.iface, "ipaddr"))
	}

	_, bSlot, _ := bm.Claimant().HeldClaim()
	assert.Equal(t, want, bSlot, "B holds its first choice while it reboots")
}

// TestNetns_linkAndNodePulls runs a watched node V with two direct
// neighbours: P1 in V's group and P2 in another. V's viewer pulls both
// nodes' links (LINK_RESP goes to every mesh member) and P1's node info
// into mesh_nodes; P2 answers NODE_REQ with GROUP_MISMATCH, so it has a
// topology entry with its links but no mesh_nodes row.
func TestNetns_linkAndNodePulls(t *testing.T) {
	lab := newNetnsLab(t, "mni")

	v := lab.node(t, "mni-v", netnsMAC(0x31), "10.41.1.31")
	p1 := lab.node(t, "mni-p1", netnsMAC(0x32), "10.41.1.32")
	p2 := lab.node(t, "mni-p2", netnsMAC(0x33), "10.41.1.33")
	nodes := []*netnsNode{v, p1, p2}

	v.deps.Keys = groupKeys(t, "alpha", 1)
	p1.deps.Keys = groupKeys(t, "alpha", 1)
	p2.deps.Keys = groupKeys(t, "bravo", 101)

	// Every node is every other node's direct neighbour on its veth.
	for _, n := range nodes {
		links := mind.LocalLinks{Algorithm: mindv1.Algorithm_ALGORITHM_BATMAN_V}

		for _, o := range nodes {
			if o == n {
				continue
			}

			links.Neighbors = append(links.Neighbors, mind.LocalNeighbor{MAC: o.mac, Interface: n.iface, ThroughputKbps: 2000})
			links.Originators = append(links.Originators,
				mind.LocalOriginator{Originator: o.mac, NextHop: o.mac, Interface: n.iface, Metric: 2000, Best: true})
		}

		n.deps.Links = func(context.Context) (mind.LocalLinks, error) { return links, nil }
		self := n.mac
		iface := n.iface
		n.deps.Interfaces = func(string, []string) ([]mind.LocalInterface, error) {
			return []mind.LocalInterface{{Name: "bat0", MAC: self}, {Name: iface, MAC: self}}, nil
		}
	}

	store := newFakeNodeStore()
	v.deps.Nodes = store
	v.deps.Topology = mind.NewTopology(v.clock)
	v.deps.Watch = mind.NewWatchTracker(v.clock)
	v.deps.Watch.Watch()

	p1m, p2m := p1.start(t), p2.start(t)

	// The peers answer LINK_REQ with their edges once their viewers have
	// read their links.
	for _, m := range []*mind.Manager{p1m, p2m} {
		require.Eventually(t, func() bool {
			reply, err := m.Viewer().HandleLink(context.Background(), mind.Request{})
			link, ok := reply.Body.(*mindv1.LinkResponse)

			return err == nil && ok && len(link.GetNeighbors()) == 2
		}, netnsWait, 10*time.Millisecond)
	}

	v.start(t)

	peer := func(mac mind.MAC) (mind.PeerInfo, bool) {
		peers := v.deps.Topology.Peers()
		i := slices.IndexFunc(peers, func(p mind.PeerInfo) bool { return p.MAC == mac })

		if i < 0 {
			return mind.PeerInfo{}, false
		}

		return peers[i], true
	}

	require.Eventually(t, func() bool {
		v.clock.Advance(250 * time.Millisecond) // the pulls are spread over the round

		one, ok1 := peer(p1.mac)
		two, ok2 := peer(p2.mac)

		return ok1 && one.Link != nil && one.Node != nil &&
			ok2 && two.Link != nil && p2m.Responder().Stats().Mismatches > 0
	}, netnsWait, 10*time.Millisecond, "V pulls P1's links and node info and P2's links")

	one, _ := peer(p1.mac)
	assert.Equal(t, "mni-p1", one.Node.GetHostname())
	assert.Equal(t, []byte{10, 41, 1, 32}, one.Node.GetIpv4())
	assert.Len(t, one.Link.GetNeighbors(), 2)

	two, _ := peer(p2.mac)
	assert.Nil(t, two.Node, "P2 is in another group: no node info")
	assert.Len(t, two.Link.GetNeighbors(), 2, "P2's links reach every mesh member")

	require.Eventually(t, func() bool {
		return slices.ContainsFunc(store.Rows(), func(r mind.NodeRow) bool { return r.MAC == p1.mac })
	}, netnsWait, 10*time.Millisecond, "P1's mesh_nodes row")

	for _, row := range store.Rows() {
		assert.NotEqual(t, p2.mac, row.MAC, "no mesh_nodes row for another group's node")
		assert.NotEqual(t, v.mac, row.MAC, "no mesh_nodes row for the node itself")

		if row.MAC == p1.mac {
			assert.Equal(t, "mni-p1", row.Hostname)
			assert.Equal(t, netip.MustParseAddr("10.41.1.32"), row.IPv4)
		}
	}
}
