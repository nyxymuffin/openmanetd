package mind_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

const (
	gwA = "02:00:00:00:01:0a"
	gwB = "02:00:00:00:01:0b"
	gwC = "02:00:00:00:01:0c"
)

func makeGateway(mac string, throughput, tq int, best bool) mind.BatmanGateway {
	return mind.BatmanGateway{OrigAddress: mac, Throughput: throughput, TQ: tq, Best: best}
}

func gwAnswer(ip byte, dns ...[]byte) *mindv1.GatewayResponse {
	return &mindv1.GatewayResponse{Hostname: "gw", Ipv4: []byte{10, 41, 0, ip}, DnsServers: dns}
}

func TestRankGateways(t *testing.T) {
	gws := []mind.BatmanGateway{
		makeGateway("02:00:00:00:01:01", 500, 0, false),
		makeGateway("02:00:00:00:01:02", 100, 0, true), // batman-adv's choice comes first
		makeGateway("02:00:00:00:01:03", 900, 0, false),
		makeGateway("02:00:00:00:01:04", 0, 200, false), // BATMAN_IV: TQ decides
		makeGateway("02:00:00:00:01:05", 0, 250, false),
		makeGateway("02:00:00:00:01:07", 500, 0, false), // equal link: lower MAC first
		makeGateway("not-a-mac", 9999, 0, false),
		makeGateway("03:00:00:00:01:06", 9999, 0, false), // multicast
		makeGateway("02:00:00:00:01:03", 1, 0, false),    // listed twice
	}

	got := mind.RankGateways(gws)

	want := []string{
		"02:00:00:00:01:02", "02:00:00:00:01:03", "02:00:00:00:01:01", "02:00:00:00:01:07",
		"02:00:00:00:01:05", "02:00:00:00:01:04",
	}

	require.Len(t, got, len(want))

	for i, w := range want {
		assert.Equal(t, w, got[i].String(), "position %d", i)
	}
}

func TestRankGateways_leavesOutStale(t *testing.T) {
	dead := makeGateway("02:00:00:00:01:01", 900, 0, true)
	dead.LastSeen = mind.GatewayStale + time.Second
	edge := makeGateway("02:00:00:00:01:02", 100, 0, false)
	edge.LastSeen = mind.GatewayStale

	got := mind.RankGateways([]mind.BatmanGateway{dead, edge, makeGateway("02:00:00:00:01:03", 50, 0, false)})

	require.Len(t, got, 2, "a gateway unheard for more than GatewayStale is left out, even as Best")
	assert.Equal(t, "02:00:00:00:01:02", got[0].String())
	assert.Equal(t, "02:00:00:00:01:03", got[1].String())
}

func TestGatewayFollower_staleGatewayFailsOver(t *testing.T) {
	x := newFollowerFixture(t)
	a, b := mustMAC(t, gwA), mustMAC(t, gwB)
	x.asker.Set(a, gwAnswer(1), nil)
	x.asker.Set(b, gwAnswer(2), nil)

	x.node.SetGateways(makeGateway(gwA, 900, 0, true), makeGateway(gwB, 100, 0, false))
	x.poll(t)
	require.Equal(t, a, x.f.Status().Gateway)

	// A dies: batman-adv still lists it as Best with its old throughput,
	// but has not heard an OGM from it for longer than GatewayStale.
	deadA := makeGateway(gwA, 900, 0, true)
	deadA.LastSeen = mind.GatewayStale + mind.GatewayPoll
	x.node.SetGateways(deadA, makeGateway(gwB, 100, 0, false))
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Equal(t, b, x.f.Status().Gateway, "the follower moves off a stale gateway before batman-adv purges it")
	assert.Equal(t, []mind.MAC{a, b}, x.asker.Asked())

	routes := x.node.Routes()
	require.NotEmpty(t, routes)
	assert.Equal(t, "10.41.0.2", routes[len(routes)-1].gw)
}

type followerFixture struct {
	f     *mind.GatewayFollower
	node  *fakeNode
	asker *fakeGatewayAsker
	clock *fakeClock
	group meshgroup.GroupID // read by Poll on the test goroutine only
}

func newFollowerFixture(t *testing.T) *followerFixture {
	t.Helper()

	x := &followerFixture{node: newFakeNode(), asker: newFakeGatewayAsker(), clock: newFakeClock()}

	f, err := mind.NewGatewayFollower(mind.FollowerDeps{
		Gateways:  x.node.Gateways,
		Ask:       x.asker,
		Route:     x.node.Route,
		DNS:       x.node.DNS,
		Clock:     x.clock,
		Group:     func() meshgroup.GroupID { return x.group },
		Log:       zerolog.Nop(),
		Interface: "br-ahwlan",
	})
	require.NoError(t, err)

	x.f = f

	return x
}

func (x *followerFixture) poll(t *testing.T) {
	t.Helper()
	require.NoError(t, x.f.Poll(t.Context(), false))
}

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i := range s {
		out[i] = netip.MustParseAddr(s[i])
	}

	return out
}

func TestGatewayFollower_gatewayDoesNothing(t *testing.T) {
	x := newFollowerFixture(t)
	x.node.SetGateways(makeGateway(gwA, 100, 0, true))

	require.NoError(t, x.f.Poll(t.Context(), true))

	assert.Empty(t, x.asker.Asked())
	assert.Empty(t, x.node.Routes())
}

func TestGatewayFollower_followsBestAndCaches(t *testing.T) {
	x := newFollowerFixture(t)
	a := mustMAC(t, gwA)
	x.node.SetGateways(makeGateway(gwA, 100, 0, true), makeGateway(gwB, 900, 0, false))
	x.asker.Set(a, gwAnswer(1, []byte{10, 41, 0, 1}, []byte{1, 1, 1, 1}), nil)

	x.poll(t)

	assert.Equal(t, []mind.MAC{a}, x.asker.Asked(), "batman-adv's best is asked first")
	assert.Equal(t, []routeCall{{gw: "10.41.0.1", iface: "br-ahwlan"}}, x.node.Routes())
	assert.Equal(t, [][]netip.Addr{addrs("10.41.0.1", "1.1.1.1")}, x.node.DNSCalls())

	st := x.f.Status()
	assert.True(t, st.Following)
	assert.Equal(t, a, st.Gateway)

	// Within the answer lifetime nothing goes on the air and DNS is not
	// rewritten; the route is re-asserted (a no-op write in the kernel).
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Len(t, x.asker.Asked(), 1)
	assert.Len(t, x.node.Routes(), 2)
	assert.Len(t, x.node.DNSCalls(), 1)
}

func TestGatewayFollower_defaultsDNSToGateway(t *testing.T) {
	x := newFollowerFixture(t)
	x.node.SetGateways(makeGateway(gwA, 100, 0, true))
	x.asker.Set(mustMAC(t, gwA), gwAnswer(1), nil)

	x.poll(t)

	assert.Equal(t, [][]netip.Addr{addrs("10.41.0.1")}, x.node.DNSCalls())
}

func TestGatewayFollower_refreshesAfterLifetime(t *testing.T) {
	x := newFollowerFixture(t)
	a := mustMAC(t, gwA)
	x.node.SetGateways(makeGateway(gwA, 100, 0, true))
	x.asker.Set(a, gwAnswer(1), nil)
	x.poll(t)

	x.asker.Set(a, gwAnswer(2), nil)
	x.clock.Advance(mind.GatewayAnswerLifetime - mind.GatewayPoll)
	x.poll(t)
	assert.Len(t, x.asker.Asked(), 1, "answer still fresh")

	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Len(t, x.asker.Asked(), 2)
	routes := x.node.Routes()
	assert.Equal(t, "10.41.0.2", routes[len(routes)-1].gw, "a different address replaces the cached answer")
	assert.Equal(t, [][]netip.Addr{addrs("10.41.0.1"), addrs("10.41.0.2")}, x.node.DNSCalls())
}

func TestGatewayFollower_groupMismatchMovesOn(t *testing.T) {
	x := newFollowerFixture(t)
	a, b := mustMAC(t, gwA), mustMAC(t, gwB)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true), makeGateway(gwB, 100, 0, false))
	x.asker.Set(a, nil, mind.ErrGroupMismatch)
	x.asker.Set(b, gwAnswer(2), nil)

	x.poll(t)

	assert.Equal(t, []mind.MAC{a, b}, x.asker.Asked(), "next gateway in the same round")
	assert.Equal(t, "10.41.0.2", x.node.Routes()[0].gw)

	// A stays skipped for NotMyGroup.
	x.clock.Advance(mind.NotMyGroup - mind.GatewayPoll)
	x.asker.Set(b, gwAnswer(2), nil)
	x.poll(t)
	assert.NotContains(t, x.asker.Asked()[2:], a)

	// Then it is asked again.
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)
	assert.Equal(t, a, x.asker.Asked()[len(x.asker.Asked())-2])
}

func TestGatewayFollower_groupChangeForgetsOldScope(t *testing.T) {
	x := newFollowerFixture(t)
	a, b := mustMAC(t, gwA), mustMAC(t, gwB)

	// No group: B is marked not-my-group, A answers and is followed.
	x.asker.Set(b, nil, mind.ErrGroupMismatch)
	x.asker.Set(a, gwAnswer(1), nil)
	x.node.SetGateways(makeGateway(gwB, 900, 0, true), makeGateway(gwA, 100, 0, false))
	x.poll(t)
	assert.Equal(t, []mind.MAC{b, a}, x.asker.Asked())
	assert.Equal(t, a, x.f.Status().Gateway)

	// The node joins B's group. A's cached answer and B's mark are from
	// the old scope: B is asked again this round and followed.
	x.group = meshgroup.GroupID{0x12, 0x34}
	x.asker.Set(b, gwAnswer(2), nil)
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Equal(t, []mind.MAC{b, a, b}, x.asker.Asked())
	assert.Equal(t, b, x.f.Status().Gateway)

	routes := x.node.Routes()
	assert.Equal(t, "10.41.0.2", routes[len(routes)-1].gw)
}

func TestGatewayFollower_groupChangeReasksCurrentGateway(t *testing.T) {
	x := newFollowerFixture(t)
	a := mustMAC(t, gwA)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true))
	x.asker.Set(a, gwAnswer(1), nil)
	x.poll(t)

	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)
	assert.Len(t, x.asker.Asked(), 1, "fresh answer, same group: not asked")

	x.group = meshgroup.GroupID{0x12, 0x34}
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)
	assert.Len(t, x.asker.Asked(), 2, "group changed: asked again in the new scope")
}

func TestGatewayFollower_silentGatewaySkipped(t *testing.T) {
	x := newFollowerFixture(t)
	a, b := mustMAC(t, gwA), mustMAC(t, gwB)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true), makeGateway(gwB, 100, 0, false))
	x.asker.Set(b, gwAnswer(2), nil) // A has no script: ErrNoReply

	x.poll(t)
	assert.Equal(t, []mind.MAC{a, b}, x.asker.Asked())

	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)
	assert.Len(t, x.asker.Asked(), 2, "A skipped, B answered from cache")

	x.clock.Advance(mind.SilentGatewaySkip)
	x.asker.Set(a, gwAnswer(1), nil)
	x.poll(t)

	assert.Equal(t, a, x.asker.Asked()[2])
	routes := x.node.Routes()
	assert.Equal(t, "10.41.0.1", routes[len(routes)-1].gw)
}

func TestGatewayFollower_badAnswerCountsAsSilent(t *testing.T) {
	x := newFollowerFixture(t)
	a := mustMAC(t, gwA)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true))
	x.asker.Set(a, &mindv1.GatewayResponse{Ipv4: []byte{0, 0, 0, 0}}, nil)

	x.poll(t)
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Len(t, x.asker.Asked(), 1)
	assert.Empty(t, x.node.Routes())
}

func TestGatewayFollower_keepsRouteWhenNoGatewayAnswers(t *testing.T) {
	x := newFollowerFixture(t)
	a := mustMAC(t, gwA)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true))
	x.asker.Set(a, gwAnswer(1), nil)
	x.poll(t)

	x.asker.Set(a, nil, mind.ErrNoReply)
	x.clock.Advance(mind.GatewayAnswerLifetime)
	x.poll(t)

	assert.Len(t, x.node.Routes(), 1, "no route change without an answer")
	assert.Len(t, x.node.DNSCalls(), 1)
	assert.Equal(t, a, x.f.Status().Gateway, "the last gateway stays in place")
}

func TestGatewayFollower_switchBackUsesCacheThenRefreshes(t *testing.T) {
	x := newFollowerFixture(t)
	a, b := mustMAC(t, gwA), mustMAC(t, gwB)
	x.asker.Set(a, gwAnswer(1), nil)
	x.asker.Set(b, gwAnswer(2), nil)

	x.node.SetGateways(makeGateway(gwA, 900, 0, true), makeGateway(gwB, 100, 0, false))
	x.poll(t)

	x.node.SetGateways(makeGateway(gwA, 100, 0, false), makeGateway(gwB, 900, 0, true))
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	// Back to A, whose answer is 20 s old: applied at once, then refreshed.
	x.asker.Set(a, nil, mind.ErrNoReply)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true), makeGateway(gwB, 100, 0, false))
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Equal(t, []mind.MAC{a, b, a}, x.asker.Asked())

	routes := x.node.Routes()
	require.Len(t, routes, 4)
	assert.Equal(t, "10.41.0.1", routes[2].gw, "cached answer applied before the refresh")
	assert.Equal(t, "10.41.0.2", routes[3].gw, "silent refresh moves on to B")
}

func TestGatewayFollower_leavingGWJDropsAnswer(t *testing.T) {
	x := newFollowerFixture(t)
	a, b := mustMAC(t, gwA), mustMAC(t, gwB)
	x.asker.Set(a, gwAnswer(1), nil)
	x.asker.Set(b, gwAnswer(2), nil)

	x.node.SetGateways(makeGateway(gwA, 900, 0, true))
	x.poll(t)

	x.node.SetGateways(makeGateway(gwB, 900, 0, true))
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	// A returns within its lifetime but its answer was dropped, and it is
	// now silent: its old address must not be applied.
	x.asker.Set(a, nil, mind.ErrNoReply)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true))
	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	routes := x.node.Routes()
	require.Len(t, routes, 2)
	assert.Equal(t, "10.41.0.2", routes[1].gw)
	assert.Equal(t, []mind.MAC{a, b, a}, x.asker.Asked())
}

func TestGatewayFollower_sendFailureEndsRound(t *testing.T) {
	x := newFollowerFixture(t)
	a := mustMAC(t, gwA)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true), makeGateway(gwB, 100, 0, false))
	x.asker.Set(a, nil, mind.ErrNoTransport)

	require.ErrorIs(t, x.f.Poll(t.Context(), false), mind.ErrNoTransport)
	assert.Equal(t, []mind.MAC{a}, x.asker.Asked())

	x.asker.Set(a, gwAnswer(1), nil)
	x.poll(t)
	assert.Equal(t, []mind.MAC{a, a}, x.asker.Asked(), "not marked silent")
}

func TestGatewayFollower_routeAndDNSFailuresRetry(t *testing.T) {
	x := newFollowerFixture(t)
	x.node.SetGateways(makeGateway(gwA, 900, 0, true))
	x.asker.Set(mustMAC(t, gwA), gwAnswer(1), nil)

	x.node.mu.Lock()
	x.node.dnsErr = errors.New("uci busy")
	x.node.mu.Unlock()

	x.poll(t)

	x.node.mu.Lock()
	x.node.dnsErr = nil
	x.node.mu.Unlock()

	x.clock.Advance(mind.GatewayPoll)
	x.poll(t)

	assert.Len(t, x.node.DNSCalls(), 2, "a failed DNS write is retried")
}

func TestGatewayFollower_gwjError(t *testing.T) {
	x := newFollowerFixture(t)
	x.node.gatewaysErr = errors.New("batctl missing")

	assert.Error(t, x.f.Poll(t.Context(), false))
}

func TestGatewayFollower_jitterBeforeFirstAsk(t *testing.T) {
	node, asker, clock := newFakeNode(), newFakeGatewayAsker(), newFakeClock()
	a := mustMAC(t, gwA)
	node.SetGateways(makeGateway(gwA, 900, 0, true))
	asker.Set(a, gwAnswer(1), nil)

	f, err := mind.NewGatewayFollower(mind.FollowerDeps{
		Gateways: node.Gateways, Ask: asker, Route: node.Route, DNS: node.DNS, Clock: clock,
		Rand:      bytes.NewReader([]byte{0, 0, 0, 0, 0x3b, 0x9a, 0xca, 0x00}), // 1e9 ns
		Log:       zerolog.Nop(),
		Interface: "br-ahwlan",
	})
	require.NoError(t, err)

	done := make(chan error, 1) // one Poll result
	go func() { done <- f.Poll(context.Background(), false) }()

	clock.BlockUntil(t, 1)
	assert.Empty(t, asker.Asked(), "waits before asking")

	clock.Advance(mind.GatewayJitter / 2)

	require.NoError(t, <-done)
	assert.Equal(t, []mind.MAC{a}, asker.Asked())
}

func TestNewGatewayFollower_missingDeps(t *testing.T) {
	_, err := mind.NewGatewayFollower(mind.FollowerDeps{Interface: "br-ahwlan"})
	require.Error(t, err)

	node := newFakeNode()
	_, err = mind.NewGatewayFollower(mind.FollowerDeps{
		Gateways: node.Gateways, Ask: newFakeGatewayAsker(), Route: node.Route, DNS: node.DNS,
	})
	require.Error(t, err)
}

type gatewayResponderFixture struct {
	g          *mind.GatewayResponder
	claims     *fakeClaimHolder
	configured bool
	confErr    error
	hostname   string
	addrs      []netip.Addr
}

func newGatewayResponderFixture(t *testing.T) *gatewayResponderFixture {
	t.Helper()

	x := &gatewayResponderFixture{
		claims:     &fakeClaimHolder{space: mind.SpaceGateway, slot: 4, held: true},
		configured: true,
		hostname:   "gw-node",
		addrs:      addrs("fe80::1", "10.41.0.5", "10.41.254.9"),
	}

	subnet, err := mind.NewSubnet(netip.MustParsePrefix("10.41.0.0/16"))
	require.NoError(t, err)

	g, err := mind.NewGatewayResponder(mind.GatewayResponderDeps{
		Claims:         x.claims,
		DHCPConfigured: func() (bool, error) { return x.configured, x.confErr },
		Addrs:          func(string) ([]netip.Addr, error) { return x.addrs, nil },
		Hostname:       func() (string, error) { return x.hostname, nil },
		ConfigVersion:  func() uint32 { return 7 },
		Interface:      "br-ahwlan",
		Subnet:         subnet,
	})
	require.NoError(t, err)

	x.g = g

	return x
}

func TestGatewayResponder_answersWhenGatesOpen(t *testing.T) {
	x := newGatewayResponderFixture(t)

	require.NoError(t, x.g.Refresh(true))
	assert.Empty(t, x.g.Closed())

	reply, err := x.g.Handle(t.Context(), mind.Request{})
	require.NoError(t, err)
	assert.Equal(t, mind.TypeGatewayResponse, reply.Type)

	body, ok := reply.Body.(*mindv1.GatewayResponse)
	require.True(t, ok)
	assert.Equal(t, []byte{10, 41, 0, 5}, body.GetIpv4(), "gateway slot G4 is .0.5")
	assert.Equal(t, [][]byte{{10, 41, 0, 5}}, body.GetDnsServers())
	assert.Equal(t, "gw-node", body.GetHostname())
	assert.Equal(t, uint32(7), body.GetConfigVersion())

	codec := newCodec(t)
	_, err = codec.Encode(mind.TypeGatewayResponse, body)
	require.NoError(t, err, "the answer passes the proto rules")
}

func TestGatewayResponder_gates(t *testing.T) {
	tests := []struct {
		setup   func(x *gatewayResponderFixture)
		name    string
		gateway bool
		wantErr bool
	}{
		{name: "not a gateway", gateway: false},
		{name: "no claim", gateway: true, setup: func(x *gatewayResponderFixture) { x.claims.held = false }},
		{name: "dhcpconfigured unset", gateway: true, setup: func(x *gatewayResponderFixture) { x.configured = false }},
		{
			name: "dhcpconfigured unreadable", gateway: true, wantErr: true,
			setup: func(x *gatewayResponderFixture) { x.confErr = errors.New("uci") },
		},
		{
			name: "still on the bootstrap address", gateway: true,
			setup: func(x *gatewayResponderFixture) { x.addrs = addrs("10.41.254.9", "10.41.0.5") },
		},
		{name: "no IPv4 address", gateway: true, setup: func(x *gatewayResponderFixture) { x.addrs = addrs("fe80::1") }},
		{
			name: "held slot is a node slot", gateway: true,
			setup: func(x *gatewayResponderFixture) { x.claims.space, x.claims.slot = mind.SpaceNode, 4 },
		},
		{
			name: "held slot outside its space", gateway: true, wantErr: true,
			setup: func(x *gatewayResponderFixture) { x.claims.slot = mind.GatewaySlots },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x := newGatewayResponderFixture(t)
			require.NoError(t, x.g.Refresh(true)) // open first, so closing is observable

			if tc.setup != nil {
				tc.setup(x)
			}

			err := x.g.Refresh(tc.gateway)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			assert.NotEmpty(t, x.g.Closed())

			reply, err := x.g.Handle(t.Context(), mind.Request{})
			require.NoError(t, err)
			assert.Nil(t, reply.Body, "a closed gate sends nothing")
		})
	}
}

func TestGatewayResponder_hostnameFitsProto(t *testing.T) {
	tests := []struct {
		name     string
		hostname string
		want     string
	}{
		{name: "short", hostname: "gw-node", want: "gw-node"},
		{name: "long ASCII", hostname: strings.Repeat("a", 70), want: strings.Repeat("a", 63)},
		// 62 ASCII bytes then a 3-byte rune: a 63-byte cut would split it.
		{name: "rune across the limit", hostname: strings.Repeat("a", 62) + "网网", want: strings.Repeat("a", 62)},
		{name: "multi-byte runes", hostname: strings.Repeat("é", 40), want: strings.Repeat("é", 31)},
		{name: "invalid UTF-8", hostname: "gw\xff-node", want: "gw-node"},
	}

	codec := newCodec(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x := newGatewayResponderFixture(t)
			x.hostname = tc.hostname

			require.NoError(t, x.g.Refresh(true))

			reply, err := x.g.Handle(t.Context(), mind.Request{})
			require.NoError(t, err)

			body, ok := reply.Body.(*mindv1.GatewayResponse)
			require.True(t, ok)
			assert.Equal(t, tc.want, body.GetHostname())
			assert.True(t, utf8.ValidString(body.GetHostname()))
			assert.LessOrEqual(t, len(body.GetHostname()), 63)

			_, err = codec.Encode(mind.TypeGatewayResponse, body)
			require.NoError(t, err, "the answer still encodes")
		})
	}
}

func TestGatewayResponder_nilClaimsStaysClosed(t *testing.T) {
	g, err := mind.NewGatewayResponder(mind.GatewayResponderDeps{
		DHCPConfigured: func() (bool, error) { return true, nil },
		Addrs:          func(string) ([]netip.Addr, error) { return addrs("10.41.0.1"), nil },
		Hostname:       func() (string, error) { return "gw", nil },
		Interface:      "br-ahwlan",
	})
	require.NoError(t, err)

	require.NoError(t, g.Refresh(true))
	assert.Equal(t, "no claim held", g.Closed())

	_, err = mind.NewGatewayResponder(mind.GatewayResponderDeps{})
	require.Error(t, err)
}

func TestUCIDNS_commitsOnlyOnChange(t *testing.T) {
	r := newFakeConfigReader()
	dns := mind.UCIDNS{Reader: r, Section: "ahwlan"}

	require.NoError(t, dns.Set(addrs("10.41.0.1", "1.1.1.1")))

	v, ok := r.Get("network", "ahwlan", "dns")
	require.True(t, ok)
	assert.Equal(t, []string{"10.41.0.1 1.1.1.1"}, v)
	assert.Equal(t, 1, r.CommitCalls())

	require.NoError(t, dns.Set(addrs("10.41.0.1", "1.1.1.1")))
	assert.Equal(t, 1, r.CommitCalls(), "same value: no commit")

	require.NoError(t, dns.Set(addrs("10.41.0.2")))
	assert.Equal(t, 2, r.CommitCalls())

	r.setErr = errors.New("uci")

	assert.Error(t, dns.Set(addrs("10.41.0.3")))
}

func TestUCIDNS_reloadsBeforeComparingAndCommitting(t *testing.T) {
	r := newFakeConfigReader()
	dns := mind.UCIDNS{Reader: r, Section: "ahwlan"}

	require.NoError(t, dns.Set(addrs("10.41.0.1")))
	assert.Equal(t, 1, r.CommitCalls())

	// Another writer changes the file: the wizard moves the address and
	// someone points DNS elsewhere.
	r.WriteOnDisk("network", "ahwlan", "ipaddr", "10.41.0.9")
	r.WriteOnDisk("network", "ahwlan", "dns", "9.9.9.9")

	require.NoError(t, dns.Set(addrs("10.41.0.1")))
	assert.Equal(t, 2, r.CommitCalls(), "the on-disk value differs, so it is rewritten")

	assert.Equal(t, []string{"10.41.0.1"}, r.OnDisk("network", "ahwlan", "dns"))
	assert.Equal(t, []string{"10.41.0.9"}, r.OnDisk("network", "ahwlan", "ipaddr"),
		"the other writer's change survives the commit")

	// The file already holds the wanted value: nothing to commit.
	r.WriteOnDisk("network", "ahwlan", "dns", "10.41.0.2")
	require.NoError(t, dns.Set(addrs("10.41.0.2")))
	assert.Equal(t, 2, r.CommitCalls())

	r.reloadErr = errors.New("unreadable")

	require.Error(t, dns.Set(addrs("10.41.0.3")))
	assert.Equal(t, 2, r.CommitCalls())
}
