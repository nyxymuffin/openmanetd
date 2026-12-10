package mind_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/mind"
)

func testSubnet(t *testing.T) mind.Subnet {
	t.Helper()

	s, err := mind.NewSubnet(netip.MustParsePrefix("10.41.0.0/16"))
	require.NoError(t, err)

	return s
}

func gatewayMode(server bool) func(context.Context) (bool, error) {
	return func(context.Context) (bool, error) { return server, nil }
}

// baseDeps returns manager deps with every node side effect faked.
func baseDeps(t *testing.T, self mind.MAC, clock *fakeClock, node *fakeNode) mind.Deps {
	t.Helper()

	return mind.Deps{
		Log:            zerolog.Nop(),
		Self:           self,
		Interface:      "br-ahwlan",
		Subnet:         testSubnet(t),
		Clock:          clock,
		Rand:           &counterReader{n: self[5]},
		NoJitter:       true,
		Listen:         func(string) (mind.Transport, error) { return nil, errors.New("no socket") },
		IfIndex:        func(string) (int, error) { return 1, nil },
		GatewayMode:    gatewayMode(false),
		Gateways:       node.Gateways,
		DHCPConfigured: func() (bool, error) { return true, nil },
		Addrs:          func(string) ([]netip.Addr, error) { return nil, nil },
		Hostname:       func() (string, error) { return "node", nil },
		Route:          node.Route,
		DNS:            node.DNS,
	}
}

// runManager runs m until the test ends.
func runManager(t *testing.T, m *mind.Manager) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup

	wg.Go(func() { m.Run(ctx) })

	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
}

func TestNew_disabledIsNil(t *testing.T) {
	m, err := mind.New(false, mind.Deps{})
	require.NoError(t, err)
	assert.Nil(t, m)

	m.Run(t.Context()) // a nil manager returns at once
}

func TestNew_validates(t *testing.T) {
	node := newFakeNode()
	good := baseDeps(t, mustMAC(t, "02:00:00:00:00:01"), newFakeClock(), node)

	m, err := mind.New(true, good)
	require.NoError(t, err)
	require.NotNil(t, m)
	assert.NotNil(t, m.Follower())
	assert.NotNil(t, m.GatewayResponder())
	assert.NotNil(t, m.Responder())

	noSelf := good
	noSelf.Self = mind.MAC{}
	_, err = mind.New(true, noSelf)
	require.ErrorIs(t, err, mind.ErrSourceMAC)

	noSubnet := good
	noSubnet.Subnet = mind.Subnet{}
	_, err = mind.New(true, noSubnet)
	require.ErrorIs(t, err, mind.ErrMeshSubnet)

	noIface := good
	noIface.Interface = ""
	_, err = mind.New(true, noIface)
	require.Error(t, err)

	noGateways := good
	noGateways.Gateways = nil
	_, err = mind.New(true, noGateways)
	require.Error(t, err)
}

// TestManager_gatewayLookupEndToEnd runs a gateway and a client manager
// over an in-memory bridge: the client's follower asks the gateway, whose
// responder answers once its gates are open, and the client points its
// default route on br-ahwlan at the gateway's slot address.
func TestManager_gatewayLookupEndToEnd(t *testing.T) {
	hub := newFakeHub()
	gwMAC, clientMAC := mustMAC(t, "02:00:00:00:00:01"), mustMAC(t, "02:00:00:00:00:02")

	gwClock, gwNode := newFakeClock(), newFakeNode()
	gwT := hub.Open(gwMAC)
	gwDeps := baseDeps(t, gwMAC, gwClock, gwNode)
	gwDeps.Listen = func(string) (mind.Transport, error) { return gwT, nil }
	gwDeps.GatewayMode = gatewayMode(true)
	gwDeps.Claims = &fakeClaimHolder{space: mind.SpaceGateway, slot: 0, held: true}
	gwDeps.Addrs = func(string) ([]netip.Addr, error) { return addrs("10.41.0.1"), nil }

	gw, err := mind.New(true, gwDeps)
	require.NoError(t, err)
	runManager(t, gw)

	<-gwT.reading
	gwClock.BlockUntil(t, 1) // the first tick ran: gates refreshed, poll timer armed
	require.Empty(t, gw.GatewayResponder().Closed())

	clientClock, clientNode := newFakeClock(), newFakeNode()
	clientNode.SetGateways(mind.BatmanGateway{OrigAddress: gwMAC.String(), Throughput: 1000, Best: true})

	clientT := hub.Open(clientMAC)
	clientDeps := baseDeps(t, clientMAC, clientClock, clientNode)
	clientDeps.Listen = func(string) (mind.Transport, error) { return clientT, nil }

	client, err := mind.New(true, clientDeps)
	require.NoError(t, err)
	runManager(t, client)

	<-clientT.reading

	// The client's first poll may have run before its socket was open
	// (ErrNoTransport); then its next poll, 10 s on, asks. Advance its
	// clock only while no answer has arrived, giving each round a moment
	// of real time to cross the in-memory bridge.
	for range 10 {
		select {
		case r := <-clientNode.routed:
			assert.Equal(t, routeCall{gw: "10.41.0.1", iface: "br-ahwlan"}, r)
			assert.Equal(t, [][]netip.Addr{addrs("10.41.0.1")}, clientNode.DNSCalls())
			assert.Equal(t, gwMAC, client.Follower().Status().Gateway)
			assert.Empty(t, gwNode.Routes(), "a gateway does not follow")

			return
		case <-time.After(200 * time.Millisecond): // bound on one round, not a delay
		}

		clientClock.BlockUntil(t, 1)
		clientClock.Advance(mind.GatewayPoll)
		gwClock.Advance(time.Second) // keeps the gateway's rate-limit windows moving
	}

	t.Fatal("client never routed via the gateway")
}

func TestManager_reopensSocketAfterListenFailure(t *testing.T) {
	clock, node := newFakeClock(), newFakeNode()
	deps := baseDeps(t, mustMAC(t, "02:00:00:00:00:01"), clock, node)
	deps.GatewayMode = func(context.Context) (bool, error) { return false, errors.New("no batctl") }

	var listens atomic.Int32

	opened := make(chan struct{}) // closed when the second Listen succeeds
	hub := newFakeHub()

	deps.Listen = func(string) (mind.Transport, error) {
		if listens.Add(1) == 1 {
			return nil, errors.New("no bridge yet")
		}

		defer close(opened)

		return hub.Open(deps.Self), nil
	}

	m, err := mind.New(true, deps)
	require.NoError(t, err)
	runManager(t, m)

	clock.BlockUntil(t, 2) // the poll timer and the 1 s backoff
	clock.Advance(time.Second)

	<-opened
	assert.Equal(t, int32(2), listens.Load())
}

func TestManager_reopensSocketWhenInterfaceRecreated(t *testing.T) {
	clock, node := newFakeClock(), newFakeNode()
	deps := baseDeps(t, mustMAC(t, "02:00:00:00:00:01"), clock, node)
	deps.GatewayMode = func(context.Context) (bool, error) { return false, errors.New("no batctl") }

	hub := newFakeHub()
	listened := make(chan *hubTransport, 4) // one per Listen

	var index atomic.Int32

	index.Store(5)

	deps.IfIndex = func(string) (int, error) { return int(index.Load()), nil }
	deps.Listen = func(string) (mind.Transport, error) {
		ht := hub.Open(deps.Self)
		listened <- ht

		return indexedTransport{hubTransport: ht, index: int(index.Load())}, nil
	}

	m, err := mind.New(true, deps)
	require.NoError(t, err)
	runManager(t, m)

	first := <-listened
	<-first.reading
	clock.BlockUntil(t, 2) // the poll timer and the index check

	index.Store(6) // netifd recreated br-ahwlan
	clock.Advance(10 * time.Second)

	second := <-listened

	<-first.closed // the old socket was closed
	assert.NotSame(t, first, second)
}
