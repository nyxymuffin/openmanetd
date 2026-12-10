package network

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

const (
	testWANIndex  = 2
	testMeshIndex = 7
)

func newFakeRouteHandle(routes ...netlink.Route) *fakeRouteHandle {
	return &fakeRouteHandle{
		links:  map[string]int{"eth0": testWANIndex, "br-ahwlan": testMeshIndex},
		routes: routes,
	}
}

func defaultVia(index int, gw string, metric int) netlink.Route {
	return netlink.Route{
		LinkIndex: index,
		Dst:       &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		Gw:        net.ParseIP(gw).To4(),
		Priority:  metric,
		Protocol:  netlink.RouteProtocol(4),
		Scope:     netlink.SCOPE_UNIVERSE,
		Table:     254,
	}
}

func TestReplaceDefaultRouteWith_keepsWANRouteAndAddsOnIface(t *testing.T) {
	h := newFakeRouteHandle(defaultVia(testWANIndex, "192.168.1.1", 0))

	require.NoError(t, ReplaceDefaultRouteWith(h, net.ParseIP("10.41.0.1"), "br-ahwlan"))

	assert.Equal(t, 0, h.replaceCalls, "the WAN default route must not be rewritten")
	require.Len(t, h.added, 1)
	assert.Equal(t, testMeshIndex, h.added[0].LinkIndex)
	assert.True(t, h.added[0].Gw.Equal(net.ParseIP("10.41.0.1")))
	assert.Equal(t, defaultRouteMetric, h.added[0].Priority)
}

func TestReplaceDefaultRouteWith_addPicksFreeMetric(t *testing.T) {
	h := newFakeRouteHandle(defaultVia(testWANIndex, "192.168.1.1", 10), defaultVia(testWANIndex, "192.168.1.2", 11))

	require.NoError(t, ReplaceDefaultRouteWith(h, net.ParseIP("10.41.0.1"), "br-ahwlan"))

	require.Len(t, h.added, 1)
	assert.Equal(t, 12, h.added[0].Priority)
}

func TestReplaceDefaultRouteWith_replacesOnIface(t *testing.T) {
	h := newFakeRouteHandle(
		defaultVia(testWANIndex, "192.168.1.1", 0),
		defaultVia(testMeshIndex, "10.41.0.2", 20),
		defaultVia(testMeshIndex, "10.41.0.3", 30),
	)

	require.NoError(t, ReplaceDefaultRouteWith(h, net.ParseIP("10.41.0.1"), "br-ahwlan"))

	assert.Equal(t, 0, h.addCalls)
	require.Len(t, h.replaced, 1)
	got := h.replaced[0]
	assert.Equal(t, testMeshIndex, got.LinkIndex, "the route is built on the given interface")
	assert.True(t, got.Gw.Equal(net.ParseIP("10.41.0.1")))
	assert.Equal(t, 20, got.Priority, "keeps the lowest metric on the interface")
	assert.Equal(t, netlink.RouteProtocol(4), got.Protocol)
}

func TestReplaceDefaultRouteWith_noopWhenAlreadySet(t *testing.T) {
	h := newFakeRouteHandle(defaultVia(testMeshIndex, "10.41.0.1", 10))

	require.NoError(t, ReplaceDefaultRouteWith(h, net.ParseIP("10.41.0.1"), "br-ahwlan"))

	assert.Equal(t, 0, h.addCalls)
	assert.Equal(t, 0, h.replaceCalls)
}

func TestReplaceDefaultRouteWith_nilDstIsDefault(t *testing.T) {
	r := defaultVia(testMeshIndex, "10.41.0.2", 10)
	r.Dst = nil
	h := newFakeRouteHandle(r)

	require.NoError(t, ReplaceDefaultRouteWith(h, net.ParseIP("10.41.0.1"), "br-ahwlan"))

	assert.Equal(t, 1, h.replaceCalls)
}

func TestReplaceDefaultRouteWith_ignoresNonDefaultRoutes(t *testing.T) {
	r := defaultVia(testMeshIndex, "10.41.0.2", 10)
	r.Dst = &net.IPNet{IP: net.IPv4(10, 41, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}
	h := newFakeRouteHandle(r)

	require.NoError(t, ReplaceDefaultRouteWith(h, net.ParseIP("10.41.0.1"), "br-ahwlan"))

	assert.Equal(t, 0, h.replaceCalls)
	require.Len(t, h.added, 1)
	assert.Equal(t, defaultRouteMetric, h.added[0].Priority)
}

func TestReplaceDefaultRouteWith_errors(t *testing.T) {
	boom := errors.New("boom")

	tests := []struct {
		setup func(h *fakeRouteHandle)
		name  string
		gw    string
		iface string
	}{
		{name: "not IPv4", gw: "fe80::1", iface: "br-ahwlan"},
		{name: "unknown interface", gw: "10.41.0.1", iface: "br-missing"},
		{name: "list fails", gw: "10.41.0.1", iface: "br-ahwlan", setup: func(h *fakeRouteHandle) { h.listErr = boom }},
		{name: "add fails", gw: "10.41.0.1", iface: "br-ahwlan", setup: func(h *fakeRouteHandle) { h.addErr = boom }},
		{
			name: "replace fails", gw: "10.41.0.1", iface: "br-ahwlan",
			setup: func(h *fakeRouteHandle) {
				h.routes = []netlink.Route{defaultVia(testMeshIndex, "10.41.0.2", 10)}
				h.replaceErr = boom
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeRouteHandle()
			if tc.setup != nil {
				tc.setup(h)
			}

			assert.Error(t, ReplaceDefaultRouteWith(h, net.ParseIP(tc.gw), tc.iface))
		})
	}
}
