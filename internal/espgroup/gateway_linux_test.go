package espgroup

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func newRoleRun(t *testing.T, role GatewayRole) *run {
	t.Helper()

	r := newIdleRun(t)
	r.cover = []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")}
	r.mesh = netip.MustParsePrefix("10.41.0.0/16")
	r.meshIdx = 7
	r.role, r.nextRole = role, role
	r.followers = make(map[netip.Addr]struct{})

	return r
}

func TestMeshFor(t *testing.T) {
	mesh := netip.MustParsePrefix("10.41.5.0/16")
	cover := []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")}

	assert.Equal(t, netip.MustParsePrefix("10.41.0.0/16"), meshFor(mesh, cover))
	assert.False(t, meshFor(mesh, nil).IsValid(), "no cover: no tunnel")
	assert.False(t, meshFor(netip.Prefix{}, cover).IsValid())
}

func TestNewRun_refusesNonIPv4Mesh(t *testing.T) {
	_, err := newRun(t.Context(), Config{
		CAK:   make([]byte, CAKLen),
		Local: netip.MustParseAddr("10.41.0.1"),
		Cover: []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")},
		Mesh:  netip.MustParsePrefix("fd00::/64"),
	}, GatewayRole{})
	assert.ErrorIs(t, err, ErrNotIPv4)
}

func TestTunnelAllowed(t *testing.T) {
	gw := netip.MustParseAddr("10.41.0.9")
	other := netip.MustParseAddr("10.41.3.7")
	outside := netip.MustParseAddr("192.168.1.5")

	follower := newRoleRun(t, GatewayRole{Via: gw})
	assert.True(t, follower.tunnelAllowed(gw))
	assert.False(t, follower.tunnelAllowed(other), "a follower tunnels only to the gateway it follows")
	assert.False(t, follower.tunnelAllowed(follower.local))

	none := newRoleRun(t, GatewayRole{})
	assert.False(t, none.tunnelAllowed(gw), "no gateway: no tunnel")

	gateway := newRoleRun(t, GatewayRole{Self: true})
	assert.True(t, gateway.tunnelAllowed(other))
	assert.False(t, gateway.tunnelAllowed(outside), "only nodes of the block")
	assert.False(t, gateway.tunnelAllowed(gateway.local))

	off := newRoleRun(t, GatewayRole{Via: gw})
	off.mesh = netip.Prefix{}
	assert.False(t, off.tunnelAllowed(gw), "no mesh subnet: the tunnel is off")
}

func TestRolePolicies(t *testing.T) {
	gw := netip.MustParseAddr("10.41.0.9")
	f := netip.MustParseAddr("10.41.3.7")

	follower := newRoleRun(t, GatewayRole{Via: gw})
	assert.Len(t, follower.rolePolicies(), 6)

	gateway := newRoleRun(t, GatewayRole{Self: true})
	assert.Len(t, gateway.rolePolicies(), 5)

	gateway.followers[f] = struct{}{}
	ps := gateway.rolePolicies()
	assert.Len(t, ps, 8)
	assert.Equal(t, FollowerTunnelPolicies(gateway.local, f)[0].String(), ps[5].String())

	off := newRoleRun(t, GatewayRole{Via: gw})
	off.mesh = netip.Prefix{}
	assert.Empty(t, off.rolePolicies())
}

// setRole only records the role: the tick loop applies it, and a run
// without the tunnel takes it at once with nothing to install.
func TestSetRole(t *testing.T) {
	gw := netip.MustParseAddr("10.41.0.9")

	r := newRoleRun(t, GatewayRole{})
	r.setRole(GatewayRole{Via: gw})
	assert.Equal(t, GatewayRole{}, r.role)
	assert.Equal(t, GatewayRole{Via: gw}, r.nextRole)

	r.mesh = netip.Prefix{}
	r.applyRole()
	assert.Equal(t, GatewayRole{Via: gw}, r.role)
}
