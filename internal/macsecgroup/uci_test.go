package macsecgroup_test

import (
	"net"
	"testing"

	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupAddress(t *testing.T) {
	addr, err := macsecgroup.GroupAddress(net.ParseIP("10.41.25.72"), 1)
	require.NoError(t, err)
	assert.Equal(t, "10.201.25.72", addr)

	addr, err = macsecgroup.GroupAddress(net.ParseIP("10.41.0.9"), 8)
	require.NoError(t, err)
	assert.Equal(t, "10.208.0.9", addr)

	_, err = macsecgroup.GroupAddress(net.ParseIP("fe80::1"), 1)
	assert.Error(t, err)

	_, err = macsecgroup.GroupAddress(net.ParseIP("10.41.0.9"), 9)
	assert.Error(t, err)
}

func TestApplyGroupNetwork(t *testing.T) {
	u := newFakeUCI()
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, 2, "10.202.1.5"))

	name, _ := u.Get("network", "br_grp2", "name")
	assert.Equal(t, []string{"br-grp2"}, name)

	ports, _ := u.Get("network", "br_grp2", "ports")
	assert.Equal(t, []string{"macsec-grp2"}, ports)

	empty, _ := u.Get("network", "br_grp2", "bridge_empty")
	assert.Equal(t, []string{"1"}, empty)

	dev, _ := u.Get("network", "grp2", "device")
	assert.Equal(t, []string{"br-grp2"}, dev)

	ip, _ := u.Get("network", "grp2", "ipaddr")
	assert.Equal(t, []string{"10.202.1.5"}, ip)

	mask, _ := u.Get("network", "grp2", "netmask")
	assert.Equal(t, []string{"255.255.0.0"}, mask)

	zoneNet, _ := u.Get("firewall", "grp2", "network")
	assert.Equal(t, []string{"grp2"}, zoneNet)
	assert.Equal(t, 1, u.commits)
}

func TestApplyGroupNetwork_idempotent(t *testing.T) {
	u := newFakeUCI()
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, 2, "10.202.1.5"))
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, 2, "10.202.1.6"))

	assert.Equal(t, 1, u.sectionCount("network", "device"))
	assert.Equal(t, 1, u.sectionCount("network", "interface"))
	assert.Equal(t, 1, u.sectionCount("firewall", "zone"), "no duplicate zone")

	ports, _ := u.Get("network", "br_grp2", "ports")
	assert.Equal(t, []string{"macsec-grp2"}, ports, "list not appended twice")

	ip, _ := u.Get("network", "grp2", "ipaddr")
	assert.Equal(t, []string{"10.202.1.6"}, ip)
}

func TestRemoveGroupNetwork(t *testing.T) {
	u := newFakeUCI()
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, 1, "10.201.1.5"))
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, 2, "10.202.1.5"))

	require.NoError(t, macsecgroup.RemoveGroupNetwork(u, 1))

	assert.False(t, u.has("network", "br_grp1"))
	assert.False(t, u.has("network", "grp1"))
	assert.False(t, u.has("firewall", "grp1"))
	assert.True(t, u.has("network", "grp2"), "other groups untouched")
	assert.True(t, u.has("firewall", "grp2"))

	require.NoError(t, macsecgroup.RemoveGroupNetwork(u, 1), "removing twice is fine")
}
