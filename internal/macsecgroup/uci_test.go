package macsecgroup_test

import (
	"net"
	"testing"

	"github.com/digineo/go-uci/v2"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupAddress(t *testing.T) {
	addr, err := macsecgroup.GroupAddress(net.ParseIP("10.41.25.72"), macsecgroup.DeriveIdentity("CT"))
	require.NoError(t, err)
	assert.Equal(t, "10.102.25.72", addr)

	addr, err = macsecgroup.GroupAddress(net.ParseIP("10.41.0.9"), macsecgroup.Identity{SubnetOctet: 64})
	require.NoError(t, err)
	assert.Equal(t, "10.64.0.9", addr)

	_, err = macsecgroup.GroupAddress(net.ParseIP("fe80::1"), macsecgroup.DeriveIdentity("CT"))
	assert.Error(t, err)
}

func TestApplyGroupNetwork(t *testing.T) {
	u := newFakeUCI()
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, "10.102.1.5"))

	name, _ := u.Get("network", "br_grp", "name")
	assert.Equal(t, []string{"br-grp"}, name)

	ports, _ := u.Get("network", "br_grp", "ports")
	assert.Equal(t, []string{"macsec-grp"}, ports)

	empty, _ := u.Get("network", "br_grp", "bridge_empty")
	assert.Equal(t, []string{"1"}, empty)

	dev, _ := u.Get("network", "grp", "device")
	assert.Equal(t, []string{"br-grp"}, dev)

	ip, _ := u.Get("network", "grp", "ipaddr")
	assert.Equal(t, []string{"10.102.1.5"}, ip)

	mask, _ := u.Get("network", "grp", "netmask")
	assert.Equal(t, []string{"255.255.0.0"}, mask)

	zoneNet, _ := u.Get("firewall", "grp", "network")
	assert.Equal(t, []string{"grp"}, zoneNet)
	assert.Equal(t, 1, u.commits)
}

func TestApplyGroupNetwork_idempotent(t *testing.T) {
	u := newFakeUCI()
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, "10.102.1.5"))
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, "10.80.1.5"))

	assert.Equal(t, 1, u.sectionCount("network", "device"))
	assert.Equal(t, 1, u.sectionCount("network", "interface"))
	assert.Equal(t, 1, u.sectionCount("firewall", "zone"), "no duplicate zone")

	ports, _ := u.Get("network", "br_grp", "ports")
	assert.Equal(t, []string{"macsec-grp"}, ports, "list not appended twice")

	ip, _ := u.Get("network", "grp", "ipaddr")
	assert.Equal(t, []string{"10.80.1.5"}, ip, "switching groups rewrites the address")
}

func TestRemoveGroupNetwork(t *testing.T) {
	u := newFakeUCI()
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, "10.102.1.5"))
	require.True(t, macsecgroup.GroupNetworkPresent(u))

	require.NoError(t, macsecgroup.RemoveGroupNetwork(u))

	assert.False(t, u.has("network", "br_grp"))
	assert.False(t, u.has("network", "grp"))
	assert.False(t, u.has("firewall", "grp"))
	assert.False(t, macsecgroup.GroupNetworkPresent(u))

	require.NoError(t, macsecgroup.RemoveGroupNetwork(u), "removing twice is fine")
}

func TestRemoveGroupNetwork_matchesSuffixedZoneByNetwork(t *testing.T) {
	u := newFakeUCI()
	// A pre-existing section named grp forces GetOrCreateZone to give the
	// group's zone another name; removal must still find it by its network.
	require.NoError(t, u.AddSection("firewall", "grp", "rule"))
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, "10.102.1.5"))

	zones, _ := u.GetSections("firewall", "zone")
	require.Len(t, zones, 1)
	assert.NotEqual(t, "grp", zones[0])
	assert.True(t, macsecgroup.GroupNetworkPresent(u))

	require.NoError(t, macsecgroup.RemoveGroupNetwork(u))
	assert.Equal(t, 0, u.sectionCount("firewall", "zone"))
	assert.False(t, macsecgroup.GroupNetworkPresent(u))
	assert.True(t, u.has("firewall", "grp"), "the unrelated rule stays")
}

// addLegacyNetwork writes numbered group n's sections as earlier releases
// did: br_grpN, grpN and a zone named grpN.
func addLegacyNetwork(t *testing.T, u *fakeUCI, n int) {
	t.Helper()

	netName := macsecgroup.LegacyNetworkName(n)
	require.NoError(t, u.AddSection("network", "br_"+netName, "device"))
	require.NoError(t, u.AddSection("network", netName, "interface"))
	require.NoError(t, u.AddSection("firewall", netName, "zone"))
	require.NoError(t, u.SetType("firewall", netName, "network", uci.TypeOption, netName))
}

func TestRemoveLegacyGroupNetworks(t *testing.T) {
	u := newFakeUCI()
	addLegacyNetwork(t, u, 1)
	addLegacyNetwork(t, u, 8)
	require.NoError(t, macsecgroup.ApplyGroupNetwork(u, "10.102.1.5"))
	commits := u.commits

	removed, err := macsecgroup.RemoveLegacyGroupNetworks(u)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Equal(t, commits+1, u.commits)

	for _, s := range []string{"br_grp1", "grp1", "br_grp8", "grp8"} {
		assert.False(t, u.has("network", s), s)
	}

	assert.False(t, u.has("firewall", "grp1"))
	assert.False(t, u.has("firewall", "grp8"))
	assert.True(t, macsecgroup.GroupNetworkPresent(u), "the current group stays")

	removed, err = macsecgroup.RemoveLegacyGroupNetworks(u)
	require.NoError(t, err)
	assert.False(t, removed)
	assert.Equal(t, commits+1, u.commits, "nothing left, so no commit")
}
