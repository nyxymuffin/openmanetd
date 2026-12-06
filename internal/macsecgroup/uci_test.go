package macsecgroup_test

import (
	"testing"

	"github.com/digineo/go-uci/v2"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttachToMeshBridge(t *testing.T) {
	u := newFakeUCI()
	u.addMeshBridge()

	changed, err := macsecgroup.AttachToMeshBridge(u, "br-ahwlan", "bat0")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, []string{"eth0", "eth1", "macsec-grp"}, u.meshPorts(),
		"the group link replaces bat0; local ports stay")
	assert.True(t, macsecgroup.MeshBridgeHasGroup(u, "br-ahwlan"))
	assert.Equal(t, 1, u.commits)

	changed, err = macsecgroup.AttachToMeshBridge(u, "br-ahwlan", "bat0")
	require.NoError(t, err)
	assert.False(t, changed, "already attached")
	assert.Equal(t, 1, u.commits, "no change, no commit")
}

func TestDetachFromMeshBridge(t *testing.T) {
	u := newFakeUCI()
	u.addMeshBridge()

	_, err := macsecgroup.AttachToMeshBridge(u, "br-ahwlan", "bat0")
	require.NoError(t, err)

	changed, err := macsecgroup.DetachFromMeshBridge(u, "br-ahwlan", "bat0")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, []string{"eth0", "eth1", "bat0"}, u.meshPorts(), "bat0 back, the radio is on the plain mesh")
	assert.False(t, macsecgroup.MeshBridgeHasGroup(u, "br-ahwlan"))

	changed, err = macsecgroup.DetachFromMeshBridge(u, "br-ahwlan", "bat0")
	require.NoError(t, err)
	assert.False(t, changed, "already detached")
}

func TestAttachToMeshBridge_noBridge(t *testing.T) {
	u := newFakeUCI()

	_, err := macsecgroup.AttachToMeshBridge(u, "br-ahwlan", "bat0")
	require.ErrorIs(t, err, macsecgroup.ErrNoMeshBridge)
	assert.False(t, macsecgroup.MeshBridgeHasGroup(u, "br-ahwlan"))
}

// addLegacyNetwork writes sections as an earlier layout did: interface
// netName, bridge section br and a zone named netName.
func addLegacyNetwork(t *testing.T, u *fakeUCI, netName, br string) {
	t.Helper()

	require.NoError(t, u.AddSection("network", br, "device"))
	require.NoError(t, u.AddSection("network", netName, "interface"))
	require.NoError(t, u.AddSection("firewall", netName, "zone"))
	require.NoError(t, u.SetType("firewall", netName, "network", uci.TypeOption, netName))
}

func TestRemoveLegacyGroupNetworks(t *testing.T) {
	u := newFakeUCI()
	u.addMeshBridge()
	addLegacyNetwork(t, u, "grp1", "br_grp1")
	addLegacyNetwork(t, u, "grp8", "br_grp8")
	addLegacyNetwork(t, u, "grp", "br_grp")

	removed, err := macsecgroup.RemoveLegacyGroupNetworks(u)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Equal(t, 1, u.commits)

	for _, s := range []string{"br_grp1", "grp1", "br_grp8", "grp8", "br_grp", "grp"} {
		assert.False(t, u.has("network", s), s)
	}

	for _, z := range []string{"grp1", "grp8", "grp"} {
		assert.False(t, u.has("firewall", z), z)
	}

	assert.True(t, u.has("network", "ahwlan_dev"), "the mesh bridge stays")

	removed, err = macsecgroup.RemoveLegacyGroupNetworks(u)
	require.NoError(t, err)
	assert.False(t, removed)
	assert.Equal(t, 1, u.commits, "nothing left, so no commit")
}

func TestRemoveLegacyGroupNetworks_matchesSuffixedZoneByNetwork(t *testing.T) {
	u := newFakeUCI()
	// GetOrCreateZone named the zone grp1 when "grp" was taken; it must
	// still be found by its network.
	require.NoError(t, u.AddSection("firewall", "grp", "rule"))
	require.NoError(t, u.AddSection("network", "grp", "interface"))
	require.NoError(t, u.AddSection("firewall", "grp_zone", "zone"))
	require.NoError(t, u.SetType("firewall", "grp_zone", "network", uci.TypeOption, "grp"))

	removed, err := macsecgroup.RemoveLegacyGroupNetworks(u)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Equal(t, 0, u.sectionCount("firewall", "zone"))
	assert.True(t, u.has("firewall", "grp"), "the unrelated rule stays")
}
