package mind_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/mind"
)

// Cross-check vectors from the mesh emulator. They were computed by running
// openmanet-mesh-emulation/src/meshemu/meshinfo.py itself (slot_of, _score
// and rendezvous, with MACs as mac.hex()), so the two implementations
// agree. Gateway-space values use the same formula with the "G" tag:
// blake2b(f"G{slot}/{mac}".encode(), digest_size=8), and
// blake2b(mac.encode(), digest_size=4) mod 128.
func firstChoiceVectors() []struct {
	mac     string
	node    uint32
	gateway uint32
} {
	return []struct {
		mac     string
		node    uint32
		gateway uint32
	}{
		{"020000000001", 3502, 10},
		{"02aabbccddee", 3005, 53},
		{"deadbeef0001", 1121, 13},
		{"0242ac110002", 1015, 3},
		{"fefefefefefe", 718, 26},
		{"000000000000", 99, 75},
	}
}

func scoreVectors() []struct {
	space mind.Space
	slot  uint32
	mac   string
	score uint64
} {
	return []struct {
		space mind.Space
		slot  uint32
		mac   string
		score uint64
	}{
		{mind.SpaceNode, 0, "020000000001", 3286363407237028098},
		{mind.SpaceNode, 0, "02aabbccddee", 9282377420588275478},
		{mind.SpaceNode, 0, "deadbeef0001", 12586288945122880341},
		{mind.SpaceNode, 42, "020000000001", 18144725866846821487},
		{mind.SpaceNode, 42, "02aabbccddee", 3324454289100320777},
		{mind.SpaceNode, 42, "deadbeef0001", 13097019355862507315},
		{mind.SpaceNode, 3555, "020000000001", 14235571834296573604},
		{mind.SpaceNode, 3555, "02aabbccddee", 12162321752142335097},
		{mind.SpaceNode, 3555, "deadbeef0001", 7851453727620665520},
		{mind.SpaceGateway, 0, "020000000001", 2420669648699973943},
		{mind.SpaceGateway, 0, "02aabbccddee", 17361689830859072393},
		{mind.SpaceGateway, 0, "deadbeef0001", 11525773398771761134},
		{mind.SpaceGateway, 5, "020000000001", 653685189516393914},
		{mind.SpaceGateway, 5, "02aabbccddee", 2227570411250491257},
		{mind.SpaceGateway, 5, "deadbeef0001", 7361769042840192553},
		{mind.SpaceGateway, 127, "020000000001", 18035725743960477311},
		{mind.SpaceGateway, 127, "02aabbccddee", 8168532214042455195},
		{mind.SpaceGateway, 127, "deadbeef0001", 13419887618444081471},
	}
}

// meshinfo.rendezvous(slot, all six, macs, 6) for the six MACs above.
func rankVectors() map[uint32][]string {
	return map[uint32][]string{
		42:   {"020000000001", "000000000000", "0242ac110002", "deadbeef0001", "fefefefefefe", "02aabbccddee"},
		1000: {"deadbeef0001", "02aabbccddee", "0242ac110002", "000000000000", "fefefefefefe", "020000000001"},
	}
}

func macsOf(t *testing.T, hexes ...string) []mind.MAC {
	t.Helper()

	out := make([]mind.MAC, len(hexes))
	for i, h := range hexes {
		out[i] = mustMAC(t, h[0:2]+":"+h[2:4]+":"+h[4:6]+":"+h[6:8]+":"+h[8:10]+":"+h[10:12])
	}

	return out
}

func TestFirstChoice_emulatorVectors(t *testing.T) {
	for _, v := range firstChoiceVectors() {
		mac := macsOf(t, v.mac)[0]

		got, err := mind.FirstChoice(mind.SpaceNode, mac)
		require.NoError(t, err)
		assert.Equal(t, v.node, got, "node %s", v.mac)

		got, err = mind.FirstChoice(mind.SpaceGateway, mac)
		require.NoError(t, err)
		assert.Equal(t, v.gateway, got, "gateway %s", v.mac)
	}

	_, err := mind.FirstChoice(0, mind.MAC{2})
	require.ErrorIs(t, err, mind.ErrSpace)
}

// TestNextChoice_vectors pins NextChoice to its formula, computed in Python:
// blake2b(f"next/{tag}{lost}/{mac}".encode(), digest_size=4) mod the space
// size, with tag "" for node slots and "G" for gateway slots.
func TestNextChoice_vectors(t *testing.T) {
	vectors := []struct {
		space mind.Space
		lost  uint32
		mac   string
		want  uint32
	}{
		{mind.SpaceNode, 140, "020000000001", 3326},
		{mind.SpaceNode, 0, "020000000001", 2237},
		{mind.SpaceNode, 140, "02000000000a", 2133},
		{mind.SpaceNode, 0, "02000000000a", 3043},
		{mind.SpaceGateway, 5, "020000000001", 50},
	}

	for _, v := range vectors {
		got, err := mind.NextChoice(v.space, v.lost, macsOf(t, v.mac)[0])
		require.NoError(t, err)
		assert.Equal(t, v.want, got, "%s %d %s", v.space, v.lost, v.mac)
	}

	_, err := mind.NextChoice(0, 1, mind.MAC{2})
	require.ErrorIs(t, err, mind.ErrSpace)
}

// TestNextChoice_neverTheLostSlot checks every lost slot in both spaces: the
// next choice is in range and is never the slot just lost.
func TestNextChoice_neverTheLostSlot(t *testing.T) {
	mac := macsOf(t, "020000000001")[0]

	for _, space := range []mind.Space{mind.SpaceNode, mind.SpaceGateway} {
		for lost := range space.Size() {
			got, err := mind.NextChoice(space, lost, mac)
			require.NoError(t, err)
			require.Less(t, got, space.Size())
			require.NotEqual(t, lost, got, "%s %d", space, lost)
		}
	}
}

func TestScore_emulatorVectors(t *testing.T) {
	for _, v := range scoreVectors() {
		mac := macsOf(t, v.mac)[0]
		assert.Equal(t, v.score, mind.Score(v.space, v.slot, mac), "%s %d %s", v.space, v.slot, v.mac)
	}
}

func TestRank_emulatorVectors(t *testing.T) {
	vectors := firstChoiceVectors()
	all := macsOf(t, vectors[0].mac, vectors[1].mac, vectors[2].mac, vectors[3].mac, vectors[4].mac, vectors[5].mac)

	for slot, want := range rankVectors() {
		// Self is any one of the six; the rest are its originators, listed
		// twice to check duplicates count once.
		self := all[3]
		originators := append(append([]mind.MAC{}, all...), all...)

		assert.Equal(t, macsOf(t, want...), mind.Rank(mind.SpaceNode, slot, self, originators), "slot %d", slot)
	}
}

func TestRendezvousFor_selfRule(t *testing.T) {
	// Slot 1000 ranks: deadbeef0001, 02aabbccddee, 0242ac110002,
	// 000000000000, fefefefefefe, 020000000001.
	ranked := macsOf(t, rankVectors()[1000]...)
	others := func(self mind.MAC) []mind.MAC {
		var out []mind.MAC

		for _, m := range ranked {
			if m != self {
				out = append(out, m)
			}
		}

		return out
	}

	t.Run("top of the pair", func(t *testing.T) {
		r := mind.RendezvousFor(mind.SpaceNode, 1000, ranked[0], others(ranked[0]))
		assert.Equal(t, ranked[:2], r.Pair)
		assert.True(t, r.SelfInPair)
		assert.Equal(t, []mind.MAC{ranked[1], ranked[2]}, r.Targets, "other member and third-ranked")
	})

	t.Run("second of the pair", func(t *testing.T) {
		r := mind.RendezvousFor(mind.SpaceNode, 1000, ranked[1], others(ranked[1]))
		assert.True(t, r.SelfInPair)
		assert.Equal(t, []mind.MAC{ranked[0], ranked[2]}, r.Targets)
	})

	t.Run("third", func(t *testing.T) {
		r := mind.RendezvousFor(mind.SpaceNode, 1000, ranked[2], others(ranked[2]))
		assert.False(t, r.SelfInPair)
		assert.Equal(t, ranked[:2], r.Targets, "both members of the pair")
	})

	t.Run("outside the top three", func(t *testing.T) {
		r := mind.RendezvousFor(mind.SpaceNode, 1000, ranked[5], others(ranked[5]))
		assert.False(t, r.SelfInPair)
		assert.Equal(t, ranked[:2], r.Targets)
	})

	t.Run("no originators", func(t *testing.T) {
		r := mind.RendezvousFor(mind.SpaceNode, 1000, ranked[3], nil)
		assert.Equal(t, ranked[3:4], r.Pair)
		assert.True(t, r.SelfInPair)
		assert.Empty(t, r.Targets)
	})

	t.Run("one originator", func(t *testing.T) {
		r := mind.RendezvousFor(mind.SpaceNode, 1000, ranked[3], ranked[5:6])
		assert.True(t, r.SelfInPair)
		assert.Equal(t, ranked[5:6], r.Targets)
	})
}

func mustSubnet(t *testing.T, s string) mind.Subnet {
	t.Helper()

	n, err := mind.NewSubnet(netip.MustParsePrefix(s))
	require.NoError(t, err)

	return n
}

func TestNewSubnet(t *testing.T) {
	for _, bad := range []string{"10.41.0.0/24", "10.41.0.0/8", "fd00::/16"} {
		_, err := mind.NewSubnet(netip.MustParsePrefix(bad))
		require.ErrorIs(t, err, mind.ErrMeshSubnet, bad)
	}

	_, err := mind.NewSubnet(netip.Prefix{})
	require.ErrorIs(t, err, mind.ErrMeshSubnet)

	assert.Equal(t, netip.MustParsePrefix("10.41.0.0/16"), mustSubnet(t, "10.41.7.9/16").Prefix(), "host bits cleared")
}

func TestSubnet_addresses(t *testing.T) {
	n := mustSubnet(t, "10.41.0.0/16")

	tests := []struct {
		space     mind.Space
		slot      uint32
		addr      string
		dhcpStart int
		dhcpAddr  string
	}{
		{mind.SpaceGateway, 0, "10.41.0.1", 239 << 8, "10.41.239.0"},
		{mind.SpaceGateway, 1, "10.41.0.2", 239<<8 + 16, "10.41.239.16"},
		{mind.SpaceGateway, 127, "10.41.0.128", 246<<8 + 240, "10.41.246.240"},
		{mind.SpaceNode, 0, "10.41.1.1", 16 << 8, "10.41.16.0"},
		{mind.SpaceNode, 253, "10.41.1.254", 16<<8 + 16*253, "10.41.31.208"},
		{mind.SpaceNode, 254, "10.41.2.1", 16<<8 + 16*254, "10.41.31.224"},
		{mind.SpaceNode, 3555, "10.41.14.254", 238<<8 + 48, "10.41.238.48"},
	}

	for _, tc := range tests {
		addr, err := n.Address(tc.space, tc.slot)
		require.NoError(t, err)
		assert.Equal(t, tc.addr, addr.String(), "%s %d", tc.space, tc.slot)

		start, err := n.DHCPStart(tc.space, tc.slot)
		require.NoError(t, err)
		assert.Equal(t, tc.dhcpStart, start, "%s %d", tc.space, tc.slot)

		startAddr, err := n.DHCPStartAddr(tc.space, tc.slot)
		require.NoError(t, err)
		assert.Equal(t, tc.dhcpAddr, startAddr.String())

		space, slot, ok := n.SlotOf(addr)
		require.True(t, ok, tc.addr)
		assert.Equal(t, tc.space, space)
		assert.Equal(t, tc.slot, slot)
	}

	other := mustSubnet(t, "172.16.0.0/16")
	addr, err := other.Address(mind.SpaceNode, 254)
	require.NoError(t, err)
	assert.Equal(t, "172.16.2.1", addr.String(), "relative to the configured subnet")
}

func TestSubnet_windowsDoNotOverlap(t *testing.T) {
	n := mustSubnet(t, "10.41.0.0/16")

	lastNode, err := n.DHCPStart(mind.SpaceNode, mind.NodeSlots-1)
	require.NoError(t, err)
	firstGW, err := n.DHCPStart(mind.SpaceGateway, 0)
	require.NoError(t, err)
	lastGW, err := n.DHCPStart(mind.SpaceGateway, mind.GatewaySlots-1)
	require.NoError(t, err)

	assert.Less(t, lastNode+mind.DHCPLeases-1, firstGW, "node windows end below gateway windows")
	assert.Less(t, lastGW+mind.DHCPLeases-1, 254<<8, "gateway windows end below the bootstrap range")
}

func TestSubnet_nodeBlock(t *testing.T) {
	n := mustSubnet(t, "10.41.0.0/16")
	block := n.NodeBlock()

	assert.Equal(t, netip.MustParsePrefix("10.41.0.0/20"), block)

	for _, sp := range []struct {
		space mind.Space
		size  uint32
	}{{mind.SpaceGateway, mind.GatewaySlots}, {mind.SpaceNode, mind.NodeSlots}} {
		for slot := range sp.size {
			addr, err := n.Address(sp.space, slot)
			require.NoError(t, err)
			require.True(t, block.Contains(addr), "%s %d address %s inside", sp.space, slot, addr)

			first, err := n.DHCPStartAddr(sp.space, slot)
			require.NoError(t, err)
			require.False(t, block.Contains(first), "%s %d DHCP window %s outside", sp.space, slot, first)
		}
	}

	assert.Equal(t, netip.MustParsePrefix("172.16.0.0/20"), mustSubnet(t, "172.16.0.0/16").NodeBlock(),
		"relative to the configured subnet")
	assert.False(t, mind.Subnet{}.NodeBlock().IsValid(), "zero Subnet")
}

func TestSubnet_rangeErrors(t *testing.T) {
	n := mustSubnet(t, "10.41.0.0/16")

	_, err := n.Address(mind.SpaceGateway, mind.GatewaySlots)
	require.ErrorIs(t, err, mind.ErrSlotRange)
	_, err = n.Address(mind.SpaceNode, mind.NodeSlots)
	require.ErrorIs(t, err, mind.ErrSlotRange)
	_, err = n.DHCPStart(0, 0)
	require.ErrorIs(t, err, mind.ErrSpace)

	_, err = mind.Subnet{}.Address(mind.SpaceNode, 0)
	require.ErrorIs(t, err, mind.ErrMeshSubnet)
}

func TestSubnet_slotOfOutsideRanges(t *testing.T) {
	n := mustSubnet(t, "10.41.0.0/16")

	for _, s := range []string{
		"10.41.0.0", "10.41.0.129", "10.41.0.255", // gateway range edges
		"10.41.1.0", "10.41.1.255", "10.41.14.255", "10.41.15.1", // node range edges
		"10.41.254.17",      // wizard bootstrap
		"10.41.100.5",       // ALFRED random third octet
		"10.42.1.1",         // another subnet
		"::ffff:10.41.99.1", // mapped, outside both ranges
	} {
		_, _, ok := n.SlotOf(netip.MustParseAddr(s))
		assert.False(t, ok, s)
	}

	space, slot, ok := n.SlotOf(netip.MustParseAddr("::ffff:10.41.1.2"))
	require.True(t, ok, "IPv4-mapped addresses are unmapped")
	assert.Equal(t, mind.SpaceNode, space)
	assert.Equal(t, uint32(1), slot)
}
