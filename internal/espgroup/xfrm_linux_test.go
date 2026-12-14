package espgroup_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

func TestBasePolicies(t *testing.T) {
	ps := espgroup.BasePolicies(nodeA(), 1)
	require.Len(t, ps, 4)

	// Loopback bypasses outbound only: inbound, every local delivery is
	// routed through lo, so a bypass there would accept peers' plaintext.
	wantLo := map[netlink.Dir]int{netlink.XFRM_DIR_OUT: 1, netlink.XFRM_DIR_IN: 0}

	for _, dir := range []netlink.Dir{netlink.XFRM_DIR_OUT, netlink.XFRM_DIR_IN} {
		var bypassUDP, bypassLo int

		for _, p := range ps {
			if p.Dir != dir {
				continue
			}

			switch {
			case p.Proto == netlink.Proto(unix.IPPROTO_UDP) && p.DstPort == espgroup.Port:
				bypassUDP++
			case p.Ifindex == 1:
				bypassLo++
			default:
				continue
			}

			assert.Equal(t, espgroup.BypassPriority, p.Priority)
			assert.Empty(t, p.Tmpls)
		}

		assert.Equal(t, []int{1, wantLo[dir]}, []int{bypassUDP, bypassLo}, dir.String())
	}

	mcast := ps[3]
	assert.Equal(t, netlink.XFRM_DIR_OUT, mcast.Dir)
	assert.Equal(t, "10.41.0.1/32", mcast.Src.String())
	assert.Equal(t, "239.0.0.0/8", mcast.Dst.String())
	assertESP(t, mcast)
}

func TestPeerPolicies(t *testing.T) {
	ps := espgroup.PeerPolicies(nodeA(), nodeB())
	require.Len(t, ps, 3)

	got := make([]string, 0, len(ps))
	for _, p := range ps {
		assertESP(t, p)
		got = append(got, p.Dir.String()+" "+p.Src.String()+" "+p.Dst.String())
	}

	assert.Equal(t, []string{
		"dir out 10.41.0.1/32 10.41.3.7/32",
		"dir in 10.41.3.7/32 10.41.0.1/32",
		"dir in 10.41.3.7/32 239.0.0.0/8",
	}, got)
}

func assertESP(t *testing.T, p netlink.XfrmPolicy) {
	t.Helper()

	assert.Equal(t, espgroup.ESPPriority, p.Priority)
	require.Len(t, p.Tmpls, 1)
	assert.Equal(t, netlink.XFRM_PROTO_ESP, p.Tmpls[0].Proto)
	assert.Equal(t, netlink.XFRM_MODE_TRANSPORT, p.Tmpls[0].Mode)
	assert.Equal(t, espgroup.ReqID, p.Tmpls[0].Reqid)
}

func TestAddSA_rejectsBeforeKernel(t *testing.T) {
	key := make([]byte, espgroup.SAKeyLen)
	good := espgroup.SA{Src: nodeA(), Dst: nodeB(), Key: key, SPI: 0x100}

	for name, tc := range map[string]struct {
		sa   func() espgroup.SA
		want error
	}{
		"IPv6": {want: espgroup.ErrNotIPv4, sa: func() espgroup.SA {
			sa := good
			sa.Dst = netip.MustParseAddr("fd00::1")

			return sa
		}},
		"reserved SPI": {want: espgroup.ErrReservedSPI, sa: func() espgroup.SA {
			sa := good
			sa.SPI = 0xff

			return sa
		}},
		"short key": {sa: func() espgroup.SA {
			sa := good
			sa.Key = key[:32]

			return sa
		}},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKernel(t)

			for _, add := range []func(espgroup.SA) error{
				k.AddOutbound,
				func(sa espgroup.SA) error { return k.AddInbound(sa, 7) },
			} {
				err := add(tc.sa())
				require.Error(t, err)

				if tc.want != nil {
					assert.ErrorIs(t, err, tc.want)
				}
			}
		})
	}
}

func acquirePayload(family uint16, src, dst [4]byte) []byte {
	return tunnelAcquirePayload(family, src, dst, dst, espgroup.ESPPriority)
}

// tunnelAcquirePayload is an ACQUIRE whose template goes to peer, raised
// by a policy of the given priority.
func tunnelAcquirePayload(family uint16, src, dst, peer [4]byte, priority uint32) []byte {
	b := make([]byte, 40+2*nl.SizeofXfrmSelector+nl.SizeofXfrmLifetimeCfg+nl.SizeofXfrmLifetimeCur+16+16)
	copy(b[0:], peer[:])
	nl.NativeEndian().PutUint32(b[40+2*nl.SizeofXfrmSelector+nl.SizeofXfrmLifetimeCfg+nl.SizeofXfrmLifetimeCur:], priority)
	copy(b[40:], dst[:])
	copy(b[56:], src[:])
	nl.NativeEndian().PutUint16(b[80:], family)

	return b
}

func TestParseAcquire(t *testing.T) {
	f, ok := espgroup.ParseAcquire(acquirePayload(unix.AF_INET, [4]byte{10, 41, 0, 1}, [4]byte{239, 192, 41, 1}))
	require.True(t, ok)
	assert.Equal(t, espgroup.Flow{Src: nodeA(), Dst: group1(), Peer: group1()}, f)

	f, ok = espgroup.ParseAcquire(tunnelAcquirePayload(unix.AF_INET, [4]byte{10, 41, 0, 1}, [4]byte{1, 1, 1, 1},
		[4]byte{10, 41, 0, 9}, espgroup.TunnelPriority))
	require.True(t, ok)
	assert.Equal(t, espgroup.Flow{
		Src: nodeA(), Dst: netip.MustParseAddr("1.1.1.1"), Peer: netip.MustParseAddr("10.41.0.9"), Tunnel: true,
	}, f, "a tunnel ACQUIRE names the far end")

	_, ok = espgroup.ParseAcquire(acquirePayload(unix.AF_INET6, [4]byte{10, 41, 0, 1}, [4]byte{239, 192, 41, 1}))
	assert.False(t, ok, "IPv6")

	_, ok = espgroup.ParseAcquire(make([]byte, 81))
	assert.False(t, ok, "short")
}

func newsaPayload(t *testing.T, src netip.Addr, proto uint8, spi uint32, esn *nl.XfrmReplayStateEsn) []byte {
	t.Helper()

	info := nl.XfrmUsersaInfo{Family: nl.FAMILY_V4}
	info.Id.Proto = proto
	info.Id.Spi = nl.Swap32(spi)
	info.Saddr.FromIP(src.AsSlice())
	b := append([]byte(nil), info.Serialize()...)

	if esn != nil {
		b = append(b, nl.NewRtAttr(nl.XFRMA_REPLAY_ESN_VAL, esn.Serialize()).Serialize()...)
	}

	return b
}

func TestParseOutboundSeq(t *testing.T) {
	esn := &nl.XfrmReplayStateEsn{BmpLen: 1, OSeq: 5, OSeqHi: 1, ReplayWindow: 1}

	spi, seq, ok := espgroup.ParseOutboundSeq(newsaPayload(t, nodeA(), unix.IPPROTO_ESP, 0xdeadbeef, esn), nodeA())
	require.True(t, ok)
	assert.Equal(t, uint32(0xdeadbeef), spi)
	assert.Equal(t, uint64(1<<32|5), seq)

	for name, m := range map[string][]byte{
		"other source": newsaPayload(t, nodeB(), unix.IPPROTO_ESP, 0x100, esn),
		"not ESP":      newsaPayload(t, nodeA(), unix.IPPROTO_AH, 0x100, esn),
		"no ESN":       newsaPayload(t, nodeA(), unix.IPPROTO_ESP, 0x100, nil),
		"short":        make([]byte, 10),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, ok := espgroup.ParseOutboundSeq(m, nodeA())
			assert.False(t, ok)
		})
	}
}

func TestSetLarvalDrop(t *testing.T) {
	dir := t.TempDir()
	require.Error(t, espgroup.SetLarvalDrop(dir, false), "missing sysctl")

	p := filepath.Join(dir, "net", "core")
	require.NoError(t, os.MkdirAll(p, 0o750))

	for _, tc := range []struct {
		want string
		drop bool
	}{{drop: false, want: "0\n"}, {drop: true, want: "1\n"}} {
		require.NoError(t, espgroup.SetLarvalDrop(dir, tc.drop))

		got, err := os.ReadFile(filepath.Join(p, "xfrm_larval_drop"))
		require.NoError(t, err)
		assert.Equal(t, tc.want, string(got))
	}
}

func newKernel(t *testing.T) *espgroup.Kernel {
	t.Helper()

	k, err := espgroup.NewKernel()
	require.NoError(t, err)
	t.Cleanup(k.Close)

	return k
}

func TestCoverPolicies(t *testing.T) {
	assert.Empty(t, espgroup.CoverPolicies(nodeA(), nil), "no cover, no policies")

	ps := espgroup.CoverPolicies(nodeA(), []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")})
	require.Len(t, ps, 4)

	// The node's own address sits in its block: its traffic to itself
	// must not be required to be ESP.
	self := ps[0]
	assert.Equal(t, netlink.XFRM_DIR_IN, self.Dir)
	assert.Equal(t, "10.41.0.1/32", self.Src.String())
	assert.Equal(t, "10.41.0.1/32", self.Dst.String())
	assert.Equal(t, espgroup.BypassPriority, self.Priority)
	assert.Empty(t, self.Tmpls)

	got := make([]string, 0, len(ps)-1)
	for _, p := range ps[1:] {
		assertESP(t, p)
		got = append(got, p.Dir.String()+" "+p.Src.String()+" "+p.Dst.String())
	}

	assert.Equal(t, []string{
		"dir out 10.41.0.1/32 10.41.0.0/20",
		"dir in 10.41.0.0/20 10.41.0.1/32",
		"dir in 10.41.0.0/20 239.0.0.0/8",
	}, got)
}

func TestParseInboundSeq(t *testing.T) {
	esn := &nl.XfrmReplayStateEsn{BmpLen: 1, OSeq: 9, Seq: 7, SeqHi: 2, ReplayWindow: 32}

	payload := func(src netip.Addr, proto uint8, reqid uint32, esn *nl.XfrmReplayStateEsn) []byte {
		info := nl.XfrmUsersaInfo{Family: nl.FAMILY_V4, Reqid: reqid}
		info.Id.Proto = proto
		info.Id.Spi = nl.Swap32(0xdeadbeef)
		info.Id.Daddr.FromIP(nodeA().AsSlice())
		info.Saddr.FromIP(src.AsSlice())
		b := append([]byte(nil), info.Serialize()...)

		if esn != nil {
			b = append(b, nl.NewRtAttr(nl.XFRMA_REPLAY_ESN_VAL, esn.Serialize()).Serialize()...)
		}

		return b
	}

	id, seq, ok := espgroup.ParseInboundSeq(payload(nodeB(), unix.IPPROTO_ESP, espgroup.ReqID, esn), nodeA())
	require.True(t, ok)
	assert.Equal(t, espgroup.SAID{Src: nodeB(), Dst: nodeA(), SPI: 0xdeadbeef}, id)
	assert.Equal(t, uint64(2<<32|7), seq, "the received sequence, not the output one")

	_, _, ok = espgroup.ParseInboundSeq(payload(nodeB(), unix.IPPROTO_ESP, espgroup.TunnelReqID, esn), nodeA())
	assert.True(t, ok, "a gateway tunnel SA is ours too")

	for name, m := range map[string][]byte{
		"own outbound SA": payload(nodeA(), unix.IPPROTO_ESP, espgroup.ReqID, esn),
		"other reqid":     payload(nodeB(), unix.IPPROTO_ESP, 77, esn),
		"not ESP":         payload(nodeB(), unix.IPPROTO_AH, espgroup.ReqID, esn),
		"no ESN":          payload(nodeB(), unix.IPPROTO_ESP, espgroup.ReqID, nil),
		"short":           make([]byte, 10),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, ok := espgroup.ParseInboundSeq(m, nodeA())
			assert.False(t, ok)
		})
	}
}

func TestGuardPolicies(t *testing.T) {
	g := espgroup.Guard{
		Mesh:  netip.MustParsePrefix("10.41.5.0/16"), // masked by GuardPolicies
		Block: netip.MustParsePrefix("10.41.0.0/20"),
		Local: netip.MustParseAddr("10.41.3.7"),
	}

	ps, err := espgroup.GuardPolicies(g, 1)
	require.NoError(t, err)

	base := espgroup.BasePolicies(g.Local, 1)

	require.Len(t, ps, 7)

	// The daemon's bypasses, identical, so its install replaces them in
	// place and its prune keeps them.
	for i := range 3 {
		assert.Equal(t, base[i].String(), ps[i].String())
	}

	self := ps[3]
	assert.Equal(t, netlink.XFRM_DIR_IN, self.Dir)
	assert.Equal(t, "10.41.3.7/32", self.Src.String())
	assert.Equal(t, "10.41.3.7/32", self.Dst.String())
	assert.Equal(t, espgroup.BypassPriority, self.Priority)

	got := make([]string, 0, 3)

	for _, p := range ps[4:] {
		assert.Equal(t, netlink.XFRM_POLICY_BLOCK, p.Action)
		assert.Equal(t, espgroup.GuardPriority, p.Priority)
		assert.Empty(t, p.Tmpls)
		got = append(got, p.Dir.String()+" "+p.Src.String()+" "+p.Dst.String())
	}

	assert.Equal(t, []string{
		"dir out 10.41.0.0/16 10.41.0.0/20",
		"dir out 10.41.0.0/16 239.0.0.0/8",
		"dir in 10.41.0.0/20 0.0.0.0/0",
	}, got)

	// No local address: no self bypass.
	g.Local = netip.Addr{}
	ps, err = espgroup.GuardPolicies(g, 1)
	require.NoError(t, err)
	assert.Len(t, ps, 6)

	for name, bad := range map[string]espgroup.Guard{
		"no mesh":    {Block: g.Block},
		"no block":   {Mesh: g.Mesh},
		"IPv6 mesh":  {Mesh: netip.MustParsePrefix("fd00::/64"), Block: g.Block},
		"IPv6 local": {Mesh: g.Mesh, Block: g.Block, Local: netip.MustParseAddr("fd00::1")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := espgroup.GuardPolicies(bad, 1)
			assert.ErrorIs(t, err, espgroup.ErrNotIPv4)
		})
	}
}

// policyLine renders a policy for comparison: direction, selector,
// priority, action or tunnel template, and interface when set.
func policyLine(p netlink.XfrmPolicy) string {
	s := p.Dir.String() + " " + p.Src.String() + " " + p.Dst.String()

	switch {
	case p.Action == netlink.XFRM_POLICY_BLOCK:
		s += " block"
	case len(p.Tmpls) == 1:
		tm := p.Tmpls[0]
		if tm.Mode != netlink.XFRM_MODE_TUNNEL || tm.Reqid != espgroup.TunnelReqID || tm.Proto != netlink.XFRM_PROTO_ESP {
			return s + " bad template"
		}

		s += " tunnel " + tm.Src.String() + ">" + tm.Dst.String()
	case len(p.Tmpls) == 0:
		s += " allow"
	}

	if p.Ifindex != 0 {
		s += " if"
	}

	switch p.Priority {
	case espgroup.ClientPriority:
		s += " @client"
	case espgroup.TunnelPriority:
		s += " @tunnel"
	case espgroup.GatewayBlockPriority:
		s += " @gwblock"
	default:
		s += " @other"
	}

	return s
}

func policyLines(ps []netlink.XfrmPolicy) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, policyLine(p))
	}

	return out
}

func TestFollowerPolicies(t *testing.T) {
	mesh := netip.MustParsePrefix("10.41.0.0/16")
	gw := netip.MustParseAddr("10.41.0.9")
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}

	ps := espgroup.FollowerPolicies(nodeA(), mesh, 7, gw, lan)
	assert.Equal(t, []string{
		"dir out 10.41.0.1/32 10.41.0.0/16 allow @client",
		"dir in 10.41.0.0/16 10.41.0.1/32 allow @client",
		"dir out 10.41.0.1/32 224.0.0.0/4 allow @client",
		"dir out 10.41.0.1/32 255.255.255.255/32 allow @client",
		"dir in 192.168.1.0/24 10.41.0.1/32 allow @client",
		"dir out 10.41.0.1/32 0.0.0.0/0 tunnel 10.41.0.1>10.41.0.9 if @tunnel",
		"dir in 0.0.0.0/0 10.41.0.1/32 tunnel 10.41.0.9>10.41.0.1 @tunnel",
	}, policyLines(ps))
	assert.Equal(t, 7, ps[5].Ifindex, "the tunnel takes only what is routed into the mesh")

	// No gateway: the same selectors block, so a later gateway replaces
	// them in place.
	ps = espgroup.FollowerPolicies(nodeA(), mesh, 7, netip.Addr{}, nil)
	assert.Equal(t, []string{
		"dir out 10.41.0.1/32 10.41.0.0/16 allow @client",
		"dir in 10.41.0.0/16 10.41.0.1/32 allow @client",
		"dir out 10.41.0.1/32 224.0.0.0/4 allow @client",
		"dir out 10.41.0.1/32 255.255.255.255/32 allow @client",
		"dir out 10.41.0.1/32 0.0.0.0/0 block if @tunnel",
		"dir in 0.0.0.0/0 10.41.0.1/32 block @tunnel",
	}, policyLines(ps))
}

func TestGatewayPolicies(t *testing.T) {
	ps := espgroup.GatewayPolicies(netip.MustParsePrefix("10.41.0.0/20"))
	assert.Equal(t, []string{
		"dir in 10.41.0.0/20 224.0.0.0/4 allow @client",
		"dir in 10.41.0.0/20 255.255.255.255/32 allow @client",
		"dir out 0.0.0.0/0 10.41.0.0/20 block @gwblock",
		"dir fwd 10.41.0.0/20 0.0.0.0/0 block @gwblock",
		"dir in 10.41.0.0/20 0.0.0.0/0 block @gwblock",
	}, policyLines(ps))
}

func TestFollowerTunnelPolicies(t *testing.T) {
	ps := espgroup.FollowerTunnelPolicies(netip.MustParseAddr("10.41.0.9"), nodeB())
	assert.Equal(t, []string{
		"dir fwd 10.41.3.7/32 0.0.0.0/0 tunnel 10.41.3.7>10.41.0.9 @tunnel",
		"dir in 10.41.3.7/32 0.0.0.0/0 tunnel 10.41.3.7>10.41.0.9 @tunnel",
		"dir out 0.0.0.0/0 10.41.3.7/32 tunnel 10.41.0.9>10.41.3.7 @tunnel",
	}, policyLines(ps))
}

// The gateway tunnel sits between ESP (nodes win) and the guard, and the
// gateway's blocks lose to its followers' tunnels.
func TestTunnelPriorityOrder(t *testing.T) {
	assert.Less(t, espgroup.ESPPriority, espgroup.ClientPriority)
	assert.Less(t, espgroup.ClientPriority, espgroup.TunnelPriority)
	assert.Less(t, espgroup.TunnelPriority, espgroup.GatewayBlockPriority)
	assert.Less(t, espgroup.GatewayBlockPriority, espgroup.GuardPriority)
}
