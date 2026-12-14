//go:build integration

package espgroup_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

// bypassUDP opens a UDP socket on local whose own xfrm policy lets what it
// sends out in clear, whatever the namespace's policies say: an attacker on
// the mesh, or a misbehaving node, sending plaintext.
func bypassUDP(t *testing.T, local netip.Addr) *net.UDPConn {
	t.Helper()

	info := nl.XfrmUserpolicyInfo{Dir: uint8(netlink.XFRM_DIR_OUT)}
	info.Sel.Family = nl.FAMILY_V4 // the kernel refuses an unspecified family
	info.Lft.SoftByteLimit, info.Lft.HardByteLimit = nl.XFRM_INF, nl.XFRM_INF
	info.Lft.SoftPacketLimit, info.Lft.HardPacketLimit = nl.XFRM_INF, nl.XFRM_INF

	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var setErr error

		if err := c.Control(func(fd uintptr) {
			setErr = unix.SetsockoptString(int(fd), unix.IPPROTO_IP, unix.IP_XFRM_POLICY, string(info.Serialize()))
		}); err != nil {
			return fmt.Errorf("socket control: %w", err)
		}

		if setErr != nil {
			return fmt.Errorf("bypass policy: %w", setErr)
		}

		return nil
	}}

	pc, err := lc.ListenPacket(t.Context(), "udp4", netip.AddrPortFrom(local, 0).String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() }) // test teardown

	conn, ok := pc.(*net.UDPConn)
	require.True(t, ok)

	return conn
}

func setForwarding(t *testing.T) {
	t.Helper()
	require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o600))
}

func linkPair(t *testing.T, a, b string, bNS int) {
	t.Helper()

	require.NoError(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}))

	peer, err := netlink.LinkByName(b)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, bNS))
}

func addRoute(t *testing.T, dst string, gw netip.Addr, dev string) {
	t.Helper()

	l, err := netlink.LinkByName(dev)
	require.NoError(t, err)

	rt := &netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.IP(gw.AsSlice())}

	if dst != "" {
		_, n, parseErr := net.ParseCIDR(dst)
		require.NoError(t, parseErr)

		rt.Dst = n
	}

	require.NoError(t, netlink.RouteAdd(rt))
}

// pollRecv reads one datagram with body from rx within wait, sending with
// send first and then every 50 ms. Sockets are made before polling, so
// this runs on any thread.
func pollRecv(rx *net.UDPConn, send func(), body string, wait time.Duration) bool {
	buf := make([]byte, 64)
	end := time.Now().Add(wait)

	for time.Now().Before(end) {
		send()

		_ = rx.SetReadDeadline(time.Now().Add(50 * time.Millisecond)) // poll
		n, _, err := rx.ReadFromUDPAddrPort(buf)

		if err == nil && string(buf[:n]) == body {
			return true
		}
	}

	return false
}

func drain(rx *net.UDPConn) {
	buf := make([]byte, 64)

	for {
		_ = rx.SetReadDeadline(time.Now().Add(20 * time.Millisecond)) // drain
		if _, _, err := rx.ReadFromUDPAddrPort(buf); err != nil {
			return
		}
	}
}

// TestDaemon_gatewayTunnel runs a follower F and its gateway G joined by a
// mesh veth, and an internet host I behind G. F's traffic to I goes in an
// ESP tunnel to G, which forwards it; I's replies come back tunneled.
// Plaintext a node without the key sends through G is dropped there, and
// plaintext from outside the mesh reaches F only from F's own networks.
// With no gateway F blocks its internet traffic instead of sending it in
// clear.
func TestDaemon_gatewayTunnel(t *testing.T) {
	runtime.LockOSThread()

	nsF, nsG, nsI := newNetnsFD(t), newNetnsFD(t), newNetnsFD(t)

	var (
		f     = netip.MustParseAddr("10.41.3.7")
		g     = netip.MustParseAddr("10.41.0.9")
		gWAN  = netip.MustParseAddr("192.0.2.1")
		inet  = netip.MustParseAddr("192.0.2.2")
		rogue = netip.MustParseAddr("10.41.5.5") // a node block address with no daemon
		lanG  = netip.MustParseAddr("198.51.100.7")
		mesh  = netip.MustParsePrefix("10.41.0.0/16")
		block = netip.MustParsePrefix("10.41.0.0/20")
	)

	cak := make([]byte, espgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(i)
	}

	cfg := func(local netip.Addr, iface string) espgroup.Config {
		return espgroup.Config{
			Peers:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
			Cover:        []netip.Prefix{block},
			Mesh:         mesh,
			Log:          zerolog.Nop(),
			CAK:          cak,
			Local:        local,
			CaptureIface: iface,
			Group:        testGID(),
		}
	}

	// G: mesh veth to F, WAN veth to I, forwarding on, and an address on
	// F's LAN subnet to send from.
	setNetns(t, nsG)
	linkPair(t, "mesh0", "mesh1", nsF)
	linkPair(t, "wan0", "wan1", nsI)
	upWithAddr(t, "mesh0", "10.41.0.9/16")
	upWithAddr(t, "wan0", "192.0.2.1/24")
	upWithAddr(t, "lo", "198.51.100.7/32")
	setForwarding(t)

	// I: a route back to the mesh through G (masquerade would hide F; the
	// policies see the same path either way).
	setNetns(t, nsI)
	upWithAddr(t, "wan1", "192.0.2.2/24")
	addRoute(t, "10.41.0.0/16", gWAN, "wan1")

	fromF, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(inet, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fromF.Close() }) // test teardown

	toF, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(f, 9998)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = toF.Close() }) // test teardown

	// F: mesh veth with a default route through G, a LAN, and the rogue
	// address beside its own.
	setNetns(t, nsF)
	upWithAddr(t, "mesh1", "10.41.3.7/16")
	require.NoError(t, netlink.AddrAdd(mustLink(t, "mesh1"), mustAddr(t, "10.41.5.5/32")))
	require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lan0"}}))
	upWithAddr(t, "lan0", "198.51.100.1/24")
	addRoute(t, "", g, "mesh1")

	atF, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(f, 9998)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = atF.Close() }) // test teardown

	fToI, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(f, 0)),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(inet, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fToI.Close() }) // test teardown

	rogueToI := bypassUDP(t, rogue)
	fPlainToI := bypassUDP(t, f)

	var df, dg espgroup.Daemon

	df.SetGateway(espgroup.GatewayRole{Via: g})
	require.NoError(t, df.Start(t.Context(), cfg(f, "mesh1")))
	t.Cleanup(func() { _ = df.Stop() }) // test teardown

	lan := kernelPolicyLines(t)
	assert.Contains(t, lan, "in 198.51.100.0/24>10.41.3.7/32 allow", "F's LAN is let through to it")

	setNetns(t, nsG)

	gToF := bypassUDP(t, gWAN)
	lanToF := bypassUDP(t, lanG)

	dg.SetGateway(espgroup.GatewayRole{Self: true})
	require.NoError(t, dg.Start(t.Context(), cfg(g, "mesh0")))
	t.Cleanup(func() { _ = dg.Stop() }) // test teardown

	send := func(c *net.UDPConn, body string) func() {
		return func() { _, _ = c.Write([]byte(body)) } // held or dropped until the SA exists
	}

	sendTo := func(c *net.UDPConn, to netip.AddrPort, body string) func() {
		return func() { _, _ = c.WriteToUDPAddrPort([]byte(body), to) } // dropped is what some checks expect
	}

	// F to the internet, through the tunnel.
	if !pollRecv(fromF, send(fToI, "out"), "out", 5*time.Second) {
		dumpNS(t, "F", nsF, &df)
		dumpNS(t, "G", nsG, &dg)
		t.FailNow()
	}

	sf, sg := df.Stats(), dg.Stats()
	assert.Equal(t, g, sf.Via)
	assert.True(t, sg.Gateway)
	assert.Positive(t, sf.Tunnels, "F holds a tunnel SA")
	assert.Positive(t, sg.Tunnels, "G holds F's tunnel SA")

	// The internet back to F, tunneled by G.
	require.True(t, pollRecv(atF, send(toF, "back"), "back", 5*time.Second), "I reaches F through G")

	// A node block address without the key: G blocks forwarding it.
	drain(fromF)
	assert.False(t, pollRecv(fromF, sendTo(rogueToI, netip.AddrPortFrom(inet, 9999), "rogue"), "rogue", time.Second),
		"G forwards no plaintext from the node block")
	assert.False(t, pollRecv(fromF, sendTo(fPlainToI, netip.AddrPortFrom(inet, 9999), "plain"), "plain", time.Second),
		"G forwards nothing from F that did not come out of F's tunnel")

	// Plaintext from outside the mesh reaches F only from F's networks.
	drain(atF)
	assert.False(t, pollRecv(atF, sendTo(gToF, netip.AddrPortFrom(f, 9998), "wan"), "wan", time.Second),
		"F takes internet sources only out of the tunnel")
	assert.True(t, pollRecv(atF, sendTo(lanToF, netip.AddrPortFrom(f, 9998), "lan"), "lan", 2*time.Second),
		"F takes its own LAN in clear")

	// F switches to another gateway: its tunnel policy moves there and the
	// SAs with G go. The daemon applies the role on its next tick; polled
	// here, on the thread in F's namespace (require.Eventually runs
	// elsewhere).
	setNetns(t, nsF)

	tick := time.NewTicker(50 * time.Millisecond)
	t.Cleanup(tick.Stop)

	g2 := netip.MustParseAddr("10.41.0.10")
	df.SetGateway(espgroup.GatewayRole{Via: g2})

	moved := false

	for range 40 {
		if moved = tunnelGateway(t) == g2 && df.Stats().Tunnels == 0; moved {
			break
		}

		<-tick.C
	}

	assert.True(t, moved, "the tunnel policy points at the new gateway and the old SAs are gone")

	// F loses its gateway: its internet traffic is blocked, not sent in
	// clear.
	df.SetGateway(espgroup.GatewayRole{})

	blocked := false

	for range 40 {
		_, writeErr := fToI.Write([]byte("none"))
		if blocked = errors.Is(writeErr, unix.EPERM) && df.Stats().Tunnels == 0; blocked {
			break
		}

		<-tick.C
	}

	assert.True(t, blocked, "F blocks its internet traffic with no gateway, and dropped its tunnel SAs")

	// Back to the gateway: the tunnel forms again, G replacing its old SA
	// from F.
	df.SetGateway(espgroup.GatewayRole{Via: g})
	drain(fromF)
	assert.True(t, pollRecv(fromF, send(fToI, "again"), "again", 5*time.Second), "F reaches I again")

	// A network F gains while running is let through at the next peer
	// sync.
	require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lan1"}}))
	upWithAddr(t, "lan1", "192.168.77.1/24")

	gained := false

	for range 300 { // peerSyncEvery is 10 s
		if gained = slices.Contains(kernelPolicyLines(t), "in 192.168.77.0/24>10.41.3.7/32 allow"); gained {
			break
		}

		<-tick.C
	}

	if !assert.True(t, gained, "the new LAN's bypass is installed") {
		dumpNS(t, "F", nsF, &df)
	}

	// G stopping clears its blocks and follower policies.
	setNetns(t, nsG)
	require.NoError(t, dg.Stop())
	assert.Empty(t, kernelPolicyLines(t), "stop removes the gateway's policies")
}

func mustLink(t *testing.T, name string) netlink.Link {
	t.Helper()

	l, err := netlink.LinkByName(name)
	require.NoError(t, err)

	return l
}

func mustAddr(t *testing.T, cidr string) *netlink.Addr {
	t.Helper()

	a, err := netlink.ParseAddr(cidr)
	require.NoError(t, err)

	return a
}

// kernelPolicyLines lists the namespace's policies as "dir src>dst action".
func kernelPolicyLines(t *testing.T) []string {
	t.Helper()

	ps, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)

	out := make([]string, 0, len(ps))

	for _, p := range ps {
		if p.Dir > netlink.XFRM_DIR_FWD {
			continue // a socket's own policy (bypassUDP), not the daemon's
		}

		action := "allow"
		if p.Action == netlink.XFRM_POLICY_BLOCK {
			action = "block"
		}

		out = append(out, p.Dir.String()[4:]+" "+p.Src.String()+">"+p.Dst.String()+" "+action)
	}

	return out
}

// dumpNS logs a namespace's xfrm state for a failing tunnel test.
func dumpNS(t *testing.T, name string, ns int, d *espgroup.Daemon) {
	t.Helper()
	setNetns(t, ns)

	t.Logf("%s stats: %+v", name, d.Stats())

	st, _ := os.ReadFile("/proc/net/xfrm_stat") // diagnostics only
	for line := range strings.Lines(string(st)) {
		if f := strings.Fields(line); len(f) == 2 && f[1] != "0" {
			t.Logf("  %s %s", f[0], f[1])
		}
	}

	sas, _ := netlink.XfrmStateList(netlink.FAMILY_V4) // diagnostics only
	for _, sa := range sas {
		t.Logf("  SA %s>%s spi=%#x mode=%v reqid=%d", sa.Src, sa.Dst, sa.Spi, sa.Mode, sa.Reqid)
	}

	for _, l := range kernelPolicyLines(t) {
		t.Logf("  pol %s", l)
	}
}

// tunnelGateway returns the far end of the namespace's outbound gateway
// tunnel policy; invalid when there is none or it blocks.
func tunnelGateway(t *testing.T) netip.Addr {
	t.Helper()

	ps, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)

	for _, p := range ps {
		if p.Dir == netlink.XFRM_DIR_OUT && p.Priority == espgroup.TunnelPriority && len(p.Tmpls) == 1 {
			a, _ := netip.AddrFromSlice(p.Tmpls[0].Dst.To4())

			return a
		}
	}

	return netip.Addr{}
}
