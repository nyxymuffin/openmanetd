//go:build integration

package espgroup_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

// inNewNetns moves the test's goroutine, locked to its thread, into a fresh
// network namespace with lo up and dummy0 holding 10.41.0.1/16. The thread
// is never unlocked, so the runtime discards it when the test ends. It skips
// without CAP_SYS_ADMIN (run under `unshare -rn` or as root).
func inNewNetns(t *testing.T) *netlink.Handle {
	t.Helper()
	runtime.LockOSThread()

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("no network namespace (%v): run as root or under unshare -rn", err)
	}

	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, h.LinkSetUp(lo))

	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dummy0"}}
	require.NoError(t, h.LinkAdd(dummy))

	addr, err := netlink.ParseAddr("10.41.0.1/16")
	require.NoError(t, err)
	require.NoError(t, h.AddrAdd(dummy, addr))
	require.NoError(t, h.LinkSetUp(dummy))

	return h
}

func sendUDP(t *testing.T, to netip.Addr, n int) {
	t.Helper()

	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(nodeA(), 0)),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(to, 9)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() }) // test teardown

	for range n {
		_, _ = c.Write([]byte("x")) // a held or dropped packet still advances what the test checks
	}
}

func TestXfrm_policiesAndStates(t *testing.T) {
	h := inNewNetns(t)
	k := newKernel(t)

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	ps := append(espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeB())...)
	require.NoError(t, k.InstallPolicies(ps))
	require.NoError(t, k.InstallPolicies(ps), "installing again updates in place")

	got, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Len(t, got, len(ps))

	key := make([]byte, espgroup.SAKeyLen)
	for i := range key {
		key[i] = byte(i)
	}

	// Inbound, starting past 2^32: the kernel must keep the high bits.
	in := espgroup.SA{Src: nodeB(), Dst: nodeA(), Key: key, SPI: 0x1234}
	require.NoError(t, k.AddInbound(in, 1<<32|5))
	require.Error(t, k.AddInbound(in, 0), "duplicate SA")

	if ip, lookErr := exec.LookPath("ip"); lookErr == nil {
		out, runErr := exec.CommandContext(t.Context(), ip, "-s", "xfrm", "state").CombinedOutput()
		require.NoError(t, runErr, string(out))
		assert.Contains(t, string(out), "seq-hi 0x1, seq 0x5")
		assert.Contains(t, string(out), "rfc4106(gcm(aes))")
		assert.Contains(t, string(out), "flag esn")
		assert.Contains(t, string(out), "replay_window 64")
	}

	// Outbound: packets to 10.41.3.7 are encrypted and counted.
	out := espgroup.SA{Src: nodeA(), Dst: nodeB(), Key: key, SPI: 0x5678}
	require.NoError(t, k.AddOutbound(out))
	sendUDP(t, nodeB(), 3)

	seqs, err := k.OutboundSeqs(nodeA())
	require.NoError(t, err)
	assert.Equal(t, map[uint32]uint64{0x5678: 3}, seqs, "only SAs from this node")

	require.NoError(t, k.DeleteSA(nodeA(), nodeB(), 0x5678))
	require.ErrorIs(t, k.DeleteSA(nodeA(), nodeB(), 0x5678), espgroup.ErrNotFound)
	require.NoError(t, k.DeleteSA(nodeB(), nodeA(), 0x1234))

	require.NoError(t, k.RemovePolicies(ps))
	require.NoError(t, k.RemovePolicies(ps), "removing again is not an error")

	got, err = netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestXfrm_acquire(t *testing.T) {
	h := inNewNetns(t)
	k := newKernel(t)

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	ps := append(espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeC())...)
	require.NoError(t, k.InstallPolicies(ps))

	a, err := espgroup.ListenAcquire(unix.Timeval{Sec: 2})
	require.NoError(t, err)
	t.Cleanup(a.Close)

	sendUDP(t, nodeC(), 1)

	var flows []espgroup.Flow

	for range 3 {
		got, readErr := a.Read()
		if errors.Is(readErr, unix.EAGAIN) {
			continue
		}

		require.NoError(t, readErr)

		flows = append(flows, got...)

		if len(flows) > 0 {
			break
		}
	}

	assert.Contains(t, flows, espgroup.Flow{Src: nodeA(), Dst: nodeC(), Peer: nodeC()}, "transport: the SA goes to the destination")
}

func TestXfrm_larvalDrop(t *testing.T) {
	inNewNetns(t)

	// Non-initial user namespaces hide the xfrm sysctls.
	if _, err := os.Stat("/proc/sys/net/core/xfrm_larval_drop"); err != nil {
		t.Skip("xfrm_larval_drop not visible here")
	}

	require.NoError(t, espgroup.SetLarvalDrop("/proc/sys", false))

	got, err := os.ReadFile("/proc/sys/net/core/xfrm_larval_drop")
	require.NoError(t, err)
	assert.Equal(t, "0\n", string(got))
}

// TestXfrm_endToEnd joins two namespaces with a veth pair, installs both
// sides' SAs from SAKey and checks a datagram arrives. Node B's inbound
// policy drops plaintext, so arrival proves decryption.
func TestXfrm_endToEnd(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.0.2")

	cak := make([]byte, espgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(i)
	}

	var nonce espgroup.Nonce

	nonce[0] = 0x42
	key, err := espgroup.SAKey(cak, testGID(), a, b, 0x4000, nonce)
	require.NoError(t, err)

	sa := espgroup.SA{Src: a, Dst: b, Key: key, SPI: 0x4000}

	// Node B: inbound SA and a listener.
	setNetns(t, nsB)
	kB := newKernel(t)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, kB.InstallPolicies(append(espgroup.BasePolicies(b, loIndex(t)), espgroup.PeerPolicies(b, a)...)))
	require.NoError(t, kB.AddInbound(sa, 0))

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	// Node A: outbound SA, then send.
	setNetns(t, nsA)
	kA := newKernel(t)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, kA.InstallPolicies(append(espgroup.BasePolicies(a, loIndex(t)), espgroup.PeerPolicies(a, b)...)))
	require.NoError(t, kA.AddOutbound(sa))

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	_, err = tx.Write([]byte("hello"))
	require.NoError(t, err)

	require.NoError(t, rx.SetReadDeadline(time.Now().Add(3*time.Second)))

	buf := make([]byte, 16)
	n, from, err := rx.ReadFromUDPAddrPort(buf)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(buf[:n]))
	assert.Equal(t, a, from.Addr().Unmap())

	seqs, err := kA.OutboundSeqs(a)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), seqs[0x4000], "one ESP packet sent")
}

// TestXfrm_plaintextFromPeerDropped sends plaintext from a peer to a node
// whose policies require ESP from it: the node must drop it. Locally
// delivered packets take the loopback device as their route, so a bypass
// keyed on lo in the inbound direction would let every packet through.
func TestXfrm_plaintextFromPeerDropped(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.0.2")

	// Node B requires ESP from A; A has no policies and sends plaintext.
	setNetns(t, nsB)
	kB := newKernel(t)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, kB.InstallPolicies(append(espgroup.BasePolicies(b, loIndex(t)), espgroup.PeerPolicies(b, a)...)))

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	for range 3 {
		_, err = tx.Write([]byte("clear"))
		require.NoError(t, err)
	}

	require.NoError(t, rx.SetReadDeadline(time.Now().Add(time.Second)))

	buf := make([]byte, 16)
	_, _, err = rx.ReadFromUDPAddrPort(buf)

	var ne net.Error

	require.ErrorAs(t, err, &ne, "plaintext from a peer was delivered")
	assert.True(t, ne.Timeout())
}

func newNetnsFD(t *testing.T) int {
	t.Helper()

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("no network namespace (%v): run as root or under unshare -rn", err)
	}

	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) }) // test teardown

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))

	return fd
}

func setNetns(t *testing.T, fd int) {
	t.Helper()
	require.NoError(t, unix.Setns(fd, unix.CLONE_NEWNET))
}

func upWithAddr(t *testing.T, name, cidr string) {
	t.Helper()

	l, err := netlink.LinkByName(name)
	require.NoError(t, err)
	addr, err := netlink.ParseAddr(cidr)
	require.NoError(t, err)
	require.NoError(t, netlink.AddrAdd(l, addr))
	require.NoError(t, netlink.LinkSetUp(l))
}

func loIndex(t *testing.T) int {
	t.Helper()

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)

	return lo.Attrs().Index
}

// TestDaemon_endToEnd runs a daemon in each of two namespaces joined by a
// veth pair: the first datagrams raise an ACQUIRE, the sender makes and
// announces an SA, and traffic flows. Restarting the receiver's daemon
// loses its inbound SA; it then asks the sender, which answers.
func TestDaemon_endToEnd(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.0.2")

	cak := make([]byte, espgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(i)
	}

	cfg := func(local, other netip.Addr, iface string) espgroup.Config {
		return espgroup.Config{
			Peers:        func(context.Context) ([]netip.Addr, error) { return []netip.Addr{other}, nil },
			Log:          zerolog.Nop(),
			CAK:          cak,
			Local:        local,
			CaptureIface: iface,
			Group:        testGID(),
		}
	}

	var da, db espgroup.Daemon

	setNetns(t, nsB)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, db.Start(t.Context(), cfg(b, a, "veth1")))
	t.Cleanup(func() { _ = db.Stop() }) // test teardown

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, da.Start(t.Context(), cfg(a, b, "veth0")))
	t.Cleanup(func() { _ = da.Stop() }) // test teardown

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	delivered := func() bool {
		_, _ = tx.Write([]byte("hello")) // held or dropped until the SA exists

		_ = rx.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // poll
		buf := make([]byte, 16)
		n, readErr := rx.Read(buf)

		return readErr == nil && string(buf[:n]) == "hello"
	}

	require.Eventually(t, delivered, 5*time.Second, 50*time.Millisecond, "first flow")

	sa, sb := da.Stats(), db.Stats()
	assert.Equal(t, 1, sa.Outbound)
	assert.Equal(t, 1, sb.Inbound)
	assert.Equal(t, 1, sb.InboundSenders)
	assert.Equal(t, 1, sa.Peers)
	assert.Positive(t, sa.Announced)

	// Restart the receiver: its inbound SA is gone until it asks.
	setNetns(t, nsB)
	require.NoError(t, db.Stop())

	got, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Empty(t, got, "stop removes every policy")

	require.NoError(t, db.Start(t.Context(), cfg(b, a, "veth1")))
	setNetns(t, nsA)

	for range 20 {
		_ = rx.SetReadDeadline(time.Now().Add(10 * time.Millisecond)) // drain
		if _, readErr := rx.Read(make([]byte, 16)); readErr != nil {
			break
		}
	}

	require.Eventually(t, delivered, 4*time.Second, 50*time.Millisecond, "after the receiver restarts")
	assert.Positive(t, db.Stats().RequestsSent, "the receiver asked")
	assert.Positive(t, da.Stats().RequestsServed, "the sender answered")
}

// TestXfrm_flushAndProbe: Flush removes only what this package installs,
// as a run that ended without Stop leaves it; Probe leaves nothing behind.
func TestXfrm_flushAndProbe(t *testing.T) {
	h := inNewNetns(t)
	k := newKernel(t)

	require.NoError(t, k.Probe())

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	require.NoError(t, k.InstallPolicies(append(
		espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeB())...)))

	key := make([]byte, espgroup.SAKeyLen)
	require.NoError(t, k.AddOutbound(espgroup.SA{Src: nodeA(), Dst: nodeB(), Key: key, SPI: 0x5678}))
	require.NoError(t, k.AddInbound(espgroup.SA{Src: nodeB(), Dst: nodeA(), Key: key, SPI: 0x1234}, 7))

	// Someone else's policy and SA survive.
	foreign := netlink.XfrmPolicy{
		Src: &net.IPNet{IP: net.IPv4(10, 9, 0, 0).To4(), Mask: net.CIDRMask(16, 32)},
		Dst: &net.IPNet{IP: net.IPv4(10, 8, 0, 0).To4(), Mask: net.CIDRMask(16, 32)},
		Dir: netlink.XFRM_DIR_OUT, Priority: 500,
	}
	require.NoError(t, h.XfrmPolicyAdd(&foreign))

	other := &netlink.XfrmState{
		Src: net.IPv4(10, 9, 0, 1).To4(), Dst: net.IPv4(10, 8, 0, 1).To4(), Proto: netlink.XFRM_PROTO_ESP,
		Mode: netlink.XFRM_MODE_TRANSPORT, Spi: 0x9999, Reqid: 7,
		Aead: &netlink.XfrmStateAlgo{Name: "rfc4106(gcm(aes))", Key: key, ICVLen: 128},
	}
	require.NoError(t, h.XfrmStateAdd(other))

	require.NoError(t, newKernel(t).Flush())

	pols, err := h.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	require.Len(t, pols, 1)
	assert.Equal(t, 500, pols[0].Priority)

	states, err := h.XfrmStateList(netlink.FAMILY_V4)
	require.NoError(t, err)
	require.Len(t, states, 1)
	assert.Equal(t, 0x9999, states[0].Spi)
}

// TestXfrm_prunePolicies: PrunePolicies keeps the policies asked for, as
// the kernel lists them back, and removes this package's other ones.
func TestXfrm_prunePolicies(t *testing.T) {
	h := inNewNetns(t)
	k := newKernel(t)

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	c := netip.MustParseAddr("10.41.3.9")

	keep := append(espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeB())...)
	require.NoError(t, k.InstallPolicies(append(keep, espgroup.PeerPolicies(nodeA(), c)...)))

	require.NoError(t, k.PrunePolicies(keep))

	pols, err := h.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Len(t, pols, len(keep), "every kept policy matched its kernel copy")

	for _, p := range pols {
		assert.NotEqual(t, c.String(), p.Dst.IP.String(), "the departed peer's policies are gone")
		assert.NotEqual(t, c.String(), p.Src.IP.String(), "the departed peer's policies are gone")
	}
}

// TestDaemon_startKeepsPolicies: a run that ended without Stop (openmanetd
// restarting) left its policies; the next start keeps those it wants, so
// nothing is sent in clear meanwhile, and removes a departed peer's.
func TestDaemon_startKeepsPolicies(t *testing.T) {
	h := inNewNetns(t)
	k := newKernel(t)

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	c := netip.MustParseAddr("10.41.3.9")
	require.NoError(t, k.InstallPolicies(append(append(
		espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeB())...),
		espgroup.PeerPolicies(nodeA(), c)...)))

	var d espgroup.Daemon

	require.NoError(t, d.Start(t.Context(), espgroup.Config{
		Peers: func(context.Context) ([]netip.Addr, error) { return []netip.Addr{nodeB()}, nil },
		Log:   zerolog.Nop(),
		CAK:   make([]byte, espgroup.CAKLen),
		Local: nodeA(),
		Group: testGID(),
	}))
	t.Cleanup(func() { _ = d.Stop() }) // test teardown

	pols, err := h.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Len(t, pols, len(espgroup.BasePolicies(nodeA(), lo.Attrs().Index))+len(espgroup.PeerPolicies(nodeA(), nodeB())))

	for _, p := range pols {
		assert.NotEqual(t, c.String(), p.Dst.IP.String())
		assert.NotEqual(t, c.String(), p.Src.IP.String())
	}
}

// TestDaemon_rekeyOverlap: a staggered rekey keeps a flow going. The
// sender rekeys first and keeps sending under the old key; the receiver
// rekeys within the overlap; when the sender's overlap ends its SA is
// remade under the new key and the flow continues. Policies stay put
// throughout, so nothing is sent in clear.
func TestDaemon_rekeyOverlap(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.0.2")

	oldCAK, newCAK := make([]byte, espgroup.CAKLen), make([]byte, espgroup.CAKLen)
	for i := range oldCAK {
		oldCAK[i], newCAK[i] = byte(i), byte(255-i)
	}

	const overlap = 2 * time.Second

	cfg := func(local, other netip.Addr, iface string, cak []byte) espgroup.Config {
		return espgroup.Config{
			Peers:        func(context.Context) ([]netip.Addr, error) { return []netip.Addr{other}, nil },
			Log:          zerolog.Nop(),
			CAK:          cak,
			Local:        local,
			CaptureIface: iface,
			Group:        testGID(),
			RekeyOverlap: overlap,
		}
	}

	var da, db espgroup.Daemon

	setNetns(t, nsB)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, db.Start(t.Context(), cfg(b, a, "veth1", oldCAK)))
	t.Cleanup(func() { _ = db.Stop() }) // test teardown

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, da.Start(t.Context(), cfg(a, b, "veth0", oldCAK)))
	t.Cleanup(func() { _ = da.Stop() }) // test teardown

	policies, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	delivered := func() bool {
		_, _ = tx.Write([]byte("hello")) // held or dropped until the SA exists

		_ = rx.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // poll
		buf := make([]byte, 16)
		n, readErr := rx.Read(buf)

		return readErr == nil && string(buf[:n]) == "hello"
	}

	// A single datagram is now and then lost or late even in steady state
	// (veth and the receive deadline), so each phase checks for delivery
	// within a second: a gap longer than that fails.
	within := 1 * time.Second

	require.Eventually(t, delivered, 5*time.Second, 50*time.Millisecond, "first flow")
	require.Eventually(t, delivered, within, 20*time.Millisecond, "steady state before the rekey")

	// The sender rekeys first: the receiver is still on the old key.
	require.NoError(t, da.Rekey(cfg(a, b, "veth0", newCAK)))
	assert.True(t, da.Stats().Overlapping)
	assert.Eventually(t, delivered, within, 20*time.Millisecond, "the old SA keeps serving during the overlap")

	setNetns(t, nsB)
	require.NoError(t, db.Rekey(cfg(b, a, "veth1", newCAK)))
	setNetns(t, nsA)
	assert.Eventually(t, delivered, within, 20*time.Millisecond, "both rekeyed, still on the old SA")

	// The sender's overlap ends: its SA is remade under the new key.
	require.Eventually(t, func() bool { return !da.Stats().Overlapping }, 3*overlap, 50*time.Millisecond)
	require.Eventually(t, delivered, within, 20*time.Millisecond, "after the overlap, under the new key")
	assert.Equal(t, uint64(1), da.Stats().Rekeys)

	after, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Len(t, after, len(policies), "no policy was removed during the rekey")

	assert.ErrorIs(t, da.Rekey(cfg(b, a, "veth0", newCAK)), espgroup.ErrRekeyScope, "another local address is a new run")
}

// TestLearnNeighbour: the sender's address from a captured frame becomes a
// reachable neighbour entry, an existing entry is left alone, and arguments that
// name no unicast IPv4 neighbour change nothing.
func TestLearnNeighbour(t *testing.T) {
	inNewNetns(t)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))
	upWithAddr(t, "veth0", "10.42.0.1/16")

	link, err := netlink.LinkByName("veth0")
	require.NoError(t, err)

	idx := link.Attrs().Index
	peer := netip.MustParseAddr("10.42.0.2")
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}

	require.NoError(t, espgroup.LearnNeighbour(idx, peer, mac))
	require.NoError(t, espgroup.LearnNeighbour(idx, peer, net.HardwareAddr{0x02, 0, 0, 0, 0, 0x03}))

	for name, args := range map[string]struct {
		mac net.HardwareAddr
		ip  netip.Addr
		idx int
	}{
		"no interface": {mac: mac, ip: netip.MustParseAddr("10.42.0.3"), idx: 0},
		"multicast":    {mac: net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 1}, ip: netip.MustParseAddr("10.42.0.4"), idx: idx},
		"short":        {mac: mac[:4], ip: netip.MustParseAddr("10.42.0.5"), idx: idx},
		"IPv6":         {mac: mac, ip: netip.MustParseAddr("fd00::2"), idx: idx},
	} {
		require.NoError(t, espgroup.LearnNeighbour(args.idx, args.ip, args.mac), name)
	}

	neighs, err := netlink.NeighList(idx, netlink.FAMILY_V4)
	require.NoError(t, err)

	var got []netlink.Neigh

	for _, n := range neighs {
		if n.IP.Equal(net.IP(peer.AsSlice())) || n.IP.To4()[3] >= 3 {
			got = append(got, n)
		}
	}

	require.Len(t, got, 1)
	assert.Equal(t, mac, got[0].HardwareAddr)
	assert.Equal(t, netlink.NUD_REACHABLE, got[0].State)
}

// TestXfrm_coverDropsPlaintextFromNodeBlock: with only the cover's
// policies (no peers), plaintext from any address in the node block is
// dropped, plaintext from a client address outside it is delivered, and
// the node still reaches itself on its own block address.
func TestXfrm_coverDropsPlaintextFromNodeBlock(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	b := netip.MustParseAddr("10.41.0.2")
	cover := []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")}

	setNetns(t, nsB)
	kB := newKernel(t)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, kB.InstallPolicies(append(espgroup.BasePolicies(b, loIndex(t)), espgroup.CoverPolicies(b, cover)...)))

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	received := func() (string, bool) {
		require.NoError(t, rx.SetReadDeadline(time.Now().Add(500*time.Millisecond)))

		buf := make([]byte, 16)

		n, _, readErr := rx.ReadFromUDPAddrPort(buf)
		if readErr != nil {
			return "", false
		}

		return string(buf[:n]), true
	}

	// The node's own traffic to itself, inside its block.
	self, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 0)),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = self.Close() }) // test teardown

	_, err = self.Write([]byte("self"))
	require.NoError(t, err)

	got, ok := received()
	require.True(t, ok, "traffic to itself was dropped")
	assert.Equal(t, "self", got)

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.3.7/16")  // a node slot nobody listed as a peer
	upWithAddr(t, "veth0", "10.41.16.5/16") // a client in the first DHCP window

	send := func(src netip.Addr, msg string) {
		c, dialErr := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)),
			net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
		require.NoError(t, dialErr)
		t.Cleanup(func() { _ = c.Close() }) // test teardown

		for range 3 {
			_, writeErr := c.Write([]byte(msg))
			require.NoError(t, writeErr)
		}
	}

	send(netip.MustParseAddr("10.41.3.7"), "node")

	_, ok = received()
	assert.False(t, ok, "plaintext from an unlisted node in the block was delivered")

	send(netip.MustParseAddr("10.41.16.5"), "client")

	got, ok = received()
	require.True(t, ok, "plaintext from a client outside the block was dropped")
	assert.Equal(t, "client", got)
}

// TestDaemon_coverWithoutPeers runs two daemons that know no peers at all
// (an empty mesh_nodes, as MIND leaves it for nodes nobody pulled): the
// cover alone raises the ACQUIRE, keys the SA and carries the traffic.
func TestDaemon_coverWithoutPeers(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.3.7")

	cak := make([]byte, espgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(i)
	}

	cfg := func(local netip.Addr, iface string) espgroup.Config {
		return espgroup.Config{
			Peers:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
			Cover:        []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")},
			Log:          zerolog.Nop(),
			CAK:          cak,
			Local:        local,
			CaptureIface: iface,
			Group:        testGID(),
		}
	}

	var da, db espgroup.Daemon

	setNetns(t, nsB)
	upWithAddr(t, "veth1", "10.41.3.7/16")
	require.NoError(t, db.Start(t.Context(), cfg(b, "veth1")))
	t.Cleanup(func() { _ = db.Stop() }) // test teardown

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, da.Start(t.Context(), cfg(a, "veth0")))
	t.Cleanup(func() { _ = da.Stop() }) // test teardown

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	delivered := func() bool {
		_, _ = tx.Write([]byte("hello")) // held or dropped until the SA exists

		_ = rx.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // poll
		buf := make([]byte, 16)
		n, readErr := rx.Read(buf)

		return readErr == nil && string(buf[:n]) == "hello"
	}

	require.Eventually(t, delivered, 5*time.Second, 50*time.Millisecond, "flow with no peers listed")

	sa, sb := da.Stats(), db.Stats()
	assert.Equal(t, 0, sa.Peers, "no peer list involved")
	assert.Equal(t, 1, sa.Cover)
	assert.Equal(t, 1, sa.Outbound)
	assert.Equal(t, 1, sb.InboundSenders)

	setNetns(t, nsB)
	require.NoError(t, db.Stop())

	got, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Empty(t, got, "stop removes the cover's policies too")
}

// TestDaemon_peersInsideCoverSkipped: a listed peer inside the cover gets
// no policies of its own (the cover's apply); one outside it does.
func TestDaemon_peersInsideCoverSkipped(t *testing.T) {
	inNewNetns(t)

	inside, outside := netip.MustParseAddr("10.41.3.7"), netip.MustParseAddr("10.41.200.9")

	var d espgroup.Daemon

	require.NoError(t, d.Start(t.Context(), espgroup.Config{
		Peers: func(context.Context) ([]netip.Addr, error) { return []netip.Addr{inside, outside}, nil },
		Cover: []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")},
		Log:   zerolog.Nop(),
		CAK:   make([]byte, espgroup.CAKLen),
		Local: nodeA(),
		Group: testGID(),
	}))
	t.Cleanup(func() { _ = d.Stop() }) // test teardown

	st := d.Stats()
	assert.Equal(t, 1, st.Peers, "only the peer outside the cover")
	assert.Equal(t, 0, st.Unprotected)

	pols, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)

	var hosts []string

	for _, p := range pols {
		if p.Dir == netlink.XFRM_DIR_OUT && p.Dst != nil {
			if ones, _ := p.Dst.Mask.Size(); ones == 32 {
				hosts = append(hosts, p.Dst.IP.String())
			}
		}
	}

	assert.Equal(t, []string{outside.String()}, hosts, "outbound per-peer policies")
}

// TestDaemon_idleSAsExpire: SAs that carry nothing are removed on both
// sides, one that carries traffic is kept, and the flow comes back on the
// next packet: by a fresh outbound SA after the sender's expiry, and by a
// key request after the receiver's.
func TestDaemon_idleSAsExpire(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.0.2")
	cak := make([]byte, espgroup.CAKLen)

	cfg := func(local, iface string) espgroup.Config {
		return espgroup.Config{
			Peers:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
			Log:          zerolog.Nop(),
			CAK:          cak,
			Local:        netip.MustParseAddr(local),
			CaptureIface: iface,
			Group:        testGID(),
			Cover:        []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")},
		}
	}

	var da, db espgroup.Daemon

	setNetns(t, nsB)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, db.Start(t.Context(), cfg(b.String(), "veth1")))
	t.Cleanup(func() { _ = db.Stop() }) // test teardown

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, da.Start(t.Context(), cfg(a.String(), "veth0")))
	t.Cleanup(func() { _ = da.Stop() }) // test teardown

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	delivered := func() bool {
		_, _ = tx.Write([]byte("hello")) // held or dropped until the SA exists

		_ = rx.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // poll
		buf := make([]byte, 16)
		n, readErr := rx.Read(buf)

		return readErr == nil && string(buf[:n]) == "hello"
	}

	require.Eventually(t, delivered, 5*time.Second, 50*time.Millisecond, "first flow")

	t0 := time.Now()

	// Both sides take a first reading, then traffic flows: nothing is idle.
	da.ExpireIdleAt(t0)
	db.ExpireIdleAt(t0)
	require.True(t, delivered(), "traffic between the readings")
	da.ExpireIdleAt(t0.Add(espgroup.TxIdle))
	db.ExpireIdleAt(t0.Add(espgroup.RxIdle))
	assert.Equal(t, 1, da.Stats().Outbound, "an outbound SA that carried traffic was expired")
	assert.Equal(t, 1, db.Stats().Inbound, "an inbound SA that received traffic was expired (inbound seq not read?)")

	// Idle on the sender: its SA goes, the next packet makes a new one.
	announced := da.Stats().Announced
	t1 := t0.Add(espgroup.TxIdle)
	da.ExpireIdleAt(t1.Add(espgroup.TxIdle))
	assert.Equal(t, 0, da.Stats().Outbound, "idle outbound SA kept")
	assert.Equal(t, uint64(1), da.Stats().Expired)

	require.Eventually(t, delivered, 5*time.Second, 50*time.Millisecond, "after the sender's expiry")
	assert.Greater(t, da.Stats().Announced, announced, "a fresh SA was announced")

	// Idle on the receiver: its inbound SA goes; the sender still holds
	// its SA, so the receiver asks for it on the next packet.
	setNetns(t, nsB)

	t2 := t1.Add(espgroup.RxIdle)
	db.ExpireIdleAt(t2)
	db.ExpireIdleAt(t2.Add(espgroup.RxIdle))
	assert.Equal(t, 0, db.Stats().Inbound, "idle inbound SA kept")

	sas, err := netlink.XfrmStateList(netlink.FAMILY_V4)
	require.NoError(t, err)

	for _, s := range sas {
		assert.NotEqual(t, a.String(), s.Src.String(), "the expired inbound SA is still in the kernel")
	}

	asked := db.Stats().RequestsSent

	setNetns(t, nsA)
	require.Eventually(t, delivered, 5*time.Second, 50*time.Millisecond, "after the receiver's expiry")
	assert.Greater(t, db.Stats().RequestsSent, asked, "the receiver asked for the SA")
}

// guardPolicyCount counts the boot guard's block policies in the current
// network namespace.
func guardPolicyCount(t *testing.T) int {
	t.Helper()

	ps, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)

	n := 0

	for _, p := range ps {
		if p.Priority == espgroup.GuardPriority && p.Action == netlink.XFRM_POLICY_BLOCK {
			n++
		}
	}

	return n
}

// TestGuard_blocksMeshIPUntilDaemon: with the boot guard alone, plaintext
// to and from mesh nodes is dropped both ways while the node's traffic to
// itself, to clients and on the announce port passes; once both daemons
// run, traffic flows under ESP and the guard is gone.
func TestGuard_blocksMeshIPUntilDaemon(t *testing.T) {
	runtime.LockOSThread()

	nsA, nsB := newNetnsFD(t), newNetnsFD(t)
	setNetns(t, nsA)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: "veth1"}
	require.NoError(t, netlink.LinkAdd(veth))

	peer, err := netlink.LinkByName("veth1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, nsB))

	a, b := nodeA(), netip.MustParseAddr("10.41.0.2")
	client := netip.MustParseAddr("10.41.16.5")
	block := netip.MustParsePrefix("10.41.0.0/20")

	setNetns(t, nsB)
	upWithAddr(t, "veth1", "10.41.0.2/16")
	upWithAddr(t, "veth1", "10.41.16.5/16")

	listen := func(addr netip.Addr, port uint16) *net.UDPConn {
		c, listenErr := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, port)))
		require.NoError(t, listenErr)
		t.Cleanup(func() { _ = c.Close() }) // test teardown

		return c
	}

	// received reports whether c got anything, then drains it, so the next
	// check sees only what is sent after this one.
	received := func(c *net.UDPConn) bool {
		require.NoError(t, c.SetReadDeadline(time.Now().Add(300*time.Millisecond)))

		_, readErr := c.Read(make([]byte, 16))

		for drainErr := readErr; drainErr == nil; {
			require.NoError(t, c.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
			_, drainErr = c.Read(make([]byte, 16))
		}

		return readErr == nil
	}

	send := func(src, dst netip.Addr, port uint16) {
		c, dialErr := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)),
			net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, port)))
		if dialErr != nil {
			// An outbound block policy refuses the connect itself (EPERM).
			require.ErrorIs(t, dialErr, unix.EPERM)

			return
		}

		t.Cleanup(func() { _ = c.Close() }) // test teardown

		for range 3 {
			_, _ = c.Write([]byte("x")) // a block policy fails the send: that is the point
		}
	}

	atB, atClient := listen(b, 9999), listen(client, 9999)

	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, espgroup.InstallGuard(espgroup.Guard{
		Mesh: netip.MustParsePrefix("10.41.0.0/16"), Block: block, Local: a,
	}))
	assert.Equal(t, 3, guardPolicyCount(t))

	atA, atAnnounce := listen(a, 9999), listen(a, espgroup.Port)

	send(a, a, 9999)
	assert.True(t, received(atA), "the node's traffic to itself was dropped")

	send(a, b, 9999)
	assert.False(t, received(atB), "plaintext to a mesh node left the guarded node")

	send(a, client, 9999)
	assert.True(t, received(atClient), "traffic to a client was dropped")

	setNetns(t, nsB)
	send(b, a, 9999)
	assert.False(t, received(atA), "plaintext from a mesh node was accepted")

	send(b, a, espgroup.Port)
	assert.True(t, received(atAnnounce), "the announce port was blocked")

	require.NoError(t, atAnnounce.Close()) // the daemon takes the port

	// Both daemons start; the guard on A hands over to A's policies.
	cak := make([]byte, espgroup.CAKLen)
	cfg := func(local netip.Addr, iface string) espgroup.Config {
		return espgroup.Config{
			Peers:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
			Log:          zerolog.Nop(),
			CAK:          cak,
			Local:        local,
			CaptureIface: iface,
			Group:        testGID(),
			Cover:        []netip.Prefix{block},
		}
	}

	var da, db espgroup.Daemon

	require.NoError(t, db.Start(t.Context(), cfg(b, "veth1")))
	t.Cleanup(func() { _ = db.Stop() }) // test teardown

	setNetns(t, nsA)
	require.NoError(t, da.Start(t.Context(), cfg(a, "veth0")))
	t.Cleanup(func() { _ = da.Stop() }) // test teardown

	assert.Zero(t, guardPolicyCount(t), "the guard outlived the daemon's start")

	tx, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	require.Eventually(t, func() bool {
		_, _ = tx.Write([]byte("x")) // held until the SA exists

		return received(atB)
	}, 5*time.Second, 50*time.Millisecond, "traffic under ESP after the start")
}

// TestGuard_failedStartKeepsItAndStopClears: a start that fails leaves the
// node closed, guard and all; Stop, which turns the group off, clears it.
func TestGuard_failedStartKeepsItAndStopClears(t *testing.T) {
	runtime.LockOSThread()

	setNetns(t, newNetnsFD(t))
	require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mesh0"}}))
	upWithAddr(t, "mesh0", "10.41.0.1/16")

	require.NoError(t, espgroup.InstallGuard(espgroup.Guard{
		Mesh: netip.MustParsePrefix("10.41.0.0/16"), Block: netip.MustParsePrefix("10.41.0.0/20"),
	}))

	// The announce port is taken, so the start fails after its policies
	// are in.
	taken, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(nodeA(), espgroup.Port)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = taken.Close() }) // test teardown

	var d espgroup.Daemon

	err = d.Start(t.Context(), espgroup.Config{
		Peers:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
		Log:          zerolog.Nop(),
		CAK:          make([]byte, espgroup.CAKLen),
		Local:        nodeA(),
		CaptureIface: "mesh0",
		Group:        testGID(),
		Cover:        []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")},
	})
	require.Error(t, err)

	assert.Equal(t, 3, guardPolicyCount(t), "a failed start removed the guard")

	ps, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)

	esp := 0

	for _, p := range ps {
		if p.Priority == espgroup.ESPPriority {
			esp++
		}
	}

	assert.Positive(t, esp, "a failed start removed its own ESP policies")

	require.NoError(t, d.Stop())

	ps, err = netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Empty(t, ps, "Stop with no run left policies")
}

// TestGuard_removedOnceAPeerSyncSucceeds: when the first peer list read
// fails the start cannot prune, so the guard is removed by the tick loop
// after the first good sync.
func TestGuard_removedOnceAPeerSyncSucceeds(t *testing.T) {
	runtime.LockOSThread()

	setNetns(t, newNetnsFD(t))
	require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mesh0"}}))
	upWithAddr(t, "mesh0", "10.41.0.1/16")

	block := netip.MustParsePrefix("10.41.0.0/20")
	require.NoError(t, espgroup.InstallGuard(espgroup.Guard{Mesh: netip.MustParsePrefix("10.41.0.0/16"), Block: block}))

	var (
		mu    sync.Mutex
		calls int
	)

	var d espgroup.Daemon

	require.NoError(t, d.Start(t.Context(), espgroup.Config{
		Peers: func(context.Context) ([]netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()

			calls++
			if calls == 1 {
				return nil, errors.New("mesh_nodes not readable yet")
			}

			return nil, nil
		},
		Log:          zerolog.Nop(),
		CAK:          make([]byte, espgroup.CAKLen),
		Local:        nodeA(),
		CaptureIface: "mesh0",
		Group:        testGID(),
		Cover:        []netip.Prefix{block},
	}))
	t.Cleanup(func() { _ = d.Stop() }) // test teardown

	assert.Equal(t, 3, guardPolicyCount(t), "the guard went before any good peer sync")

	// Polled on this goroutine: it is locked to the test namespace's thread,
	// and require.Eventually would check from another.
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()

	deadline := time.After(15 * time.Second)

	for guardPolicyCount(t) != 0 {
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("the guard was never removed")
		}
	}
}

// TestGuard_stopClearsItWithoutAGoodSync: a running daemon whose peer
// list never read never pruned the guard; Stop, turning the group off,
// still removes it.
func TestGuard_stopClearsItWithoutAGoodSync(t *testing.T) {
	runtime.LockOSThread()

	setNetns(t, newNetnsFD(t))
	require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mesh0"}}))
	upWithAddr(t, "mesh0", "10.41.0.1/16")

	block := netip.MustParsePrefix("10.41.0.0/20")
	require.NoError(t, espgroup.InstallGuard(espgroup.Guard{Mesh: netip.MustParsePrefix("10.41.0.0/16"), Block: block}))

	var d espgroup.Daemon

	require.NoError(t, d.Start(t.Context(), espgroup.Config{
		Peers:        func(context.Context) ([]netip.Addr, error) { return nil, errors.New("never readable") },
		Log:          zerolog.Nop(),
		CAK:          make([]byte, espgroup.CAKLen),
		Local:        nodeA(),
		CaptureIface: "mesh0",
		Group:        testGID(),
		Cover:        []netip.Prefix{block},
	}))
	require.Equal(t, 3, guardPolicyCount(t))

	require.NoError(t, d.Stop())

	ps, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Empty(t, ps, "Stop left policies")
}
