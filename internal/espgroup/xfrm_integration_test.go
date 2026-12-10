//go:build integration

package espgroup_test

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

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

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	ps := append(espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeB())...)
	require.NoError(t, espgroup.InstallPolicies(ps))
	require.NoError(t, espgroup.InstallPolicies(ps), "installing again updates in place")

	got, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Len(t, got, len(ps))

	key := make([]byte, espgroup.SAKeyLen)
	for i := range key {
		key[i] = byte(i)
	}

	// Inbound, starting past 2^32: the kernel must keep the high bits.
	in := espgroup.SA{Src: nodeB(), Dst: nodeA(), Key: key, SPI: 0x1234}
	require.NoError(t, espgroup.AddInbound(in, 1<<32|5))
	require.Error(t, espgroup.AddInbound(in, 0), "duplicate SA")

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
	require.NoError(t, espgroup.AddOutbound(out))
	sendUDP(t, nodeB(), 3)

	seqs, err := espgroup.OutboundSeqs(nodeA())
	require.NoError(t, err)
	assert.Equal(t, map[uint32]uint64{0x5678: 3}, seqs, "only SAs from this node")

	require.NoError(t, espgroup.DeleteSA(nodeA(), nodeB(), 0x5678))
	require.ErrorIs(t, espgroup.DeleteSA(nodeA(), nodeB(), 0x5678), espgroup.ErrNotFound)
	require.NoError(t, espgroup.DeleteSA(nodeB(), nodeA(), 0x1234))

	require.NoError(t, espgroup.RemovePolicies(ps))
	require.NoError(t, espgroup.RemovePolicies(ps), "removing again is not an error")

	got, err = netlink.XfrmPolicyList(netlink.FAMILY_V4)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestXfrm_acquire(t *testing.T) {
	h := inNewNetns(t)

	lo, err := h.LinkByName("lo")
	require.NoError(t, err)

	ps := append(espgroup.BasePolicies(nodeA(), lo.Attrs().Index), espgroup.PeerPolicies(nodeA(), nodeC())...)
	require.NoError(t, espgroup.InstallPolicies(ps))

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

	assert.Contains(t, flows, espgroup.Flow{Src: nodeA(), Dst: nodeC()})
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
	upWithAddr(t, "veth1", "10.41.0.2/16")
	require.NoError(t, espgroup.InstallPolicies(append(espgroup.BasePolicies(b, loIndex(t)), espgroup.PeerPolicies(b, a)...)))
	require.NoError(t, espgroup.AddInbound(sa, 0))

	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b, 9999)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	// Node A: outbound SA, then send.
	setNetns(t, nsA)
	upWithAddr(t, "veth0", "10.41.0.1/16")
	require.NoError(t, espgroup.InstallPolicies(append(espgroup.BasePolicies(a, loIndex(t)), espgroup.PeerPolicies(a, b)...)))
	require.NoError(t, espgroup.AddOutbound(sa))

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

	seqs, err := espgroup.OutboundSeqs(a)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), seqs[0x4000], "one ESP packet sent")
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
