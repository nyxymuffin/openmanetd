package espgroup

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Kernel settings shared with the mesh emulator.
const (
	// ReqID ties the SAs to the ESP policy templates.
	ReqID = 1
	// ReplayWindow is the inbound anti-replay window, in packets.
	ReplayWindow = 64
	// BypassPriority is the priority of the announce-port and loopback
	// policies; it beats ESPPriority because lower numbers win.
	BypassPriority = 10
	// ESPPriority is the priority of the policies that require ESP.
	ESPPriority = 100
	// GuardPriority is the priority of the boot guard's block policies
	// (GuardPolicies). It loses to ESPPriority, so a starting daemon's
	// policies take over before its prune removes the guard.
	GuardPriority = 300

	aeadName = "rfc4106(gcm(aes))"
	icvBits  = 128
	// outboundWindow: the kernel refuses ESN with a zero window; the
	// sending side never checks it.
	outboundWindow = 1

	// Offsets in a netlink XFRM_MSG_NEWSA payload (struct xfrm_usersa_info
	// then attributes) and in struct xfrm_replay_state_esn.
	esnOSeqOff   = 4
	esnSeqOff    = 8
	esnOSeqHiOff = 12
	esnSeqHiOff  = 16
	esnMinLen    = 24
	// struct xfrm_user_acquire: xfrm_id (24), saddr (16), then the
	// selector: daddr (+0), saddr (+16), four 16-bit ports, family (+40).
	acquireSelDaddr  = 40
	acquireSelSaddr  = acquireSelDaddr + 16
	acquireSelFamily = acquireSelDaddr + 40
	acquireMinLen    = acquireSelFamily + 2
)

// multicastRange is the multicast destinations ESP covers.
var multicastRange = netip.MustParsePrefix("239.0.0.0/8") //nolint:gochecknoglobals // constant prefix; netip.Prefix has no const form

// Kernel errors.
var (
	// ErrNotFound is returned when the kernel has no such SA.
	ErrNotFound = errors.New("espgroup: no such SA")
	// ErrExists is returned when an SA with the same destination and SPI is
	// already installed. Inbound SAs are keyed by (destination, SPI) only,
	// so two senders to one multicast group must not share an SPI.
	ErrExists = errors.New("espgroup: an SA with this destination and SPI exists")
)

// The policies cover traffic between mesh nodes only, not the whole mesh
// prefix: AP clients share the mesh's addresses and must stay reachable in
// plaintext (the web UI, DHCP, their own traffic). Client traffic is
// therefore not encrypted over the air; routing clients per node is the
// planned fix. Node addresses are covered by block where the address plan
// sets one apart from the clients' (CoverPolicies, MIND's node block), so a
// node not yet heard of is covered too; outside such a block, by known
// peer (PeerPolicies). Packets from addresses in neither are not required
// to be ESP.
//
// Not covered yet: traffic a node sends through its group's gateway to an
// address outside the mesh (the internet) crosses the radio in plaintext,
// since its destination is not a node address. Each gateway serves one
// group, so that hop needs ESP under the group key too (tunnel mode to
// the gateway); it is owed.

func espTmpl() []netlink.XfrmPolicyTmpl {
	return []netlink.XfrmPolicyTmpl{{
		Proto: netlink.XFRM_PROTO_ESP,
		Mode:  netlink.XFRM_MODE_TRANSPORT,
		Reqid: ReqID,
	}}
}

// bypassPolicies returns the announce port bypasses, both directions, and
// the outbound loopback bypass.
func bypassPolicies(loIndex int) []netlink.XfrmPolicy {
	anyV4 := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}

	out := make([]netlink.XfrmPolicy, 0, 7)

	for _, dir := range []netlink.Dir{netlink.XFRM_DIR_OUT, netlink.XFRM_DIR_IN} {
		out = append(out, netlink.XfrmPolicy{
			Src: anyV4, Dst: anyV4, Dir: dir, Priority: BypassPriority,
			Proto: netlink.Proto(unix.IPPROTO_UDP), DstPort: Port,
		})
	}

	return append(out, netlink.XfrmPolicy{
		Src: anyV4, Dst: anyV4, Dir: netlink.XFRM_DIR_OUT, Priority: BypassPriority, Ifindex: loIndex,
	})
}

// BasePolicies returns the node-wide policies: the announce port bypasses
// ESP in both directions, loopback bypasses it outbound, and multicast this
// node sends to 239/8 needs it. loIndex is the loopback interface's index.
//
// There is no inbound loopback bypass: the kernel matches an inbound
// policy's interface against the packet's route, and every locally delivered
// packet is routed through lo, so such a bypass would accept plaintext from
// every peer. Traffic a node sends itself needs none, as no peer policy
// covers its own address.
func BasePolicies(local netip.Addr, loIndex int) []netlink.XfrmPolicy {
	return append(bypassPolicies(loIndex), netlink.XfrmPolicy{
		Src: hostNet(local), Dst: prefixNet(multicastRange), Dir: netlink.XFRM_DIR_OUT,
		Priority: ESPPriority, Tmpls: espTmpl(),
	})
}

// CoverPolicies returns the policies that require ESP between this node and
// every address in the covered prefixes, whether or not it is a known peer:
// unicast both ways, and multicast sent from the prefix. A prefix holds
// mesh node addresses only, never a client's (Config.Cover). The node's own
// address is usually inside one, so an inbound bypass for its traffic to
// itself comes first (outbound, the loopback bypass covers it); a packet
// that arrives from outside with this node's address as source is a
// martian and never reaches the policy check.
func CoverPolicies(local netip.Addr, cover []netip.Prefix) []netlink.XfrmPolicy {
	if len(cover) == 0 {
		return nil
	}

	out := make([]netlink.XfrmPolicy, 0, 1+3*len(cover))

	out = append(out, netlink.XfrmPolicy{
		Src: hostNet(local), Dst: hostNet(local), Dir: netlink.XFRM_DIR_IN, Priority: BypassPriority,
	})

	for _, p := range cover {
		out = append(out,
			netlink.XfrmPolicy{Src: hostNet(local), Dst: prefixNet(p), Dir: netlink.XFRM_DIR_OUT, Priority: ESPPriority, Tmpls: espTmpl()},
			netlink.XfrmPolicy{Src: prefixNet(p), Dst: hostNet(local), Dir: netlink.XFRM_DIR_IN, Priority: ESPPriority, Tmpls: espTmpl()},
			netlink.XfrmPolicy{Src: prefixNet(p), Dst: prefixNet(multicastRange), Dir: netlink.XFRM_DIR_IN, Priority: ESPPriority, Tmpls: espTmpl()},
		)
	}

	return out
}

// Guard is what the boot guard blocks until the ESP daemon starts.
type Guard struct {
	// Local is the node's mesh address as configured, if known. Its
	// traffic to itself is let through; unknown, that traffic is blocked
	// until the daemon starts.
	Local netip.Addr
	// Mesh is the mesh subnet: outbound traffic from any address in it
	// is blocked toward Block and toward the multicast range.
	Mesh netip.Prefix
	// Block holds the mesh node addresses (the MIND node block, or the
	// whole mesh subnet without MIND): traffic from them is blocked.
	Block netip.Prefix
}

// GuardPolicies returns the boot guard: block policies that keep mesh IP
// traffic from crossing the radio in clear between boot and the ESP
// daemon's start, and from being accepted in clear from mesh nodes. The
// announce port and loopback bypasses are the daemon's own (BasePolicies),
// so it starts with them already in place. The guard needs no SA and no
// local address: a mesh node is cut off at the IP layer, never sent to in
// clear, until the daemon replaces the guard with its policies and prunes
// it. If the daemon never starts the guard stays: the group's fail-closed
// choice. Its traffic over MIND, batman-adv and the node's AP or Ethernet
// is not mesh IP and is unaffected.
func GuardPolicies(g Guard, loIndex int) ([]netlink.XfrmPolicy, error) {
	for _, p := range []netip.Prefix{g.Mesh, g.Block} {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, ErrNotIPv4
		}
	}

	if g.Local.IsValid() && !g.Local.Is4() {
		return nil, ErrNotIPv4
	}

	mesh, block := g.Mesh.Masked(), g.Block.Masked()
	anyV4 := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}

	out := bypassPolicies(loIndex)

	if g.Local.IsValid() {
		out = append(out, netlink.XfrmPolicy{
			Src: hostNet(g.Local), Dst: hostNet(g.Local), Dir: netlink.XFRM_DIR_IN, Priority: BypassPriority,
		})
	}

	block1 := func(src, dst *net.IPNet, dir netlink.Dir) netlink.XfrmPolicy {
		return netlink.XfrmPolicy{Src: src, Dst: dst, Dir: dir, Priority: GuardPriority, Action: netlink.XFRM_POLICY_BLOCK}
	}

	return append(out,
		block1(prefixNet(mesh), prefixNet(block), netlink.XFRM_DIR_OUT),
		block1(prefixNet(mesh), prefixNet(multicastRange), netlink.XFRM_DIR_OUT),
		block1(prefixNet(block), anyV4, netlink.XFRM_DIR_IN),
	), nil
}

// InstallGuard installs GuardPolicies(g) in the calling thread's network
// namespace.
func InstallGuard(g Guard) error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("espgroup: find loopback: %w", err)
	}

	ps, err := GuardPolicies(g, lo.Attrs().Index)
	if err != nil {
		return err
	}

	k, err := NewKernel()
	if err != nil {
		return err
	}
	defer k.Close()

	return k.InstallPolicies(ps)
}

// FlushLeftovers removes this package's policies and SAs from the calling
// thread's network namespace, whatever left them: a run that ended without
// Stop, or the boot guard.
func FlushLeftovers() error {
	k, err := NewKernel()
	if err != nil {
		return err
	}
	defer k.Close()

	return k.Flush()
}

// PeerPolicies returns the policies that require ESP between this node and
// one mesh peer: unicast both ways, and multicast the peer sends.
func PeerPolicies(local, peer netip.Addr) []netlink.XfrmPolicy {
	return []netlink.XfrmPolicy{
		{Src: hostNet(local), Dst: hostNet(peer), Dir: netlink.XFRM_DIR_OUT, Priority: ESPPriority, Tmpls: espTmpl()},
		{Src: hostNet(peer), Dst: hostNet(local), Dir: netlink.XFRM_DIR_IN, Priority: ESPPriority, Tmpls: espTmpl()},
		{Src: hostNet(peer), Dst: prefixNet(multicastRange), Dir: netlink.XFRM_DIR_IN, Priority: ESPPriority, Tmpls: espTmpl()},
	}
}

func hostNet(a netip.Addr) *net.IPNet {
	return prefixNet(netip.PrefixFrom(a, a.BitLen()))
}

func prefixNet(p netip.Prefix) *net.IPNet {
	p = p.Masked()

	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// Kernel programs xfrm policies and states in the network namespace it was
// created in, whichever thread later calls it. Its methods are safe for
// concurrent use; they run one at a time.
type Kernel struct { //nolint:govet // fieldalignment: mu must sit directly above the fields it guards (.claude/rules/concurrency.md); the pointer-scan-optimal layout would separate them.
	mu      sync.Mutex // protects the sockets below
	h       *netlink.Handle
	sockets map[int]*nl.SocketHandle
}

// NewKernel opens netlink sockets in the calling thread's network
// namespace.
func NewKernel() (*Kernel, error) {
	h, err := netlink.NewHandle(unix.NETLINK_XFRM)
	if err != nil {
		return nil, fmt.Errorf("espgroup: xfrm handle: %w", err)
	}

	s, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_XFRM)
	if err != nil {
		h.Close()

		return nil, fmt.Errorf("espgroup: xfrm socket: %w", err)
	}

	return &Kernel{h: h, sockets: map[int]*nl.SocketHandle{unix.NETLINK_XFRM: {Socket: s}}}, nil
}

// Close closes the sockets.
func (k *Kernel) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.h.Close()

	for _, sh := range k.sockets {
		sh.Close()
	}
}

func (k *Kernel) request(proto, flags int) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(proto, flags)
	req.Sockets = k.sockets

	return req
}

// InstallPolicies adds or updates ps in the kernel.
func (k *Kernel) InstallPolicies(ps []netlink.XfrmPolicy) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	for i := range ps {
		if err := k.h.XfrmPolicyUpdate(&ps[i]); err != nil {
			return fmt.Errorf("espgroup: install policy %s: %w", ps[i].String(), err)
		}
	}

	return nil
}

// RemovePolicies deletes ps from the kernel; missing ones are skipped.
func (k *Kernel) RemovePolicies(ps []netlink.XfrmPolicy) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	var errs []error

	for i := range ps {
		if err := k.h.XfrmPolicyDel(&ps[i]); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("espgroup: remove policy %s: %w", ps[i].String(), err))
		}
	}

	return errors.Join(errs...)
}

// SA identifies one ESP security association and carries its key (SAKey).
type SA struct {
	Src netip.Addr
	Dst netip.Addr
	Key []byte
	SPI uint32
}

// AddOutbound installs sa as this node's outbound SA, with ESN. Its
// sequence numbers, and so its GCM IVs, start again at 1: the key must be
// fresh (a new SPI and nonce through SAKey) and never installed twice.
func (k *Kernel) AddOutbound(sa SA) error {
	return k.addSA(sa, outboundWindow, 0)
}

// AddInbound installs sa as an inbound SA whose replay window starts at the
// sender's announced 64-bit sequence number. Starting there also gives the
// kernel the high 32 bits it needs to infer ESN numbers.
func (k *Kernel) AddInbound(sa SA, seq uint64) error {
	return k.addSA(sa, ReplayWindow, seq)
}

func (k *Kernel) addSA(sa SA, window uint32, seq uint64) error {
	if !sa.Src.Is4() || !sa.Dst.Is4() {
		return ErrNotIPv4
	}

	if len(sa.Key) != SAKeyLen {
		return fmt.Errorf("espgroup: SA key must be %d bytes", SAKeyLen)
	}

	if sa.SPI < minSPI {
		return ErrReservedSPI
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	req := k.request(nl.XFRM_MSG_NEWSA, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	req.AddData(usersaInfo(sa))

	aead := nl.XfrmAlgoAEAD{AlgKeyLen: SAKeyLen * 8, AlgICVLen: icvBits, AlgKey: sa.Key}
	copy(aead.AlgName[:], aeadName)
	aeadAttr := aead.Serialize()
	req.AddData(nl.NewRtAttr(nl.XFRMA_ALG_AEAD, aeadAttr))

	esn := nl.XfrmReplayStateEsn{
		BmpLen:       (window + 31) / 32,
		Seq:          uint32(seq), //nolint:gosec // G115: the low 32 bits, by design
		SeqHi:        uint32(seq >> 32),
		ReplayWindow: window,
	}
	req.AddData(nl.NewRtAttr(nl.XFRMA_REPLAY_ESN_VAL, esn.Serialize()))

	_, err := req.Execute(unix.NETLINK_XFRM, 0)

	// Zero this copy of the key. The request's own buffers and the caller's
	// sa.Key are not; Go cannot promise either is wiped.
	clear(aeadAttr)

	if errors.Is(err, unix.EEXIST) {
		return ErrExists
	}

	if err != nil {
		return fmt.Errorf("espgroup: add SA %s->%s spi %#x: %w", sa.Src, sa.Dst, sa.SPI, err)
	}

	return nil
}

func usersaInfo(sa SA) *nl.XfrmUsersaInfo {
	msg := &nl.XfrmUsersaInfo{
		Family: nl.FAMILY_V4,
		Mode:   uint8(netlink.XFRM_MODE_TRANSPORT),
		Reqid:  ReqID,
		Flags:  nl.XFRM_STATE_ESN,
	}
	msg.Id.Daddr.FromIP(sa.Dst.AsSlice())
	msg.Id.Spi = nl.Swap32(sa.SPI)
	msg.Id.Proto = unix.IPPROTO_ESP
	msg.Saddr.FromIP(sa.Src.AsSlice())
	msg.Lft.SoftByteLimit = nl.XFRM_INF
	msg.Lft.HardByteLimit = nl.XFRM_INF
	msg.Lft.SoftPacketLimit = nl.XFRM_INF
	msg.Lft.HardPacketLimit = nl.XFRM_INF

	return msg
}

// DeleteSA removes the SA (src, dst, spi). It returns ErrNotFound if the
// kernel has none. The kernel finds SAs by (dst, spi), so src does not
// narrow the match.
func (k *Kernel) DeleteSA(src, dst netip.Addr, spi uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	err := k.h.XfrmStateDel(&netlink.XfrmState{
		Src: src.AsSlice(), Dst: dst.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Spi: int(spi),
	})

	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ESRCH), errors.Is(err, unix.ENOENT):
		return ErrNotFound
	default:
		return fmt.Errorf("espgroup: delete SA %s->%s spi %#x: %w", src, dst, spi, err)
	}
}

// Flush removes this package's policies and SAs, whatever run left them.
func (k *Kernel) Flush() error {
	return errors.Join(k.PrunePolicies(nil), k.FlushSAs())
}

// PrunePolicies removes this package's policies except those in keep,
// whatever run left them.
func (k *Kernel) PrunePolicies(keep []netlink.XfrmPolicy) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	want := make(map[string]struct{}, len(keep))
	for i := range keep {
		want[policyKey(&keep[i])] = struct{}{}
	}

	pols, err := k.h.XfrmPolicyList(netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("espgroup: list policies: %w", err)
	}

	var errs []error

	for i := range pols {
		if !ownPolicy(pols[i]) {
			continue
		}

		if _, ok := want[policyKey(&pols[i])]; ok {
			continue
		}

		if delErr := k.h.XfrmPolicyDel(&pols[i]); delErr != nil && !errors.Is(delErr, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("espgroup: flush policy: %w", delErr))
		}
	}

	return errors.Join(errs...)
}

// policyKey identifies a policy by what this package sets on it.
func policyKey(p *netlink.XfrmPolicy) string {
	return fmt.Sprintf("%d|%s|%s|%d|%d|%d|%d", p.Dir, ipNetString(p.Src), ipNetString(p.Dst), p.Proto, p.DstPort,
		p.Ifindex, p.Priority)
}

func ipNetString(n *net.IPNet) string {
	if n == nil {
		return ""
	}

	ones, _ := n.Mask.Size()

	return fmt.Sprintf("%s/%d", n.IP.To16(), ones)
}

// FlushSAs removes this package's SAs, whatever run left them.
func (k *Kernel) FlushSAs() error {
	k.mu.Lock()
	defer k.mu.Unlock()

	var errs []error

	req := k.request(nl.XFRM_MSG_GETSA, unix.NLM_F_DUMP)
	req.AddData(&nl.XfrmUsersaId{Family: nl.FAMILY_V4, Proto: unix.IPPROTO_ESP})

	msgs, err := req.Execute(unix.NETLINK_XFRM, nl.XFRM_MSG_NEWSA)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("espgroup: list SAs: %w", err))...)
	}

	for _, m := range msgs {
		if len(m) < nl.SizeofXfrmUsersaInfo {
			continue
		}

		info := nl.DeserializeXfrmUsersaInfo(m)
		if info.Family != nl.FAMILY_V4 || info.Id.Proto != unix.IPPROTO_ESP || info.Reqid != ReqID {
			continue
		}

		delErr := k.h.XfrmStateDel(&netlink.XfrmState{
			Src: net.IP(info.Saddr[:4]), Dst: net.IP(info.Id.Daddr[:4]),
			Proto: netlink.XFRM_PROTO_ESP, Spi: int(nl.Swap32(info.Id.Spi)),
		})
		if delErr != nil && !errors.Is(delErr, unix.ESRCH) && !errors.Is(delErr, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("espgroup: flush SA: %w", delErr))
		}
	}

	return errors.Join(errs...)
}

func ownPolicy(p netlink.XfrmPolicy) bool {
	switch p.Priority {
	case BypassPriority:
		return len(p.Tmpls) == 0
	case GuardPriority:
		return len(p.Tmpls) == 0 && p.Action == netlink.XFRM_POLICY_BLOCK
	case ESPPriority:
		for _, t := range p.Tmpls {
			if t.Reqid == ReqID {
				return true
			}
		}
	}

	return false
}

// probeSPI names the throwaway SA Probe installs toward 127.0.0.2; nothing is
// ever sent to 127.0.0.2.
const probeSPI = 0x100

// Probe installs and removes a throwaway SA with this package's cipher.
// It fails when the kernel lacks ESP or AES-GCM support, before any
// policy could make traffic depend on them.
func (k *Kernel) Probe() error {
	key := make([]byte, SAKeyLen)
	sa := SA{Src: netip.AddrFrom4([4]byte{127, 0, 0, 1}), Dst: netip.AddrFrom4([4]byte{127, 0, 0, 2}), Key: key, SPI: probeSPI}

	_ = ignoreNotFound(k.DeleteSA(sa.Src, sa.Dst, sa.SPI)) // a probe a crashed run left

	if err := k.AddOutbound(sa); err != nil {
		return fmt.Errorf("espgroup: kernel has no ESP with %s (kmod-ipsec4, kmod-crypto-gcm, kmod-crypto-seqiv): %w", aeadName, err)
	}

	return ignoreNotFound(k.DeleteSA(sa.Src, sa.Dst, sa.SPI))
}

// OutboundSeqs returns the 64-bit sequence number of every ESP SA whose
// source is src, by SPI: what the next announce of each carries.
func (k *Kernel) OutboundSeqs(src netip.Addr) (map[uint32]uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	req := k.request(nl.XFRM_MSG_GETSA, unix.NLM_F_DUMP)
	req.AddData(&nl.XfrmUsersaId{Family: nl.FAMILY_V4, Proto: unix.IPPROTO_ESP})

	msgs, err := req.Execute(unix.NETLINK_XFRM, nl.XFRM_MSG_NEWSA)
	if err != nil {
		return nil, fmt.Errorf("espgroup: list SAs: %w", err)
	}

	out := make(map[uint32]uint64, len(msgs))

	for _, m := range msgs {
		if spi, seq, ok := ParseOutboundSeq(m, src); ok {
			out[spi] = seq
		}
	}

	return out, nil
}

// ParseOutboundSeq reads the SPI and ESN output sequence number from one
// XFRM_MSG_NEWSA payload, if it is an IPv4 ESP SA from src with ESN.
func ParseOutboundSeq(m []byte, src netip.Addr) (spi uint32, seq uint64, ok bool) {
	if len(m) < nl.SizeofXfrmUsersaInfo {
		return 0, 0, false
	}

	info := nl.DeserializeXfrmUsersaInfo(m)
	if info.Family != nl.FAMILY_V4 || info.Id.Proto != unix.IPPROTO_ESP {
		return 0, 0, false
	}

	if netip.AddrFrom4([4]byte(info.Saddr[:4])) != src {
		return 0, 0, false
	}

	attrs, err := nl.ParseRouteAttr(m[nl.SizeofXfrmUsersaInfo:])
	if err != nil {
		return 0, 0, false
	}

	for _, a := range attrs {
		if a.Attr.Type != nl.XFRMA_REPLAY_ESN_VAL || len(a.Value) < esnMinLen {
			continue
		}

		lo := nl.NativeEndian().Uint32(a.Value[esnOSeqOff:])
		hi := nl.NativeEndian().Uint32(a.Value[esnOSeqHiOff:])

		return nl.Swap32(info.Id.Spi), uint64(hi)<<32 | uint64(lo), true
	}

	return 0, 0, false
}

// SAID names one SA: its addresses and SPI.
type SAID struct {
	Src netip.Addr
	Dst netip.Addr
	SPI uint32
}

// InboundSeqs returns the highest received ESN sequence number of every
// IPv4 ESP SA of this package that is not from local: the inbound SAs.
func (k *Kernel) InboundSeqs(local netip.Addr) (map[SAID]uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	req := k.request(nl.XFRM_MSG_GETSA, unix.NLM_F_DUMP)
	req.AddData(&nl.XfrmUsersaId{Family: nl.FAMILY_V4, Proto: unix.IPPROTO_ESP})

	msgs, err := req.Execute(unix.NETLINK_XFRM, nl.XFRM_MSG_NEWSA)
	if err != nil {
		return nil, fmt.Errorf("espgroup: list SAs: %w", err)
	}

	out := make(map[SAID]uint64, len(msgs))

	for _, m := range msgs {
		if id, seq, ok := ParseInboundSeq(m, local); ok {
			out[id] = seq
		}
	}

	return out, nil
}

// ParseInboundSeq reads the SA and its highest received ESN sequence
// number from one XFRM_MSG_NEWSA payload, if it is an IPv4 ESP SA of this
// package (ReqID) with ESN whose source is not local.
func ParseInboundSeq(m []byte, local netip.Addr) (id SAID, seq uint64, ok bool) {
	if len(m) < nl.SizeofXfrmUsersaInfo {
		return SAID{}, 0, false
	}

	info := nl.DeserializeXfrmUsersaInfo(m)
	if info.Family != nl.FAMILY_V4 || info.Id.Proto != unix.IPPROTO_ESP || info.Reqid != ReqID {
		return SAID{}, 0, false
	}

	src := netip.AddrFrom4([4]byte(info.Saddr[:4]))
	if src == local {
		return SAID{}, 0, false
	}

	attrs, err := nl.ParseRouteAttr(m[nl.SizeofXfrmUsersaInfo:])
	if err != nil {
		return SAID{}, 0, false
	}

	for _, a := range attrs {
		if a.Attr.Type != nl.XFRMA_REPLAY_ESN_VAL || len(a.Value) < esnMinLen {
			continue
		}

		lo := nl.NativeEndian().Uint32(a.Value[esnSeqOff:])
		hi := nl.NativeEndian().Uint32(a.Value[esnSeqHiOff:])
		id = SAID{Src: src, Dst: netip.AddrFrom4([4]byte(info.Id.Daddr[:4])), SPI: nl.Swap32(info.Id.Spi)}

		return id, uint64(hi)<<32 | uint64(lo), true
	}

	return SAID{}, 0, false
}

// SetLarvalDrop sets net.core.xfrm_larval_drop under procSys (normally
// /proc/sys). With drop false the kernel queues a flow's first packets
// while its outbound SA is being made instead of dropping them.
func SetLarvalDrop(procSys string, drop bool) error {
	v := []byte("0\n")
	if drop {
		v = []byte("1\n")
	}

	p := filepath.Join(procSys, "net", "core", "xfrm_larval_drop")
	if err := os.WriteFile(p, v, 0o644); err != nil { //nolint:gosec // G306: a sysctl file; the mode is ignored
		return fmt.Errorf("espgroup: set xfrm_larval_drop: %w", err)
	}

	return nil
}

// Flow is the source and destination of a packet the kernel holds for want
// of an outbound SA.
type Flow struct {
	Src netip.Addr
	Dst netip.Addr
}

// AcquireSocket receives the kernel's XFRM_MSG_ACQUIRE notifications.
type AcquireSocket struct {
	s *nl.NetlinkSocket
}

// ListenAcquire subscribes to ACQUIRE notifications in the current network
// namespace. Read blocks for at most timeout, so a reader can notice its
// context ending.
func ListenAcquire(timeout unix.Timeval) (*AcquireSocket, error) {
	s, err := nl.Subscribe(unix.NETLINK_XFRM, nl.XFRMNLGRP_ACQUIRE)
	if err != nil {
		return nil, fmt.Errorf("espgroup: subscribe to ACQUIRE: %w", err)
	}

	if err := s.SetReceiveTimeout(&timeout); err != nil {
		s.Close()

		return nil, fmt.Errorf("espgroup: ACQUIRE timeout: %w", err)
	}

	return &AcquireSocket{s: s}, nil
}

// Read returns the IPv4 flows of the ACQUIREs in one netlink read. On
// timeout it returns no flows and an error that errors.Is unix.EAGAIN.
func (a *AcquireSocket) Read() ([]Flow, error) {
	msgs, _, err := a.s.Receive()
	if err != nil {
		return nil, fmt.Errorf("espgroup: read ACQUIRE: %w", err)
	}

	out := make([]Flow, 0, len(msgs))

	for _, m := range msgs {
		if m.Header.Type != nl.XFRM_MSG_ACQUIRE {
			continue
		}

		if f, ok := ParseAcquire(m.Data); ok {
			out = append(out, f)
		}
	}

	return out, nil
}

// Close closes the socket.
func (a *AcquireSocket) Close() {
	a.s.Close()
}

// ParseAcquire reads the flow from one ACQUIRE payload (struct
// xfrm_user_acquire). It reports false for short or non-IPv4 payloads.
func ParseAcquire(b []byte) (Flow, bool) {
	if len(b) < acquireMinLen {
		return Flow{}, false
	}

	family := nl.NativeEndian().Uint16(b[acquireSelFamily:])
	if family != unix.AF_INET {
		return Flow{}, false
	}

	return Flow{
		Src: netip.AddrFrom4([4]byte(b[acquireSelSaddr : acquireSelSaddr+4])),
		Dst: netip.AddrFrom4([4]byte(b[acquireSelDaddr : acquireSelDaddr+4])),
	}, true
}
