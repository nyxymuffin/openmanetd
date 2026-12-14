package espgroup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Timing shared with the mesh emulator.
const (
	// installDelay separates an SA's first announce from installing it, so
	// receivers can install theirs before the kernel's held packets leave.
	installDelay = 50 * time.Millisecond
	// refreshEvery is how soon an SA that carried traffic is first
	// re-announced. Each refresh doubles the wait, up to refreshMax, so an
	// SA towards a node that never accepts it (another group's node or an
	// outsider) costs few announces; a served key request starts it over.
	refreshEvery = 5 * time.Second
	refreshMax   = time.Minute
	// groupAnswerGap is the least time between two answers for one
	// multicast SA. The answer goes to the group address, so one answer
	// serves every member that asked at about the same time.
	groupAnswerGap = 500 * time.Millisecond
	// peerSyncEvery is how often the peer list is re-read.
	peerSyncEvery = 10 * time.Second
	// tick is the daemon's timer resolution.
	tick = 50 * time.Millisecond
	// ignoreUnanswered and ignoreNotJoined: how long an SPI nobody answers
	// for, or one sent to a group this node has not joined, is skipped. A
	// sender that answered none of an SPI's requests is not asked again for
	// ignoreUnanswered, unless one of its announces installs.
	ignoreUnanswered = 5 * time.Minute
	ignoreNotJoined  = 2 * time.Second
	// joinedCache bounds how often /proc/net/igmp is read.
	joinedCache = time.Second
	// readTimeout lets blocking readers notice shutdown.
	readTimeout = 500 * time.Millisecond
	// errorBackoff spaces retries after an unexpected socket error.
	errorBackoff = time.Second
	// maxIgnore bounds the ignored-SPI table; past it, unknown SPIs are
	// neither asked about nor filtered.
	maxIgnore = 1024
	// txIdle is how long an outbound SA may send nothing before it is
	// removed; the next packet to its destination makes a fresh one (one
	// ACQUIRE and announce, as at first contact). Without it every node a
	// host ever sent to would hold a table slot until the group stops.
	txIdle = 10 * time.Minute
	// rxIdle is how long an inbound SA may receive nothing before it is
	// removed. It is longer than txIdle plus refreshMax, so a sender's own
	// expiry and its last refresh come first; a sender that still uses the
	// SA gets it back through a key request.
	rxIdle = 15 * time.Minute
	// idleSweep is how often SA activity is read from the kernel.
	idleSweep = 30 * time.Second
	// evictMinIdle is the least idle time of an SA evicted to make room
	// when a table is full; with none that idle, the new SA is refused
	// (fail-closed: traffic to it is dropped, never sent in clear).
	//
	// It must exceed twice FreshnessWindow plus idleSweep, and rxIdle with
	// it. A removed inbound SA can be reinstalled only by an announce that
	// is still fresh, and an SA idle this long has carried no packet since
	// any announce that fresh, so the reinstalled SA's replay window
	// starts above every packet an attacker could have captured on it.
	evictMinIdle = 2 * time.Minute
	// MaxPeers bounds the policy table.
	MaxPeers = 1024
	// maxTx bounds outbound SAs (peers plus multicast groups).
	maxTx = MaxPeers + 256
	// DefaultRekeyOverlap is Config.RekeyOverlap's default.
	DefaultRekeyOverlap = 5 * time.Minute
)

var (
	// ErrNotRunning is returned by Rekey when no run is going.
	ErrNotRunning = errors.New("espgroup: not running")
	// ErrRekeyScope is returned by Rekey for a config with another group
	// or local address: that is a new run, not a new key.
	ErrRekeyScope = errors.New("espgroup: rekey changes the group or local address")
)

// askBackoff spaces key requests for one unknown SPI: about ten seconds of
// asking, then the SPI is ignored (a refresh announce still installs it).
func askBackoff(try int) (time.Duration, bool) {
	if try >= 10 {
		return 0, false
	}

	if try == 0 {
		return 500 * time.Millisecond, true
	}

	return time.Second, true
}

// burst is when an SA is announced after it is made.
func burst() []time.Duration {
	return []time.Duration{0, 300 * time.Millisecond, time.Second}
}

// Config is what the daemon needs to run one group on this node.
type Config struct {
	Log zerolog.Logger
	// Peers returns the mesh nodes' addresses. ESP is required between
	// this node and each of them.
	Peers func(ctx context.Context) ([]netip.Addr, error)
	// Cover lists IPv4 prefixes that hold mesh node addresses only, never
	// a client's (MIND's node block). ESP is required between this node
	// and every address in them from the start, known peer or not, so a
	// node the peer list has not caught up with gets no plaintext. Peers
	// inside a covered prefix need no policies of their own.
	Cover []netip.Prefix
	// Mesh is the mesh subnet. Set with Cover (MIND), it turns on the
	// gateway tunnel (Daemon.SetGateway); zero leaves it off.
	Mesh netip.Prefix
	// Local is this node's mesh address.
	Local netip.Addr
	// CaptureIface is where ESP under unknown SPIs is seen (the mesh
	// bridge). Empty disables key requests; refresh announces still
	// install missed SAs within refreshMax.
	CaptureIface string
	// ProcSys and IGMPPath default to /proc/sys and /proc/net/igmp.
	ProcSys  string
	IGMPPath string
	// CAK is the group key; it is copied.
	CAK   []byte
	Group GroupID
	// Port defaults to Port.
	Port uint16
	// RekeyOverlap is how long Rekey keeps the previous group key; 0 means
	// DefaultRekeyOverlap. See Daemon.Rekey.
	RekeyOverlap time.Duration
}

// GatewayRole is this node's place on the gateway hop (MIND's gateway
// follower): a gateway serving its group's followers, or a follower of Via.
type GatewayRole struct {
	// Via is the gateway this node follows; invalid when it has none.
	Via netip.Addr
	// Self is set when this node is a gateway (batman-adv gw_mode server).
	Self bool
}

// Stats is a snapshot of the daemon.
type Stats struct {
	StartedAt time.Time
	// Via is the gateway this node tunnels to (GatewayRole.Via).
	Via       netip.Addr
	LastError string
	// Cover is the number of covered prefixes (Config.Cover).
	Cover int
	Peers int
	// Unprotected is the number of listed peers outside the cover whose
	// policies the last sync could not install: traffic with them is not
	// required to be ESP until a later sync installs them.
	Unprotected    int
	Outbound       int
	Inbound        int
	InboundSenders int
	Announced      uint64
	Installed      uint64
	Rejected       uint64
	RequestsSent   uint64
	RequestsServed uint64
	// Rekeys counts Rekey calls that changed the key.
	Rekeys uint64
	// Expired counts SAs removed for idleness, both directions.
	Expired uint64
	// Evicted counts idle SAs removed to make room in a full table.
	Evicted uint64
	// Tunnels counts installed gateway tunnel SAs, both directions.
	Tunnels int
	// Overlapping is true while the previous key from a Rekey is kept.
	Overlapping bool
	Running     bool
	// Gateway is set while this node serves as its group's gateway.
	Gateway bool
}

// Daemon runs ESP group keying: it makes an outbound SA when the kernel
// asks for one, announces it, installs peers' announced SAs and asks for
// SAs it missed. Start and Stop may be called repeatedly; one run at a
// time.
type Daemon struct { //nolint:govet // fieldalignment: mu must sit directly above the fields it guards (.claude/rules/concurrency.md)
	mu   sync.Mutex // protects the fields below
	run  *run
	role GatewayRole // the last SetGateway, kept across runs
}

// Start begins a run in the calling thread's network namespace.
func (d *Daemon) Start(ctx context.Context, cfg Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.run != nil {
		return errors.New("espgroup: already running")
	}

	r, err := newRun(ctx, cfg, d.role)
	if err != nil {
		return err
	}

	d.run = r

	return nil
}

// Rekey changes the running group's key in place: policies and SAs stay,
// so nothing is sent in clear and flows keep their SAs. For
// cfg.RekeyOverlap (DefaultRekeyOverlap when 0) the previous key is kept:
// announces and key requests under either key are accepted, and this node
// keeps making and announcing its SAs under the previous key, so members
// that have not taken the new key yet keep accepting them. When the
// overlap ends, SAs made under the previous key are removed and the next
// packet makes a new SA under the new key. A rollout of the new key that
// takes longer than the overlap still splits the group until every member
// has it. The overlap also delays, by that long, a removed member losing
// access. Rekey during an overlap ends that overlap first. Only CAK and
// RekeyOverlap are read from cfg; its Group and Local must match the run.
func (d *Daemon) Rekey(cfg Config) error {
	d.mu.Lock()
	r := d.run
	d.mu.Unlock()

	if r == nil {
		return ErrNotRunning
	}

	return r.rekey(cfg)
}

// SetGateway tells the daemon this node's place on the gateway hop. MIND
// calls it every gateway poll; it costs nothing when nothing changed. It
// is kept across runs, so a run started later begins with it. Until the
// first call a follower's internet traffic into the mesh is blocked.
func (d *Daemon) SetGateway(role GatewayRole) {
	d.mu.Lock()
	d.role = role
	r := d.run
	d.mu.Unlock()

	if r != nil {
		r.setRole(role)
	}
}

// Stop ends the run and removes its policies and SAs. With no run it
// removes whatever policies and SAs of this package are left.
func (d *Daemon) Stop() error {
	d.mu.Lock()
	r := d.run
	d.run = nil
	d.mu.Unlock()

	if r == nil {
		// Nothing running, yet a failed start, a run that ended
		// without Stop, or the boot guard may have left policies that
		// keep the mesh closed. Stop is how the group is turned off,
		// so they go too.
		return FlushLeftovers()
	}

	return r.stop()
}

// Stats returns a snapshot; Running is false when stopped.
func (d *Daemon) Stats() Stats {
	d.mu.Lock()
	r := d.run
	d.mu.Unlock()

	if r == nil {
		return Stats{}
	}

	return r.stats()
}

type txSA struct {
	gen       *keyGen // the group key the SA was made and is announced under
	made      time.Time
	installAt time.Time
	nextRefr  time.Time
	answered  time.Time // last answer to a key request, for a multicast SA
	idle      idleMark  // traffic seen by the idle sweep
	key       []byte
	burst     []time.Duration
	seq       uint64
	sentSeq   uint64
	refreshes int // refresh announces since the SA was made or last asked for
	spi       uint32
	nonce     Nonce
	installed bool
	busy      bool
	// retired: the SA's key generation ended while it was being
	// installed; installDue removes it once the install returns.
	retired bool
}

// keyGen is one group key and the hello key derived from it.
type keyGen struct {
	cak      []byte
	helloKey []byte
}

func newKeyGen(cak []byte, gid GroupID) (*keyGen, error) {
	if len(cak) != CAKLen {
		return nil, ErrCAKLength
	}

	hk, err := HelloKey(cak, gid)
	if err != nil {
		return nil, err
	}

	return &keyGen{cak: append([]byte(nil), cak...), helloKey: hk}, nil
}

func (g *keyGen) wipe() {
	clear(g.cak)
	clear(g.helloKey)
}

type ask struct {
	at  time.Time
	try int
}

// idleMark is an SA's sequence number when last read and when it last
// moved. A different SPI under the same mark means a new SA: it starts
// active.
type idleMark struct {
	active time.Time
	seq    uint64
	spi    uint32
}

// touch records seq for the SA spi at now and reports how long the SA has
// been idle.
func (m *idleMark) touch(spi uint32, seq uint64, now time.Time) time.Duration {
	if m.active.IsZero() || m.spi != spi || m.seq != seq {
		*m = idleMark{active: now, seq: seq, spi: spi}
	}

	return now.Sub(m.active)
}

type run struct { //nolint:govet // fieldalignment: mu must sit directly above the fields it guards (.claude/rules/concurrency.md); 8 bytes in the same size class
	start    time.Time
	log      zerolog.Logger
	cancel   context.CancelFunc
	kernel   *Kernel
	conn     *Conn
	acquire  *AcquireSocket
	capture  *CaptureSocket
	checker  *Checker
	peersFn  func(ctx context.Context) ([]netip.Addr, error)
	cover    []netip.Prefix // fixed for the run
	mesh     netip.Prefix   // the mesh subnet; invalid: no gateway tunnel. Fixed for the run
	meshIdx  int            // the mesh interface's index, for the follower tunnel policy
	roleMu   sync.Mutex     // serializes role and LAN policy changes
	igmpPath string
	wg       sync.WaitGroup
	local    netip.Addr
	loIndex  int
	port     uint16
	group    GroupID
	stopping atomic.Bool // set by stop before the socket closes
	overlap  time.Duration
	rekeyMu  sync.Mutex // serializes rekey calls

	mu sync.Mutex // protects the fields below
	// cur is the group key; prev is the one Rekey replaced, kept until
	// prevUntil. Retired generations are wiped at stop, not when retired:
	// an announce may still be encoding with one.
	cur         *keyGen
	prev        *keyGen
	prevUntil   time.Time
	retired     []*keyGen
	tx          map[txKey]*txSA
	role        GatewayRole             // applied; tick loop writes it (applyRole)
	nextRole    GatewayRole             // the last SetGateway, for applyRole
	followers   map[netip.Addr]struct{} // a gateway's followers with tunnel policies installed
	lan         []netip.Prefix          // a follower's non-mesh networks, bypassed inbound
	peers       map[netip.Addr]struct{}
	unprotected int  // listed peers whose policies the last sync could not install
	pruned      bool // stale policies and the boot guard removed; tick loop only after start
	inbound     map[flow]uint32
	rxIdle      map[flow]idleMark // activity of the inbound SAs, by flow
	asks        map[spiKey]ask
	ignore      map[uint32]time.Time
	silent      map[netip.Addr]time.Time // senders that answered no key request, until
	joined      map[netip.Addr]struct{}
	joinedAt    time.Time
	filterSPIs  map[uint32]struct{}
	filterAt    time.Time
	filterDirt  bool
	lastErr     string
	counters    Stats
}

func newRun(ctx context.Context, cfg Config, role GatewayRole) (*run, error) {
	if len(cfg.CAK) != CAKLen {
		return nil, ErrCAKLength
	}

	if !cfg.Local.Is4() {
		return nil, ErrNotIPv4
	}

	cover := make([]netip.Prefix, 0, len(cfg.Cover))

	for _, p := range cfg.Cover {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, ErrNotIPv4
		}

		cover = append(cover, p.Masked())
	}

	if cfg.Mesh.IsValid() && !cfg.Mesh.Addr().Is4() {
		return nil, ErrNotIPv4
	}

	gen, err := newKeyGen(cfg.CAK, cfg.Group)
	if err != nil {
		return nil, err
	}

	r := &run{
		cover:     cover,
		mesh:      meshFor(cfg.Mesh, cover),
		start:     time.Now(),
		log:       cfg.Log,
		cur:       gen,
		overlap:   overlapOrDefault(cfg.RekeyOverlap),
		local:     cfg.Local,
		group:     cfg.Group,
		port:      cfg.Port,
		peersFn:   cfg.Peers,
		igmpPath:  cfg.IGMPPath,
		checker:   NewChecker(cfg.Local, maxTx),
		tx:        make(map[txKey]*txSA),
		role:      role,
		nextRole:  role,
		followers: make(map[netip.Addr]struct{}),
		peers:     make(map[netip.Addr]struct{}),
		inbound:   make(map[flow]uint32),
		rxIdle:    make(map[flow]idleMark),
		asks:      make(map[spiKey]ask),
		ignore:    make(map[uint32]time.Time),
		silent:    make(map[netip.Addr]time.Time),
	}

	if r.port == 0 {
		r.port = Port
	}

	if r.igmpPath == "" {
		r.igmpPath = "/proc/net/igmp"
	}

	procSys := cfg.ProcSys
	if procSys == "" {
		procSys = "/proc/sys"
	}

	if err := r.open(ctx, procSys, cfg.CaptureIface); err != nil {
		r.abort()

		return nil, err
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r.cancel = cancel

	// Policies an earlier run left stay in force until this run's replace
	// them, so nothing leaves in clear across a restart. Those of peers
	// that are gone are removed once the peer list has been read.
	if r.syncPeers(runCtx) {
		r.pruneStalePolicies()
	}

	r.wg.Add(3)

	go r.udpLoop(runCtx)
	go r.acquireLoop(runCtx)
	go r.tickLoop(runCtx)

	if r.capture != nil {
		r.wg.Add(1)

		go r.captureLoop(runCtx)
	}

	return r, nil
}

func (r *run) open(ctx context.Context, procSys, captureIface string) error {
	if err := SetLarvalDrop(procSys, false); err != nil {
		// Not fatal: the kernel then drops a flow's first packets instead
		// of holding them while the SA is made.
		r.log.Warn().Err(err).Msg("ESP: could not set xfrm_larval_drop; first packets of new flows will drop")
	}

	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return fmt.Errorf("espgroup: loopback: %w", err)
	}

	r.loIndex = lo.Index

	if r.kernel, err = NewKernel(); err != nil {
		return err
	}

	// Refuse to require ESP the kernel cannot do: that would drop every
	// packet to a peer instead of failing here.
	if probeErr := r.kernel.Probe(); probeErr != nil {
		return probeErr
	}

	// A run that ended without Stop left policies and SAs. Stale SAs
	// would keep ACQUIRE from firing and leave this run unable to answer,
	// so they go; the policies stay (InstallPolicies replaces them in
	// place) so that nothing is sent in clear while this run starts.
	if flushErr := r.kernel.FlushSAs(); flushErr != nil {
		return flushErr
	}

	if r.mesh.IsValid() {
		// The follower's tunnel policy is limited to what it routes into
		// the mesh; without the mesh interface it cannot be.
		mi, miErr := net.InterfaceByName(captureIface)
		if miErr != nil {
			return fmt.Errorf("espgroup: mesh interface for the gateway tunnel: %w", miErr)
		}

		r.meshIdx = mi.Index
		r.lan = r.readLAN()
	}

	if polErr := r.kernel.InstallPolicies(r.basePolicies()); polErr != nil {
		return polErr
	}

	if r.conn, err = Listen(ctx, r.local, r.port); err != nil {
		return err
	}

	tv := unix.NsecToTimeval(readTimeout.Nanoseconds())

	if r.acquire, err = ListenAcquire(tv); err != nil {
		return err
	}

	if captureIface != "" {
		c, capErr := ListenCapture(captureIface, tv)
		if capErr != nil {
			r.log.Warn().Err(capErr).Msg("ESP: key requests off; missed SAs install from refresh announces")
		} else {
			r.capture = c
		}
	}

	return nil
}

// abort undoes a failed open: sockets, the base policies and the kernel
// handle.
func (r *run) abort() {
	if r.conn != nil {
		_ = r.conn.Close() // shutting down
	}

	r.closeReaders()

	// The policies stay: a start that fails leaves the node closed, as
	// the boot guard does, never open. The next start replaces them, and
	// Stop removes them when the group is turned off.
	if r.kernel != nil {
		r.kernel.Close()
	}

	r.cur.wipe()
}

// closeReaders closes the ACQUIRE and capture sockets. Their loops must
// have exited: a closed fd number can be reused by another socket.
func (r *run) closeReaders() {
	if r.acquire != nil {
		r.acquire.Close()
	}

	if r.capture != nil {
		r.capture.Close()
	}
}

func (r *run) stop() error {
	r.stopping.Store(true)
	r.cancel()
	_ = r.conn.Close() // unblocks udpLoop; the other loops time out within readTimeout
	r.wg.Wait()
	r.closeReaders()

	r.mu.Lock()

	peers := make([]netip.Addr, 0, len(r.peers))
	for p := range r.peers {
		peers = append(peers, p)
	}

	tx := make(map[txKey]uint32, len(r.tx))
	for k, t := range r.tx {
		if t.installed {
			tx[k] = t.spi
		}
	}

	in := make(map[flow]uint32, len(r.inbound))
	for f, spi := range r.inbound {
		in[f] = spi
	}
	r.mu.Unlock()

	var errs []error

	errs = append(errs, r.kernel.RemovePolicies(r.basePolicies()))
	for _, p := range peers {
		errs = append(errs, r.kernel.RemovePolicies(PeerPolicies(r.local, p)))
	}

	for k, spi := range tx {
		errs = append(errs, ignoreNotFound(r.kernel.DeleteSA(r.local, k.dst, spi)))
	}

	for f, spi := range in {
		errs = append(errs, ignoreNotFound(r.kernel.DeleteSA(f.src, f.dst, spi)))
	}

	// Whatever else of this package is left goes too: the boot guard, if
	// no peer sync ever succeeded to prune it, and stale peers' policies.
	errs = append(errs, r.kernel.PrunePolicies(nil))

	r.kernel.Close()

	r.mu.Lock()
	for _, t := range r.tx {
		clear(t.key)
	}

	for _, g := range append([]*keyGen{r.cur, r.prev}, r.retired...) {
		if g != nil {
			g.wipe()
		}
	}
	r.mu.Unlock()

	return errors.Join(errs...)
}

func ignoreNotFound(err error) error {
	if errors.Is(err, ErrNotFound) {
		return nil
	}

	return err
}

func (r *run) stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()

	s := r.counters
	s.Running = true
	s.StartedAt = r.start
	s.LastError = r.lastErr
	s.Cover = len(r.cover)
	s.Peers = len(r.peers)
	s.Unprotected = r.unprotected
	s.Inbound = len(r.inbound)
	s.Overlapping = r.prev != nil
	s.Gateway = r.role.Self
	s.Via = r.role.Via

	senders := make(map[netip.Addr]struct{}, len(r.inbound))
	for f := range r.inbound {
		senders[f.src] = struct{}{}
	}

	s.InboundSenders = len(senders)

	for f := range r.inbound {
		if f.tunnel {
			s.Tunnels++
		}
	}

	for k, t := range r.tx {
		if t.installed {
			s.Outbound++

			if k.tunnel {
				s.Tunnels++
			}
		}
	}

	return s
}

// fail records and logs an error. A send or receive on the socket that
// stop has just closed is not one: it is the run ending.
func (r *run) fail(what string, err error) {
	if r.stopping.Load() && errors.Is(err, net.ErrClosed) {
		return
	}

	r.mu.Lock()
	r.lastErr = what + ": " + err.Error()
	r.mu.Unlock()

	r.log.Warn().Err(err).Msg("ESP: " + what)
}

func (r *run) reject(why string) {
	r.mu.Lock()
	r.counters.Rejected++
	r.mu.Unlock()

	r.log.Debug().Str("why", why).Msg("ESP: frame rejected")
}

// ---- peers ----

// syncPeers installs policies for new peers and drops departed ones. It
// reports whether the peer list was read and every new peer's policies
// installed.
func (r *run) syncPeers(ctx context.Context) bool {
	if r.peersFn == nil {
		return true
	}

	list, err := r.peersFn(ctx)
	if err != nil {
		r.fail("read peers", err)

		return false
	}

	want := make(map[netip.Addr]struct{}, len(list))

	for _, p := range list {
		p = p.Unmap()
		if !p.Is4() || p == r.local || p.IsMulticast() || p.IsUnspecified() || len(want) >= MaxPeers {
			continue
		}

		if r.inCover(p) {
			continue // the cover's policies already require ESP
		}

		want[p] = struct{}{}
	}

	r.mu.Lock()

	var added, removed []netip.Addr

	for p := range want {
		if _, ok := r.peers[p]; !ok {
			added = append(added, p)
		}
	}

	for p := range r.peers {
		if _, ok := want[p]; !ok {
			removed = append(removed, p)
		}
	}
	r.mu.Unlock()

	failed := 0

	for _, p := range added {
		if err := r.kernel.InstallPolicies(PeerPolicies(r.local, p)); err != nil {
			_ = r.kernel.RemovePolicies(PeerPolicies(r.local, p)) // undo a partial install; retried next sync
			r.fail("install peer policies", err)

			failed++

			continue
		}

		r.mu.Lock()
		r.peers[p] = struct{}{}
		r.mu.Unlock()
	}

	r.mu.Lock()
	r.unprotected = failed
	r.mu.Unlock()

	for _, p := range removed {
		r.dropPeer(p)
	}

	return failed == 0
}

// basePolicies is the run's node-wide policies: BasePolicies, the
// cover's, and the gateway tunnel's for its role (rolePolicies). r.mu must
// not be held.
func (r *run) basePolicies() []netlink.XfrmPolicy {
	out := append(BasePolicies(r.local, r.loIndex), CoverPolicies(r.local, r.cover)...)

	return append(out, r.rolePolicies()...)
}

// inCover reports whether a is inside a covered prefix. r.cover is fixed
// for the run, so no lock is needed.
func (r *run) inCover(a netip.Addr) bool {
	for _, p := range r.cover {
		if p.Contains(a) {
			return true
		}
	}

	return false
}

// pruneStalePolicies removes this package's policies that the run does not
// want: those of peers an earlier run had and this one does not, and the
// boot guard (GuardPolicies), which the run's own policies have replaced.
// Until it succeeds the tick loop retries it after each good peer sync.
func (r *run) pruneStalePolicies() {
	keep := r.basePolicies()

	r.mu.Lock()
	for p := range r.peers {
		keep = append(keep, PeerPolicies(r.local, p)...)
	}
	r.mu.Unlock()

	if err := r.kernel.PrunePolicies(keep); err != nil {
		r.fail("remove stale policies", err)

		return
	}

	r.pruned = true
}

// ---- rekey ----

func overlapOrDefault(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultRekeyOverlap
	}

	return d
}

func (r *run) rekey(cfg Config) error {
	if cfg.Group != r.group || cfg.Local != r.local {
		return ErrRekeyScope
	}

	gen, err := newKeyGen(cfg.CAK, r.group)
	if err != nil {
		return err
	}

	r.rekeyMu.Lock()
	defer r.rekeyMu.Unlock()

	r.mu.Lock()
	same := bytes.Equal(gen.cak, r.cur.cak)
	overlapping := r.prev != nil
	r.mu.Unlock()

	if same {
		gen.wipe()

		return nil
	}

	if overlapping {
		r.endOverlap(time.Time{}, true)
	}

	r.mu.Lock()
	r.prev, r.cur = r.cur, gen
	r.prevUntil = time.Now().Add(overlapOrDefault(cfg.RekeyOverlap))
	r.counters.Rekeys++
	r.mu.Unlock()

	r.log.Info().Dur("overlap", overlapOrDefault(cfg.RekeyOverlap)).Msg("ESP: group key changed; previous key kept for the overlap")

	return nil
}

// sendGen is the key new SAs and key requests use: the previous key during
// an overlap, so members still on it accept them.
func (r *run) sendGen() *keyGen {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.prev != nil {
		return r.prev
	}

	return r.cur
}

// endOverlap drops the previous key when its overlap is over (or at once
// with force) and removes the outbound SAs made under it; the next packet
// to each of those destinations makes a new SA under the current key.
func (r *run) endOverlap(now time.Time, force bool) {
	type gone struct {
		dst netip.Addr
		spi uint32
	}

	r.mu.Lock()

	if r.prev == nil || (!force && now.Before(r.prevUntil)) {
		r.mu.Unlock()

		return
	}

	old := r.prev
	r.prev = nil
	r.retired = append(r.retired, old)

	var drop []gone

	for k, t := range r.tx {
		if t.gen != old {
			continue
		}

		if t.busy {
			t.retired = true

			continue
		}

		if t.installed {
			drop = append(drop, gone{dst: k.dst, spi: t.spi})
		}

		clear(t.key)
		delete(r.tx, k)
	}
	r.mu.Unlock()

	for _, g := range drop {
		if err := ignoreNotFound(r.kernel.DeleteSA(r.local, g.dst, g.spi)); err != nil {
			r.fail("remove outbound SA under the previous key", err)
		}
	}

	r.log.Info().Int("sas", len(drop)).Msg("ESP: rekey overlap over; SAs under the previous key removed")
}

// dropPeer removes a departed peer's policies and SAs.
func (r *run) dropPeer(p netip.Addr) {
	if err := r.kernel.RemovePolicies(PeerPolicies(r.local, p)); err != nil {
		r.fail("remove peer policies", err)
	}

	r.mu.Lock()
	delete(r.peers, p)

	t := r.tx[txKey{dst: p}]
	delete(r.tx, txKey{dst: p})

	var gone []flow

	for f := range r.inbound {
		if f.src == p {
			gone = append(gone, f)
		}
	}

	spis := make([]uint32, len(gone))
	for i, f := range gone {
		spis[i] = r.inbound[f]
		delete(r.inbound, f)
		delete(r.rxIdle, f)
	}
	r.mu.Unlock()

	if t != nil && t.installed {
		_ = ignoreNotFound(r.kernel.DeleteSA(r.local, p, t.spi)) // best effort: the peer is gone
	}

	if t != nil {
		clear(t.key)
	}

	for i, f := range gone {
		r.checker.forget(f)
		_ = ignoreNotFound(r.kernel.DeleteSA(f.src, f.dst, spis[i])) // best effort: the peer is gone
	}

	// Its gateway tunnel goes with it, and on a gateway its follower
	// policies.
	r.dropFollower(p)
	r.dropTunnel(p)
}

// isPeer reports whether ESP is required with a: a known peer, or any
// address in a covered prefix.
func (r *run) isPeer(a netip.Addr) bool {
	if r.inCover(a) {
		return true
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_, ok := r.peers[a]

	return ok
}

// ---- outbound ----

func (r *run) acquireLoop(ctx context.Context) {
	defer r.wg.Done()

	for ctx.Err() == nil {
		flows, err := r.acquire.Read()
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}

			if errors.Is(err, unix.ENOBUFS) {
				continue // missed some ACQUIREs; the kernel re-raises them
			}

			if ctx.Err() != nil {
				return
			}

			r.fail("read ACQUIRE", err)
			pause(ctx)

			continue
		}

		for _, f := range flows {
			r.onAcquire(f)
		}
	}
}

func (r *run) onAcquire(f Flow) {
	var k txKey

	switch {
	case f.Tunnel:
		// A gateway tunnel: the SA goes to the tunnel's far end, whatever
		// the inner addresses (on a gateway the source is an internet host).
		if !r.tunnelAllowed(f.Peer) {
			return
		}

		k = txKey{dst: f.Peer, tunnel: true}
	case f.Src != r.local || (!f.Dst.IsMulticast() && !r.isPeer(f.Dst)):
		return
	default:
		k = txKey{dst: f.Dst}
	}

	r.mu.Lock()
	_, have := r.tx[k]

	var (
		victim  txGone
		evicted bool
	)

	full := !have && len(r.tx) >= maxTx
	if full {
		victim, evicted = r.evictTxLocked(time.Now())
	}
	r.mu.Unlock()

	if have || (full && !evicted) {
		return // a full table of busy SAs: the packet is dropped, not sent in clear
	}

	if evicted {
		r.removeIdle([]txGone{victim}, nil)
	}

	spi, err := NewSPI(rand.Reader)
	if err != nil {
		r.fail("draw SPI", err)

		return
	}

	nonce, err := NewNonce(rand.Reader)
	if err != nil {
		r.fail("draw nonce", err)

		return
	}

	gen := r.sendGen()

	key, err := SAKey(gen.cak, r.group, r.local, k.dst, spi, nonce)
	if err != nil {
		r.fail("derive SA key", err)

		return
	}

	now := time.Now()
	t := &txSA{
		gen: gen, made: now, installAt: now.Add(installDelay), nextRefr: now.Add(jitter(refreshEvery)),
		key: key, burst: burst()[1:], spi: spi, nonce: nonce,
	}

	r.mu.Lock()
	if _, raced := r.tx[k]; raced {
		r.mu.Unlock()

		return
	}

	r.tx[k] = t
	r.mu.Unlock()

	r.announce(pendingAnnounce{gen: gen, dst: k.dst, spi: spi, nonce: nonce, tunnel: k.tunnel}, k.dst)
}

// pause waits errorBackoff after an unexpected read error, so a loop that
// keeps failing neither spins nor dies.
func pause(ctx context.Context) {
	t := time.NewTimer(errorBackoff)
	defer t.Stop()

	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/5)))
	if err != nil {
		return d
	}

	return d - d/10 + time.Duration(n.Int64())
}

// announce sends a's SA to to (its destination, or the multicast group
// for an answer to a group SA).
func (r *run) announce(a pendingAnnounce, to netip.Addr) {
	kind := KindAnnounce
	if a.tunnel {
		kind = KindAnnounceTunnel
	}

	frame, err := Encode(a.gen.helloKey, Message{
		Kind: kind, Group: r.group, Src: r.local, Dst: a.dst,
		SPI: a.spi, Nonce: a.nonce, Seq: a.seq, TimeMs: UnixMs(time.Now()),
	})
	if err != nil {
		r.fail("encode announce", err)

		return
	}

	if err := r.conn.Send(frame, to, r.port); err != nil {
		r.fail("send announce", err)

		return
	}

	r.mu.Lock()
	r.counters.Announced++
	r.mu.Unlock()
}

type pendingAnnounce struct {
	gen    *keyGen
	dst    netip.Addr
	seq    uint64
	spi    uint32
	nonce  Nonce
	tunnel bool
}

func (r *run) tickLoop(ctx context.Context) {
	defer r.wg.Done()

	t := time.NewTicker(tick)
	defer t.Stop()

	lastPeers := time.Now()
	lastIdle := lastPeers

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			r.installDue(now)
			r.burstDue(now)
			r.refreshDue(now)
			r.endOverlap(now, false)
			r.applyRole()

			if now.Sub(lastPeers) >= peerSyncEvery {
				if r.syncPeers(ctx) && !r.pruned {
					r.pruneStalePolicies() // the first sync failed: the guard and stale peers are still up
				}

				r.syncLAN()

				lastPeers = now
			}

			if now.Sub(lastIdle) >= idleSweep {
				r.expireIdle(now)

				lastIdle = now
			}

			r.refilter(now)
		}
	}
}

func (r *run) installDue(now time.Time) {
	type job struct {
		k   txKey
		key []byte
		spi uint32
	}

	r.mu.Lock()

	var jobs []job

	for k, t := range r.tx {
		if !t.installed && !t.busy && !now.Before(t.installAt) {
			t.busy = true
			jobs = append(jobs, job{k: k, key: t.key, spi: t.spi})
		}
	}
	r.mu.Unlock()

	for _, j := range jobs {
		err := r.kernel.AddOutbound(SA{Src: r.local, Dst: j.k.dst, Key: j.key, SPI: j.spi, Tunnel: j.k.tunnel})

		r.mu.Lock()
		t := r.tx[j.k]

		retire := false

		switch {
		case t == nil || t.spi != j.spi:
		case t.retired:
			// Its key generation ended during the install.
			clear(t.key)
			delete(r.tx, j.k)

			retire = err == nil
		case err != nil:
			// The next packet raises a fresh ACQUIRE with a new SPI.
			clear(t.key)
			delete(r.tx, j.k)
		default:
			t.installed, t.busy = true, false
			clear(t.key)
			t.key = nil
		}
		r.mu.Unlock()

		if retire {
			if delErr := ignoreNotFound(r.kernel.DeleteSA(r.local, j.k.dst, j.spi)); delErr != nil {
				r.fail("remove outbound SA under the previous key", delErr)
			}
		}

		if err != nil {
			r.fail("install outbound SA", err)
		}
	}
}

func (r *run) burstDue(now time.Time) {
	r.mu.Lock()

	var due []pendingAnnounce

	for k, t := range r.tx {
		for len(t.burst) > 0 && !now.Before(t.made.Add(t.burst[0])) {
			t.burst = t.burst[1:]
			due = append(due, pendingAnnounce{gen: t.gen, dst: k.dst, spi: t.spi, nonce: t.nonce, seq: t.seq, tunnel: k.tunnel})
			t.sentSeq = t.seq
		}
	}
	r.mu.Unlock()

	for _, a := range due {
		r.announce(a, a.dst)
	}
}

// refreshDue re-announces SAs that carried traffic since their last
// announce, with their current sequence number.
func (r *run) refreshDue(now time.Time) {
	r.mu.Lock()
	due0 := false

	for _, t := range r.tx {
		if t.installed && !now.Before(t.nextRefr) {
			due0 = true

			break
		}
	}
	r.mu.Unlock()

	if !due0 {
		return
	}

	seqs, err := r.kernel.OutboundSeqs(r.local)
	if err != nil {
		r.fail("read sequence numbers", err)

		return
	}

	r.mu.Lock()

	var due []pendingAnnounce

	for k, t := range r.tx {
		if !t.installed || now.Before(t.nextRefr) {
			continue
		}

		seq, ok := seqs[t.spi]
		if !ok {
			// The SA vanished from the kernel; make a new one on the next packet.
			delete(r.tx, k)

			continue
		}

		t.seq = seq
		if seq != t.sentSeq {
			t.sentSeq = seq
			t.refreshes++
			due = append(due, pendingAnnounce{gen: t.gen, dst: k.dst, spi: t.spi, nonce: t.nonce, seq: seq, tunnel: k.tunnel})
		}

		t.nextRefr = now.Add(jitter(refreshAfter(t.refreshes)))
	}
	r.mu.Unlock()

	for _, a := range due {
		r.announce(a, a.dst)
	}
}

// ---- idle SAs ----

// txGone and rxGone are SAs taken out of the tables, still to be removed
// from the kernel.
type (
	txGone struct {
		dst    netip.Addr
		spi    uint32
		tunnel bool
	}
	rxGone struct {
		f   flow
		spi uint32
	}
)

// expireIdle reads every SA's sequence number from the kernel and removes
// the outbound SAs idle past txIdle and the inbound ones idle past rxIdle.
func (r *run) expireIdle(now time.Time) {
	out, err := r.kernel.OutboundSeqs(r.local)
	if err != nil {
		r.fail("read sequence numbers", err)

		return
	}

	in, err := r.kernel.InboundSeqs(r.local)
	if err != nil {
		r.fail("read inbound sequence numbers", err)

		return
	}

	tx, rx := r.markIdle(now, out, in)
	r.removeIdle(tx, rx)
}

// markIdle updates the idle marks from the kernel's sequence numbers (out:
// outbound by SPI, in: inbound by SA) and takes the SAs idle past their
// limit out of the tables. An SA the kernel did not list is left alone:
// refreshDue forgets a vanished outbound SA, and a vanished inbound one is
// asked for again on its next packet.
func (r *run) markIdle(now time.Time, out map[uint32]uint64, in map[SAID]uint64) ([]txGone, []rxGone) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var (
		tx []txGone
		rx []rxGone
	)

	for k, t := range r.tx {
		seq, ok := out[t.spi]
		if !t.installed || t.busy || !ok {
			continue
		}

		if t.idle.touch(t.spi, seq, now) >= txIdle {
			tx = append(tx, txGone{dst: k.dst, spi: t.spi, tunnel: k.tunnel})
		}
	}

	for _, g := range tx {
		delete(r.tx, txKey{dst: g.dst, tunnel: g.tunnel})
	}

	for f, spi := range r.inbound {
		seq, ok := in[SAID{Src: f.src, Dst: f.dst, SPI: spi}]
		if !ok {
			continue
		}

		m := r.rxIdle[f]
		idle := m.touch(spi, seq, now)
		r.rxIdle[f] = m

		if idle >= rxIdle {
			rx = append(rx, rxGone{f: f, spi: spi})
		}
	}

	for _, g := range rx {
		delete(r.inbound, g.f)
		delete(r.rxIdle, g.f)
	}

	for f := range r.rxIdle {
		if _, ok := r.inbound[f]; !ok {
			delete(r.rxIdle, f) // its SA went another way (peer dropped, replaced)
		}
	}

	if len(rx) > 0 {
		r.filterDirt = true
	}

	r.counters.Expired += uint64(len(tx) + len(rx))

	return tx, rx
}

// evictTxLocked takes the outbound SA that has been idle longest out of
// the table, if it has been idle for at least evictMinIdle, to make room
// for a new one. Idleness is as of the last sweep; an SA never swept
// counts from when it was made. r.mu must be held.
func (r *run) evictTxLocked(now time.Time) (txGone, bool) {
	var (
		victim txGone
		oldest time.Time
	)

	for k, t := range r.tx {
		if !t.installed || t.busy {
			continue
		}

		since := t.idle.active
		if since.IsZero() {
			since = t.made
		}

		if now.Sub(since) >= evictMinIdle && (oldest.IsZero() || since.Before(oldest)) {
			victim, oldest = txGone{dst: k.dst, spi: t.spi, tunnel: k.tunnel}, since
		}
	}

	if oldest.IsZero() {
		return txGone{}, false
	}

	delete(r.tx, txKey{dst: victim.dst, tunnel: victim.tunnel})
	r.counters.Evicted++

	return victim, true
}

// evictRxLocked takes the inbound SA that has been idle longest, as of the
// last sweep, out of the table, if it has been idle for at least
// evictMinIdle. An SA not yet swept is not evicted. r.mu must be held.
func (r *run) evictRxLocked(now time.Time) (rxGone, bool) {
	var (
		victim rxGone
		oldest time.Time
	)

	for f, spi := range r.inbound {
		m, ok := r.rxIdle[f]
		if !ok || m.spi != spi {
			continue
		}

		if now.Sub(m.active) >= evictMinIdle && (oldest.IsZero() || m.active.Before(oldest)) {
			victim, oldest = rxGone{f: f, spi: spi}, m.active
		}
	}

	if oldest.IsZero() {
		return rxGone{}, false
	}

	delete(r.inbound, victim.f)
	delete(r.rxIdle, victim.f)
	r.filterDirt = true
	r.counters.Evicted++

	return victim, true
}

// removeIdle removes SAs taken out of the tables from the kernel, and the
// inbound ones from the checker too. On a gateway, a follower whose tunnel
// SA went loses its tunnel policies with it: what it sends or is sent in
// clear is then blocked, and its next tunnel announce restores them.
func (r *run) removeIdle(tx []txGone, rx []rxGone) {
	for _, g := range tx {
		if err := ignoreNotFound(r.kernel.DeleteSA(r.local, g.dst, g.spi)); err != nil {
			r.fail("remove idle outbound SA", err)
		}
	}

	for _, g := range rx {
		r.checker.forgetSPI(g.f, g.spi)

		if err := ignoreNotFound(r.kernel.DeleteSA(g.f.src, g.f.dst, g.spi)); err != nil {
			r.fail("remove idle inbound SA", err)
		}

		if g.f.tunnel {
			r.dropFollower(g.f.src)
		}
	}
}

// refreshAfter is the wait before an SA's next refresh once it has been
// refreshed n times: refreshEvery, doubling up to refreshMax.
func refreshAfter(n int) time.Duration {
	d := refreshEvery
	for range n {
		if d >= refreshMax {
			break
		}

		d *= 2
	}

	return min(d, refreshMax)
}

// answerTo is where the answer to a key request goes: a multicast SA's to
// its group address, so members that missed it together get one answer, and
// a unicast SA's to the requester, which is that SA's destination.
func answerTo(m Message, requester netip.Addr) netip.Addr {
	if m.Dst.IsMulticast() {
		return m.Dst
	}

	return requester
}

// ---- inbound ----

func (r *run) udpLoop(ctx context.Context) {
	defer r.wg.Done()

	buf := make([]byte, FrameLen+1)

	for {
		n, from, err := r.conn.Receive(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}

			if errors.Is(err, ErrNotIPv4Sender) {
				continue
			}

			r.fail("receive", err)
			pause(ctx)

			continue
		}

		m, gen, err := r.decode(buf[:n])
		if err != nil {
			r.reject(err.Error())

			continue
		}

		switch m.Kind {
		case KindAnnounce, KindAnnounceTunnel:
			r.onAnnounce(m, from, gen)
		case KindRequest:
			r.onRequest(m, from)
		}
	}
}

// decode verifies a frame under the current key and, during a rekey
// overlap, under the previous one, and returns the key it verified under.
func (r *run) decode(frame []byte) (Message, *keyGen, error) {
	r.mu.Lock()
	cur, prev := r.cur, r.prev
	r.mu.Unlock()

	m, err := Decode(cur.helloKey, r.group, frame)
	if err == nil || prev == nil || !errors.Is(err, ErrMAC) {
		return m, cur, err
	}

	m, prevErr := Decode(prev.helloKey, r.group, frame)
	if prevErr != nil {
		return m, nil, err
	}

	return m, prev, nil
}

func (r *run) onAnnounce(m Message, from netip.Addr, gen *keyGen) {
	now := time.Now()

	tunnel := m.Kind == KindAnnounceTunnel
	if tunnel && !r.tunnelAllowed(m.Src) {
		// A follower takes a tunnel only from the gateway it follows; a
		// gateway from group members. Anything else is refused before it
		// takes a slot.
		r.reject("tunnel announce from a node not on this node's gateway hop")

		return
	}

	f := flow{src: m.Src, dst: m.Dst, tunnel: tunnel}

	acc, err := r.checker.Announce(m, from, now)
	if errors.Is(err, ErrTableFull) {
		// Make room by evicting the longest-idle inbound SA, then try once
		// more; with none idle enough the announce is refused (its traffic
		// is dropped, never accepted in clear).
		r.mu.Lock()
		victim, evicted := r.evictRxLocked(now)
		r.mu.Unlock()

		if evicted {
			r.removeIdle(nil, []rxGone{victim})
			acc, err = r.checker.Announce(m, from, now)
		}
	}

	if err != nil {
		r.reject(err.Error())

		return
	}

	if acc.Verdict == Refresh {
		return
	}

	key, err := SAKey(gen.cak, r.group, m.Src, m.Dst, m.SPI, m.Nonce)
	if err != nil {
		r.checker.forget(f)
		r.fail("derive inbound key", err)

		return
	}
	defer clear(key)

	sa := SA{Src: m.Src, Dst: m.Dst, Key: key, SPI: m.SPI, Tunnel: tunnel}

	if acc.Verdict == Replace && acc.OldSPI == m.SPI {
		// Same SPI, new key: the old SA must go first.
		_ = ignoreNotFound(r.kernel.DeleteSA(m.Src, m.Dst, m.SPI)) // a failure shows up as ErrExists below
	}

	err = r.kernel.AddInbound(sa, m.Seq)
	if errors.Is(err, ErrExists) {
		// Left by an earlier run or a lost delete: replace it.
		_ = ignoreNotFound(r.kernel.DeleteSA(m.Src, m.Dst, m.SPI)) // a failure shows up in the retry
		err = r.kernel.AddInbound(sa, m.Seq)
	}

	if err != nil {
		r.checker.forget(f)

		r.mu.Lock()
		delete(r.inbound, f)
		delete(r.rxIdle, f)
		r.mu.Unlock()

		r.fail("install inbound SA", err)

		if tunnel {
			r.dropFollower(m.Src)
		}

		return
	}

	if acc.Verdict == Replace && acc.OldSPI != m.SPI {
		_ = ignoreNotFound(r.kernel.DeleteSA(m.Src, m.Dst, acc.OldSPI)) // best effort: the new SA already serves
	}

	if tunnel && r.isGateway() && !r.addFollower(m.Src) {
		// Without its policies the gateway would block the follower's
		// tunneled traffic anyway; drop the SA so a later announce retries.
		r.checker.forget(f)
		_ = ignoreNotFound(r.kernel.DeleteSA(m.Src, m.Dst, m.SPI)) // best effort: unused without its policies

		return
	}

	r.mu.Lock()
	r.inbound[f] = m.SPI
	delete(r.asks, spiKey{dst: m.Dst, spi: m.SPI})
	delete(r.ignore, m.SPI)
	delete(r.silent, m.Src)
	r.filterDirt = true
	r.counters.Installed++
	r.mu.Unlock()

	r.refilter(time.Now())
}

func (r *run) onRequest(m Message, from netip.Addr) {
	if err := r.checker.Request(m, from, time.Now()); err != nil {
		r.reject(err.Error())

		return
	}

	// The SPI says which of our SAs to m.Dst is missing: the transport one
	// or the gateway tunnel.
	r.mu.Lock()
	k := txKey{dst: m.Dst}
	t := r.tx[k]

	if t == nil || t.spi != m.SPI {
		k = txKey{dst: m.Dst, tunnel: true}
		t = r.tx[k]
	}

	ok := t != nil && t.installed && t.spi == m.SPI

	var a pendingAnnounce
	if ok {
		a = pendingAnnounce{gen: t.gen, dst: m.Dst, spi: t.spi, nonce: t.nonce, seq: t.seq, tunnel: k.tunnel}
	}
	r.mu.Unlock()

	if !ok {
		r.reject("request for an unknown SA")

		return
	}

	now := time.Now()
	if err := r.checker.AllowAnswer(m.Src, m.Dst, now); err != nil {
		r.reject(err.Error())

		return
	}

	r.mu.Lock()
	if cur := r.tx[k]; cur != nil && cur.spi == a.spi {
		if m.Dst.IsMulticast() && now.Sub(cur.answered) < groupAnswerGap {
			r.mu.Unlock()

			return // the group answer just sent serves this requester too
		}

		cur.answered = now
		cur.refreshes = 0
		cur.nextRefr = now.Add(jitter(refreshEvery))
	}
	r.mu.Unlock()

	r.announce(a, answerTo(m, m.Src))

	r.mu.Lock()
	r.counters.RequestsServed++
	r.mu.Unlock()
}

// ---- key requests ----

func (r *run) captureLoop(ctx context.Context) {
	defer r.wg.Done()

	buf := make([]byte, snapLen)

	for ctx.Err() == nil {
		p, ok, err := r.capture.Read(buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}

			if ctx.Err() != nil {
				return
			}

			r.fail("capture", err)
			pause(ctx)

			continue
		}

		if ok {
			r.onUnknownSPI(p, time.Now())
		}
	}
}

func (r *run) onUnknownSPI(p ESPPacket, now time.Time) {
	if p.Src == r.local {
		return
	}

	if spi, ok := r.checker.Inbound(p.Src, p.Dst); ok && spi == p.SPI {
		return
	}

	want := p.Dst == r.local || (p.Dst.IsMulticast() && r.joinedGroup(p.Dst, now))
	k := spiKey{dst: p.Dst, spi: p.SPI}

	r.mu.Lock()
	if until, ok := r.ignore[p.SPI]; ok && now.Before(until) {
		r.mu.Unlock()

		return
	}

	if !want {
		r.ignoreLocked(p.SPI, now.Add(ignoreNotJoined))
		r.mu.Unlock()

		return
	}

	if until, ok := r.silent[p.Src]; ok {
		if now.Before(until) {
			// It answered none of the last SPI's requests: it holds another
			// group's key. Its refresh announces still install a missed SA.
			r.ignoreLocked(p.SPI, until)
			r.mu.Unlock()

			return
		}

		delete(r.silent, p.Src)
	}

	a := r.asks[k]
	if now.Before(a.at) {
		r.mu.Unlock()

		return
	}

	wait, more := askBackoff(a.try)
	if !more {
		delete(r.asks, k)
		r.ignoreLocked(p.SPI, now.Add(ignoreUnanswered))

		if _, known := r.silent[p.Src]; known || len(r.silent) < maxIgnore {
			r.silent[p.Src] = now.Add(ignoreUnanswered)
		}
		r.mu.Unlock()

		return
	}

	if _, known := r.asks[k]; !known && len(r.asks) >= maxTx {
		r.mu.Unlock()

		return // too many open asks: wait for some to finish
	}

	r.asks[k] = ask{at: now.Add(wait), try: a.try + 1}
	r.mu.Unlock()

	if a.try == 0 && r.isPeer(p.Src) {
		// The request is unicast to the sender: record its address from
		// the captured frame so asking costs no mesh-wide ARP flood.
		if err := LearnNeighbour(p.Ifindex, p.Src, p.SrcMAC); err != nil {
			r.log.Debug().Err(err).Stringer("peer", p.Src).Msg("ESP: key request falls back to ARP")
		}
	}

	frame, err := Encode(r.sendGen().helloKey, Message{
		Kind: KindRequest, Group: r.group, Src: r.local, Dst: p.Dst, SPI: p.SPI, TimeMs: UnixMs(now),
	})
	if err != nil {
		r.fail("encode request", err)

		return
	}

	if err := r.conn.Send(frame, p.Src, r.port); err != nil {
		r.fail("send request", err)

		return
	}

	r.mu.Lock()
	r.counters.RequestsSent++
	r.mu.Unlock()
}

// ignoreLocked skips spi until the given time, unless the table is full.
// r.mu must be held.
func (r *run) ignoreLocked(spi uint32, until time.Time) {
	if _, ok := r.ignore[spi]; !ok && len(r.ignore) >= maxIgnore {
		return
	}

	r.ignore[spi] = until
	r.filterDirt = true
}

func (r *run) joinedGroup(g netip.Addr, now time.Time) bool {
	r.mu.Lock()
	fresh := r.joined != nil && now.Sub(r.joinedAt) < joinedCache
	joined := r.joined
	r.mu.Unlock()

	if !fresh {
		f, err := os.Open(r.igmpPath)
		if err != nil {
			return false
		}

		j, err := ParseIGMP(f)
		_ = f.Close() // read-only

		if err != nil {
			return false
		}

		r.mu.Lock()
		r.joined, r.joinedAt = j, now
		r.mu.Unlock()

		joined = j
	}

	_, ok := joined[g]

	return ok
}

// refilter keeps the capture filter skipping SPIs that are installed or
// ignored, so ordinary encrypted traffic never reaches the daemon.
func (r *run) refilter(now time.Time) {
	if r.capture == nil {
		return
	}

	r.mu.Lock()
	if !r.filterDirt && now.Sub(r.filterAt) < time.Second {
		r.mu.Unlock()

		return
	}

	r.filterDirt = false
	r.filterAt = now

	for spi, until := range r.ignore {
		if !now.Before(until) {
			delete(r.ignore, spi)
		}
	}

	skip := make(map[uint32]struct{}, len(r.inbound)+len(r.ignore))
	for _, spi := range r.inbound {
		skip[spi] = struct{}{}
	}

	for spi := range r.ignore {
		skip[spi] = struct{}{}
	}

	same := len(skip) == len(r.filterSPIs)
	if same {
		for spi := range skip {
			if _, ok := r.filterSPIs[spi]; !ok {
				same = false

				break
			}
		}
	}
	r.mu.Unlock()

	if same {
		return
	}

	// Installed SPIs first: they carry the traffic, and the filter holds
	// only FilterMax.
	list := make([]uint32, 0, len(skip))

	r.mu.Lock()
	for _, spi := range r.inbound {
		list = append(list, spi)
	}
	r.mu.Unlock()

	for spi := range skip {
		if !slices.Contains(list, spi) {
			list = append(list, spi)
		}
	}

	if err := r.capture.SetFilter(list); err != nil {
		r.fail("update capture filter", err)

		return
	}

	r.mu.Lock()
	r.filterSPIs = skip
	r.mu.Unlock()
}

// meshFor is the run's mesh subnet: cfg.Mesh when a cover goes with it,
// otherwise none. The gateway tunnel needs MIND's node block, since a
// gateway blocks plaintext from the block and a follower's mesh bypass
// must not reach past it.
func meshFor(mesh netip.Prefix, cover []netip.Prefix) netip.Prefix {
	if !mesh.IsValid() || len(cover) == 0 {
		return netip.Prefix{}
	}

	return mesh.Masked()
}
