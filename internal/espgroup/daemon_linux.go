package espgroup

import (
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
	"golang.org/x/sys/unix"
)

// Timing shared with the mesh emulator.
const (
	// installDelay separates an SA's first announce from installing it, so
	// receivers can install theirs before the kernel's held packets leave.
	installDelay = 50 * time.Millisecond
	// refreshEvery is how often an SA that carried traffic is re-announced.
	refreshEvery = 5 * time.Second
	// peerSyncEvery is how often the peer list is re-read.
	peerSyncEvery = 10 * time.Second
	// tick is the daemon's timer resolution.
	tick = 50 * time.Millisecond
	// ignoreUnanswered and ignoreNotJoined: how long an SPI nobody answers
	// for, or one sent to a group this node has not joined, is skipped.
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
	// MaxPeers bounds the policy table.
	MaxPeers = 1024
	// maxTx bounds outbound SAs (peers plus multicast groups).
	maxTx = MaxPeers + 256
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
	// Local is this node's mesh address.
	Local netip.Addr
	// CaptureIface is where ESP under unknown SPIs is seen (the mesh
	// bridge). Empty disables key requests; refresh announces still
	// install missed SAs within refreshEvery.
	CaptureIface string
	// ProcSys and IGMPPath default to /proc/sys and /proc/net/igmp.
	ProcSys  string
	IGMPPath string
	// CAK is the group key; it is copied.
	CAK   []byte
	Group GroupID
	// Port defaults to Port.
	Port uint16
}

// Stats is a snapshot of the daemon.
type Stats struct {
	StartedAt      time.Time
	LastError      string
	Peers          int
	Outbound       int
	Inbound        int
	InboundSenders int
	Announced      uint64
	Installed      uint64
	Rejected       uint64
	RequestsSent   uint64
	RequestsServed uint64
	Running        bool
}

// Daemon runs ESP group keying: it makes an outbound SA when the kernel
// asks for one, announces it, installs peers' announced SAs and asks for
// SAs it missed. Start and Stop may be called repeatedly; one run at a
// time.
type Daemon struct { //nolint:govet // fieldalignment: mu must sit directly above the field it guards (.claude/rules/concurrency.md)
	mu  sync.Mutex // protects run
	run *run
}

// Start begins a run in the calling thread's network namespace.
func (d *Daemon) Start(ctx context.Context, cfg Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.run != nil {
		return errors.New("espgroup: already running")
	}

	r, err := newRun(ctx, cfg)
	if err != nil {
		return err
	}

	d.run = r

	return nil
}

// Stop ends the run and removes its policies and SAs.
func (d *Daemon) Stop() error {
	d.mu.Lock()
	r := d.run
	d.run = nil
	d.mu.Unlock()

	if r == nil {
		return nil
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
	made      time.Time
	installAt time.Time
	nextRefr  time.Time
	key       []byte
	burst     []time.Duration
	seq       uint64
	sentSeq   uint64
	spi       uint32
	nonce     Nonce
	installed bool
	busy      bool
}

type ask struct {
	at  time.Time
	try int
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
	cak      []byte
	helloKey []byte
	igmpPath string
	wg       sync.WaitGroup
	local    netip.Addr
	loIndex  int
	port     uint16
	group    GroupID
	stopping atomic.Bool // set by stop before the socket closes

	mu         sync.Mutex // protects the fields below
	tx         map[netip.Addr]*txSA
	peers      map[netip.Addr]struct{}
	inbound    map[flow]uint32
	asks       map[spiKey]ask
	ignore     map[uint32]time.Time
	joined     map[netip.Addr]struct{}
	joinedAt   time.Time
	filterSPIs map[uint32]struct{}
	filterAt   time.Time
	filterDirt bool
	lastErr    string
	counters   Stats
}

func newRun(ctx context.Context, cfg Config) (*run, error) {
	if len(cfg.CAK) != CAKLen {
		return nil, ErrCAKLength
	}

	if !cfg.Local.Is4() {
		return nil, ErrNotIPv4
	}

	hk, err := HelloKey(cfg.CAK, cfg.Group)
	if err != nil {
		return nil, err
	}

	r := &run{
		start:    time.Now(),
		log:      cfg.Log,
		cak:      append([]byte(nil), cfg.CAK...),
		helloKey: hk,
		local:    cfg.Local,
		group:    cfg.Group,
		port:     cfg.Port,
		peersFn:  cfg.Peers,
		igmpPath: cfg.IGMPPath,
		checker:  NewChecker(cfg.Local, maxTx),
		tx:       make(map[netip.Addr]*txSA),
		peers:    make(map[netip.Addr]struct{}),
		inbound:  make(map[flow]uint32),
		asks:     make(map[spiKey]ask),
		ignore:   make(map[uint32]time.Time),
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

	r.syncPeers(runCtx)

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

	// A run that ended without Stop left policies and SAs; stale SAs would
	// keep ACQUIRE from firing and leave this run unable to answer.
	if flushErr := r.kernel.Flush(); flushErr != nil {
		return flushErr
	}

	if polErr := r.kernel.InstallPolicies(BasePolicies(r.local, r.loIndex)); polErr != nil {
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

	if r.kernel != nil {
		_ = r.kernel.RemovePolicies(BasePolicies(r.local, r.loIndex)) // best effort; the next start flushes
		r.kernel.Close()
	}

	clear(r.cak)
	clear(r.helloKey)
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

	tx := make(map[netip.Addr]uint32, len(r.tx))
	for dst, t := range r.tx {
		if t.installed {
			tx[dst] = t.spi
		}
	}

	in := make(map[flow]uint32, len(r.inbound))
	for f, spi := range r.inbound {
		in[f] = spi
	}
	r.mu.Unlock()

	var errs []error

	errs = append(errs, r.kernel.RemovePolicies(BasePolicies(r.local, r.loIndex)))
	for _, p := range peers {
		errs = append(errs, r.kernel.RemovePolicies(PeerPolicies(r.local, p)))
	}

	for dst, spi := range tx {
		errs = append(errs, ignoreNotFound(r.kernel.DeleteSA(r.local, dst, spi)))
	}

	for f, spi := range in {
		errs = append(errs, ignoreNotFound(r.kernel.DeleteSA(f.src, f.dst, spi)))
	}

	r.kernel.Close()
	clear(r.cak)
	clear(r.helloKey)

	r.mu.Lock()
	for _, t := range r.tx {
		clear(t.key)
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
	s.Peers = len(r.peers)
	s.Inbound = len(r.inbound)

	senders := make(map[netip.Addr]struct{}, len(r.inbound))
	for f := range r.inbound {
		senders[f.src] = struct{}{}
	}

	s.InboundSenders = len(senders)

	for _, t := range r.tx {
		if t.installed {
			s.Outbound++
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

func (r *run) syncPeers(ctx context.Context) {
	if r.peersFn == nil {
		return
	}

	list, err := r.peersFn(ctx)
	if err != nil {
		r.fail("read peers", err)

		return
	}

	want := make(map[netip.Addr]struct{}, len(list))

	for _, p := range list {
		p = p.Unmap()
		if !p.Is4() || p == r.local || p.IsMulticast() || p.IsUnspecified() || len(want) >= MaxPeers {
			continue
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

	for _, p := range added {
		if err := r.kernel.InstallPolicies(PeerPolicies(r.local, p)); err != nil {
			_ = r.kernel.RemovePolicies(PeerPolicies(r.local, p)) // undo a partial install; retried next sync
			r.fail("install peer policies", err)

			continue
		}

		r.mu.Lock()
		r.peers[p] = struct{}{}
		r.mu.Unlock()
	}

	for _, p := range removed {
		r.dropPeer(p)
	}
}

// dropPeer removes a departed peer's policies and SAs.
func (r *run) dropPeer(p netip.Addr) {
	if err := r.kernel.RemovePolicies(PeerPolicies(r.local, p)); err != nil {
		r.fail("remove peer policies", err)
	}

	r.mu.Lock()
	delete(r.peers, p)

	t := r.tx[p]
	delete(r.tx, p)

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
	}
	r.mu.Unlock()

	if t != nil && t.installed {
		_ = ignoreNotFound(r.kernel.DeleteSA(r.local, p, t.spi)) // best effort: the peer is gone
	}

	if t != nil {
		clear(t.key)
	}

	for i, f := range gone {
		r.checker.Forget(f.src, f.dst)
		_ = ignoreNotFound(r.kernel.DeleteSA(f.src, f.dst, spis[i])) // best effort: the peer is gone
	}
}

func (r *run) isPeer(a netip.Addr) bool {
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
	if f.Src != r.local || (!f.Dst.IsMulticast() && !r.isPeer(f.Dst)) {
		return
	}

	r.mu.Lock()
	_, have := r.tx[f.Dst]
	full := len(r.tx) >= maxTx
	r.mu.Unlock()

	if have || full {
		return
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

	key, err := SAKey(r.cak, r.group, r.local, f.Dst, spi, nonce)
	if err != nil {
		r.fail("derive SA key", err)

		return
	}

	now := time.Now()
	t := &txSA{
		made: now, installAt: now.Add(installDelay), nextRefr: now.Add(jitter(refreshEvery)),
		key: key, burst: burst()[1:], spi: spi, nonce: nonce,
	}

	r.mu.Lock()
	if _, raced := r.tx[f.Dst]; raced {
		r.mu.Unlock()

		return
	}

	r.tx[f.Dst] = t
	r.mu.Unlock()

	r.announce(f.Dst, spi, nonce, 0, f.Dst)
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

func (r *run) announce(dst netip.Addr, spi uint32, nonce Nonce, seq uint64, to netip.Addr) {
	frame, err := Encode(r.helloKey, Message{
		Kind: KindAnnounce, Group: r.group, Src: r.local, Dst: dst,
		SPI: spi, Nonce: nonce, Seq: seq, TimeMs: UnixMs(time.Now()),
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
	dst   netip.Addr
	seq   uint64
	spi   uint32
	nonce Nonce
}

func (r *run) tickLoop(ctx context.Context) {
	defer r.wg.Done()

	t := time.NewTicker(tick)
	defer t.Stop()

	lastPeers := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			r.installDue(now)
			r.burstDue(now)
			r.refreshDue(now)

			if now.Sub(lastPeers) >= peerSyncEvery {
				r.syncPeers(ctx)

				lastPeers = now
			}

			r.refilter(now)
		}
	}
}

func (r *run) installDue(now time.Time) {
	type job struct {
		dst netip.Addr
		key []byte
		spi uint32
	}

	r.mu.Lock()

	var jobs []job

	for dst, t := range r.tx {
		if !t.installed && !t.busy && !now.Before(t.installAt) {
			t.busy = true
			jobs = append(jobs, job{dst: dst, key: t.key, spi: t.spi})
		}
	}
	r.mu.Unlock()

	for _, j := range jobs {
		err := r.kernel.AddOutbound(SA{Src: r.local, Dst: j.dst, Key: j.key, SPI: j.spi})

		r.mu.Lock()
		t := r.tx[j.dst]

		switch {
		case t == nil || t.spi != j.spi:
		case err != nil:
			// The next packet raises a fresh ACQUIRE with a new SPI.
			clear(t.key)
			delete(r.tx, j.dst)
		default:
			t.installed, t.busy = true, false
			clear(t.key)
			t.key = nil
		}
		r.mu.Unlock()

		if err != nil {
			r.fail("install outbound SA", err)
		}
	}
}

func (r *run) burstDue(now time.Time) {
	r.mu.Lock()

	var due []pendingAnnounce

	for dst, t := range r.tx {
		for len(t.burst) > 0 && !now.Before(t.made.Add(t.burst[0])) {
			t.burst = t.burst[1:]
			due = append(due, pendingAnnounce{dst: dst, spi: t.spi, nonce: t.nonce, seq: t.seq})
			t.sentSeq = t.seq
		}
	}
	r.mu.Unlock()

	for _, a := range due {
		r.announce(a.dst, a.spi, a.nonce, a.seq, a.dst)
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

	for dst, t := range r.tx {
		if !t.installed || now.Before(t.nextRefr) {
			continue
		}

		t.nextRefr = now.Add(jitter(refreshEvery))

		seq, ok := seqs[t.spi]
		if !ok {
			// The SA vanished from the kernel; make a new one on the next packet.
			delete(r.tx, dst)

			continue
		}

		t.seq = seq
		if seq != t.sentSeq {
			t.sentSeq = seq
			due = append(due, pendingAnnounce{dst: dst, spi: t.spi, nonce: t.nonce, seq: seq})
		}
	}
	r.mu.Unlock()

	for _, a := range due {
		r.announce(a.dst, a.spi, a.nonce, a.seq, a.dst)
	}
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

		m, err := Decode(r.helloKey, r.group, buf[:n])
		if err != nil {
			r.reject(err.Error())

			continue
		}

		switch m.Kind {
		case KindAnnounce:
			r.onAnnounce(m, from)
		case KindRequest:
			r.onRequest(m, from)
		}
	}
}

func (r *run) onAnnounce(m Message, from netip.Addr) {
	acc, err := r.checker.Announce(m, from, time.Now())
	if err != nil {
		r.reject(err.Error())

		return
	}

	if acc.Verdict == Refresh {
		return
	}

	key, err := SAKey(r.cak, r.group, m.Src, m.Dst, m.SPI, m.Nonce)
	if err != nil {
		r.checker.Forget(m.Src, m.Dst)
		r.fail("derive inbound key", err)

		return
	}
	defer clear(key)

	sa := SA{Src: m.Src, Dst: m.Dst, Key: key, SPI: m.SPI}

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
		r.checker.Forget(m.Src, m.Dst)

		r.mu.Lock()
		delete(r.inbound, flow{src: m.Src, dst: m.Dst})
		r.mu.Unlock()

		r.fail("install inbound SA", err)

		return
	}

	if acc.Verdict == Replace && acc.OldSPI != m.SPI {
		_ = ignoreNotFound(r.kernel.DeleteSA(m.Src, m.Dst, acc.OldSPI)) // best effort: the new SA already serves
	}

	r.mu.Lock()
	r.inbound[flow{src: m.Src, dst: m.Dst}] = m.SPI
	delete(r.asks, spiKey{dst: m.Dst, spi: m.SPI})
	delete(r.ignore, m.SPI)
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

	r.mu.Lock()
	t := r.tx[m.Dst]
	ok := t != nil && t.installed && t.spi == m.SPI

	var a pendingAnnounce
	if ok {
		a = pendingAnnounce{dst: m.Dst, spi: t.spi, nonce: t.nonce, seq: t.seq}
	}
	r.mu.Unlock()

	if !ok {
		r.reject("request for an unknown SA")

		return
	}

	if err := r.checker.AllowAnswer(m.Src, m.Dst, time.Now()); err != nil {
		r.reject(err.Error())

		return
	}

	r.announce(a.dst, a.spi, a.nonce, a.seq, m.Src)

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

	a := r.asks[k]
	if now.Before(a.at) {
		r.mu.Unlock()

		return
	}

	wait, more := askBackoff(a.try)
	if !more {
		delete(r.asks, k)
		r.ignoreLocked(p.SPI, now.Add(ignoreUnanswered))
		r.mu.Unlock()

		return
	}

	if _, known := r.asks[k]; !known && len(r.asks) >= maxTx {
		r.mu.Unlock()

		return // too many open asks: wait for some to finish
	}

	r.asks[k] = ask{at: now.Add(wait), try: a.try + 1}
	r.mu.Unlock()

	frame, err := Encode(r.helloKey, Message{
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
