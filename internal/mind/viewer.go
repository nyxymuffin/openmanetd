package mind

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
)

const (
	// ViewerRound is how often a viewer pulls every node.
	ViewerRound = 300 * time.Second
	// ViewerSpread is how long a round's (and a neighbour pull's) requests
	// are spread over, evenly.
	ViewerSpread = 120 * time.Second
	// ViewerLinger is how long a node stays a viewer after the last
	// watching call.
	ViewerLinger = 300 * time.Second
	// ViewerNewRate caps pulls of newly seen originators, per second.
	ViewerNewRate = 5
	// NeighborPull is how often every node pulls its direct neighbours,
	// watched or not, for the names in /tmp/bat-hosts.
	NeighborPull = 300 * time.Second
	// LocalRefresh is how often the viewer re-reads this node's own
	// information and its originator table. A newly seen originator is
	// noticed within it and pulled at once (at no more than ViewerNewRate
	// per second), which keeps the spec's "within 10 s".
	LocalRefresh = 5 * time.Second
	// NodeSweep is how often the manager deletes mesh_nodes rows older
	// than mind.nodeExpiry.
	NodeSweep = 5 * time.Minute

	// newPullGap is the spacing of new-originator pulls.
	newPullGap = time.Second / ViewerNewRate
	// newBurst is the most newly seen originators pulled at ViewerNewRate.
	// More at once (a node joining a large mesh, batman-adv coming back
	// after a flap) are spread over ViewerSpread like a round instead, so
	// the 5/s path never queues minutes of pulls and an originator that is
	// really new behind them still goes within LocalRefresh.
	newBurst = 10
	// viewerWorkers bounds the pulls in flight. A pull waits at most one
	// RequestTimeout, so with every target silent 8 workers carry 4 pulls
	// a second, half of the 8.3 a second a 500-node round (1000 pulls)
	// needs over ViewerSpread. The loop never waits for a worker: due
	// pulls stay queued until one is free, and a pull more than
	// ViewerSpread past its time is dropped (the next round or neighbour
	// pull covers it), so a mesh of silent nodes stretches a round but
	// never stalls the refresh.
	viewerWorkers = 8
	// batHostsRewrite is how often /tmp/bat-hosts is rewritten even when
	// its content has not changed: while the alfred package is still
	// installed (until ALFRED is removed), bat-hosts.lua rewrites the file
	// from ALFRED every 5 minutes, and this puts MIND's names back.
	batHostsRewrite = 60 * time.Second
	// dhcpLimit is the DHCP window size written to mesh_nodes.
	dhcpLimit = DHCPLeases
)

// WatchTracker records whether a client is watching the mesh pages. The
// handlers behind GetMeshSnapshot, GetMeshTopology, ListNodes and GetNode
// call Watch; the node is a viewer until ViewerLinger after the last call.
// It is safe for concurrent use.
type WatchTracker struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	clock Clock
	wake  chan struct{} // buffered 1: a start signal is never lost and Watch never blocks

	mu      sync.Mutex // protects the fields below
	last    time.Time
	watched bool
}

// NewWatchTracker returns a tracker on clock (nil: SystemClock).
func NewWatchTracker(clock Clock) *WatchTracker {
	if clock == nil {
		clock = SystemClock{}
	}

	return &WatchTracker{clock: clock, wake: make(chan struct{}, 1)}
}

// Watch records a watching call. When the node was not a viewer, it wakes
// the viewer so a round starts at once.
func (w *WatchTracker) Watch() {
	now := w.clock.Now()

	w.mu.Lock()
	was := w.watchingAt(now)
	w.last, w.watched = now, true
	w.mu.Unlock()

	if !was {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// Watching reports whether the node is a viewer.
func (w *WatchTracker) Watching() bool {
	now := w.clock.Now()

	w.mu.Lock()
	defer w.mu.Unlock()

	return w.watchingAt(now)
}

// watchingAt needs w.mu held.
func (w *WatchTracker) watchingAt(now time.Time) bool {
	return w.watched && now.Sub(w.last) < ViewerLinger
}

// Wake signals when watching starts.
func (w *WatchTracker) Wake() <-chan struct{} { return w.wake }

// InfoAsker pulls node info. RequesterInfo implements it.
type InfoAsker interface {
	AskLink(ctx context.Context, dst MAC) (*mindv1.LinkResponse, error)
	AskNode(ctx context.Context, dst MAC) (*mindv1.NodeResponse, error)
}

// RequesterInfo pulls node info through a Requester, one try each: node
// pulls are not retried.
type RequesterInfo struct{ R *Requester }

// AskLink sends LINK_REQ to dst.
func (a RequesterInfo) AskLink(ctx context.Context, dst MAC) (*mindv1.LinkResponse, error) {
	resp, err := a.R.DoOnce(ctx, dst, TypeLinkRequest, &mindv1.LinkRequest{})
	if err != nil {
		return nil, err
	}

	body, ok := resp.Body.(*mindv1.LinkResponse)
	if !ok {
		return nil, ErrBodyType
	}

	return body, nil
}

// AskNode sends NODE_REQ to dst. It returns ErrGroupMismatch when dst is
// in another group.
func (a RequesterInfo) AskNode(ctx context.Context, dst MAC) (*mindv1.NodeResponse, error) {
	resp, err := a.R.DoOnce(ctx, dst, TypeNodeRequest, &mindv1.NodeRequest{})
	if err != nil {
		return nil, err
	}

	body, ok := resp.Body.(*mindv1.NodeResponse)
	if !ok {
		return nil, ErrBodyType
	}

	return body, nil
}

// ViewerDeps are the viewer's inputs and side effects.
type ViewerDeps struct {
	Log zerolog.Logger
	// Links reads batman-adv's neighbour and originator tables. Required.
	Links func(ctx context.Context) (LocalLinks, error)
	// Interfaces lists this node's interfaces; prefer names the batman-adv
	// hard interfaces with neighbours. Optional: SystemInterfaces.
	Interfaces func(batIface string, prefer []string) ([]LocalInterface, error)
	// Hostname returns the node's hostname. Required.
	Hostname func() (string, error)
	// Addrs lists an interface's addresses. Required.
	Addrs func(ifname string) ([]netip.Addr, error)
	// ConfigVersion is sent in NODE_RESP; nil sends 0.
	ConfigVersion func() uint32
	// Position returns the GNSS fix; nil or false means none.
	Position func() (Position, bool)
	// Asker pulls node info. Required.
	Asker InfoAsker
	// Holder reports the held slot; nil means none.
	Holder ClaimHolder
	// Topology receives this node's and pulled information. Required.
	Topology *Topology
	// Watch tells the viewer whether someone is watching. Required.
	Watch *WatchTracker
	// Nodes is mesh_nodes; nil writes nothing.
	Nodes NodeStore
	// WriteBatHosts writes /tmp/bat-hosts; nil writes nothing.
	WriteBatHosts func(data []byte) error
	// Group returns the node's group; nil means none. When it changes, the
	// not-my-group marks, learned in the old scope, are forgotten.
	Group func() meshgroup.GroupID
	// Clock is the monotonic clock. Required.
	Clock  Clock
	Subnet Subnet
	// Interface is the mesh bridge whose first IPv4 address NODE_RESP
	// carries (mind.interface).
	Interface string
	// BatInterface is the batman-adv soft interface (batman.interface),
	// listed first among the interfaces.
	BatInterface string
	Self         MAC
}

type pullKind uint8

const (
	pullLink pullKind = iota + 1
	pullNode
)

type pullKey struct {
	mac  MAC
	kind pullKind
}

type pullJob struct {
	at time.Time
	pullKey
	// round marks a viewer pull, dropped when nobody is watching any more;
	// neighbour pulls are not.
	round bool
}

// built is the cached handler answers, rebuilt on every refresh. The
// messages are never changed once built.
type built struct {
	link *mindv1.LinkResponse
	node *mindv1.NodeResponse
}

// Viewer runs node info (spec section 3, Node info pull): it keeps this
// node's own information fresh for the LINK_REQ and NODE_REQ handlers,
// pulls every node while someone is watching and every direct neighbour
// always, writes mesh_nodes and /tmp/bat-hosts, and feeds the topology.
// Run (or Tick) runs on one goroutine; the handlers and Watch may be
// called from any.
type Viewer struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	deps  ViewerDeps
	sem   chan struct{} // capacity viewerWorkers: one token per pull in flight
	done  chan struct{} // buffered 1: a finished pull wakes Run, never blocking the worker
	wg    sync.WaitGroup
	built atomic.Pointer[built]
	dirty atomic.Bool // bat-hosts needs rewriting

	// Loop state, touched only by Tick's goroutine.
	queue       []pullJob // sorted by at
	queued      map[pullKey]struct{}
	known       map[MAC]struct{}
	direct      map[MAC]struct{} // the neighbour pull's targets: direct neighbours and probes
	local       LocalInfo
	hasLocal    bool
	watching    bool
	saturated   bool // due pulls wait for a worker; a finished pull wakes Run
	cleared     bool // mesh_nodes was cleared at start
	nextRefresh time.Time
	nextRound   time.Time
	nextNeigh   time.Time
	nextHosts   time.Time // next unconditional bat-hosts rewrite
	lastNew     time.Time
	batHosts    []byte
	group       meshgroup.GroupID

	mu      sync.Mutex // protects the fields below
	notMine map[MAC]time.Time
}

// NewViewer builds a viewer.
func NewViewer(deps ViewerDeps) (*Viewer, error) {
	if deps.Links == nil || deps.Hostname == nil || deps.Addrs == nil || deps.Asker == nil ||
		deps.Topology == nil || deps.Watch == nil || deps.Clock == nil {
		return nil, errors.New("mind: viewer: missing dependency")
	}

	if deps.Self.IsZero() || deps.Self.IsMulticast() {
		return nil, ErrSourceMAC
	}

	if deps.Interfaces == nil {
		deps.Interfaces = SystemInterfaces
	}

	return &Viewer{
		deps:    deps,
		sem:     make(chan struct{}, viewerWorkers),
		done:    make(chan struct{}, 1),
		queued:  make(map[pullKey]struct{}),
		known:   make(map[MAC]struct{}),
		direct:  make(map[MAC]struct{}),
		notMine: make(map[MAC]time.Time),
	}, nil
}

// Run runs Tick until ctx ends, sleeping until the next event, until
// watching starts or, while due pulls wait for a worker, until a pull
// finishes; then it waits for pulls in flight.
func (v *Viewer) Run(ctx context.Context) {
	defer v.wg.Wait()

	for {
		next := v.Tick(ctx)

		t := v.deps.Clock.NewTimer(next.Sub(v.deps.Clock.Now()))

		select {
		case <-ctx.Done():
			t.Stop()

			return
		case <-t.C():
		case <-v.deps.Watch.Wake():
			t.Stop()
		case <-v.done:
			t.Stop()
		}
	}
}

// Wait waits for the pulls in flight.
func (v *Viewer) Wait() { v.wg.Wait() }

// Tick runs everything that is due and returns when it next needs to run:
// it re-reads local information every LocalRefresh (pulling newly seen
// originators), starts a round when watching starts and every ViewerRound
// while it lasts, starts the neighbour pull every NeighborPull, and starts
// the pulls whose time has come.
func (v *Viewer) Tick(ctx context.Context) time.Time {
	now := v.deps.Clock.Now()

	v.clearNodes(ctx)
	v.regroup()

	watching := v.deps.Watch.Watching()

	switch {
	case watching && !v.watching:
		v.nextRound = now
	case !watching && v.watching:
		v.dropRound()
	}

	v.watching = watching

	if !now.Before(v.nextRefresh) {
		v.refresh(ctx, now)
		v.nextRefresh = now.Add(LocalRefresh)
	}

	if v.hasLocal {
		if watching && !now.Before(v.nextRound) {
			v.scheduleRound(now)
			v.nextRound = now.Add(ViewerRound)
		}

		if !now.Before(v.nextNeigh) {
			v.scheduleNeighbors(now)
			v.nextNeigh = now.Add(NeighborPull)
		}
	}

	v.dispatch(ctx, now)

	return v.nextWake()
}

func (v *Viewer) nextWake() time.Time {
	next := v.nextRefresh

	// While saturated the head is due already; the finished pull's signal
	// on done wakes Run, so the timer must not spin on it.
	if len(v.queue) > 0 && !v.saturated && v.queue[0].at.Before(next) {
		next = v.queue[0].at
	}

	if v.hasLocal && v.nextNeigh.Before(next) {
		next = v.nextNeigh
	}

	if v.watching && v.hasLocal && v.nextRound.Before(next) {
		next = v.nextRound
	}

	return next
}

// clearNodes deletes the mesh_nodes rows once, at the first Tick. MIND
// keys rows by bat0 MAC; the ALFRED node worker (off under mind.enable)
// keyed them by the br-ahwlan MAC, and DeleteDuplicateMeshNodes groups by
// MAC, so its rows would otherwise sit beside MIND's for mind.nodeExpiry,
// listing every peer twice and letting GetNode return the stale one. The
// viewer refills the table from its pulls.
func (v *Viewer) clearNodes(ctx context.Context) {
	if v.cleared || v.deps.Nodes == nil {
		return
	}

	if err := v.deps.Nodes.ClearNodes(ctx); err != nil {
		v.deps.Log.Warn().Err(err).Msg("mind: clear mesh_nodes")

		return // try again on the next Tick
	}

	v.cleared = true
}

// regroup forgets the not-my-group marks when the node's group changes.
func (v *Viewer) regroup() {
	if v.deps.Group == nil {
		return
	}

	if g := v.deps.Group(); g != v.group {
		v.group = g

		v.mu.Lock()
		clear(v.notMine)
		v.mu.Unlock()
	}
}

// refresh re-reads this node's information, rebuilds the handler answers,
// pulls newly seen originators, prunes the topology and rewrites
// /tmp/bat-hosts when it changed.
func (v *Viewer) refresh(ctx context.Context, now time.Time) {
	local, err := v.readLocal(ctx)
	if err != nil {
		v.deps.Log.Warn().Err(err).Msg("mind: read local node info")
	} else {
		if !v.hasLocal || local.Hostname != v.local.Hostname || !slices.Equal(local.Interfaces, v.local.Interfaces) {
			v.dirty.Store(true)
		}

		v.local, v.hasLocal = local, true
		v.deps.Topology.SetLocal(v.deps.Self, local)
		v.built.Store(&built{link: BuildLinkResponse(&local), node: BuildNodeResponse(&local)})
		v.track(now)
	}

	v.pruneNotMine(now)

	if v.deps.Topology.Prune() {
		v.dirty.Store(true)
	}

	v.writeBatHosts(now)
}

// readLocal reads the batman-adv tables and the node's own details. Only
// a failure to read batman-adv fails it; the rest degrade to empty.
func (v *Viewer) readLocal(ctx context.Context) (LocalInfo, error) {
	links, err := v.deps.Links(ctx)
	if err != nil {
		return LocalInfo{}, err
	}

	l := LocalInfo{LocalLinks: links}

	if h, hErr := v.deps.Hostname(); hErr == nil {
		l.Hostname = h
	}

	if addrs, aErr := v.deps.Addrs(v.deps.Interface); aErr == nil {
		if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }); i >= 0 {
			l.IPv4 = addrs[i].Unmap()
		}
	}

	prefer := make([]string, 0, len(links.Neighbors))
	for i := range links.Neighbors {
		if n := links.Neighbors[i].Interface; !slices.Contains(prefer, n) {
			prefer = append(prefer, n)
		}
	}

	if ifaces, iErr := v.deps.Interfaces(v.deps.BatInterface, prefer); iErr == nil {
		l.Interfaces = ifaces
	} else {
		v.deps.Log.Debug().Err(iErr).Msg("mind: list interfaces")
	}

	if v.deps.ConfigVersion != nil {
		l.ConfigVersion = v.deps.ConfigVersion()
	}

	if v.deps.Position != nil {
		if p, ok := v.deps.Position(); ok {
			l.Position = &p
		}
	}

	return l, nil
}

// track updates the known originators and the neighbour pull's targets
// and pulls the new ones within LocalRefresh at no more than
// ViewerNewRate per second: a new originator gets LINK_REQ and NODE_REQ
// while someone is watching, and a new neighbour pull target gets
// NODE_REQ whether or not anyone is, so its name reaches /tmp/bat-hosts
// without waiting for the next neighbour pull. One that left the table
// is forgotten, so it is new again if it comes back.
//
// More than newBurst new originators at once are not pulled at
// ViewerNewRate but spread evenly over ViewerSpread, like a round. That
// covers the first refresh and a refresh after batman-adv listed no
// originators, when every originator is new: at 5/s a 500-node table
// would queue 400 s of pulls, the round's own pulls would be dropped as
// their duplicates, and an originator that is really new would wait
// behind them.
func (v *Viewer) track(now time.Time) {
	origs := v.local.originatorSet(v.deps.Self)
	direct, probe := v.local.neighborTargets(v.deps.Self, v.deps.Topology.InterfaceOwners())
	targets := mergeMACs(direct, probe)

	news := make([]MAC, 0, len(origs))

	for mac := range origs {
		if _, ok := v.known[mac]; !ok {
			news = append(news, mac)
		}
	}

	slices.SortFunc(news, compareMAC)

	var (
		keys  []pullKey
		round []bool
	)

	for _, mac := range news {
		isTarget := slices.Contains(targets, mac)

		if v.watching {
			keys, round = append(keys, pullKey{mac: mac, kind: pullLink}), append(round, true)
		}

		if (v.watching || isTarget) && !v.isNotMine(mac, now) {
			keys, round = append(keys, pullKey{mac: mac, kind: pullNode}), append(round, !isTarget)
		}
	}

	// A known originator that just became a neighbour pull target is
	// pulled too.
	for _, mac := range targets {
		if _, was := v.direct[mac]; was {
			continue
		}

		if !slices.Contains(news, mac) && !v.isNotMine(mac, now) {
			keys, round = append(keys, pullKey{mac: mac, kind: pullNode}), append(round, false)
		}
	}

	if len(news) > newBurst {
		v.spreadMixed(now, keys, round)
	} else {
		for i, k := range keys {
			v.enqueue(pullJob{pullKey: k, at: v.newAt(now), round: round[i]})
		}
	}

	v.known = origs
	v.setTargets(targets)
}

func (v *Viewer) setTargets(targets []MAC) {
	clear(v.direct)

	for _, mac := range targets {
		v.direct[mac] = struct{}{}
	}
}

// mergeMACs merges two sorted, duplicate-free lists.
func mergeMACs(a, b []MAC) []MAC {
	out := make([]MAC, 0, len(a)+len(b))
	out = append(out, a...)

	for _, m := range b {
		if !slices.Contains(a, m) {
			out = append(out, m)
		}
	}

	slices.SortFunc(out, compareMAC)

	return out
}

// newAt returns the time for the next new-originator pull: now, or
// newPullGap after the last one, whichever is later.
func (v *Viewer) newAt(now time.Time) time.Time {
	at := v.lastNew.Add(newPullGap)
	if at.Before(now) {
		at = now
	}

	v.lastNew = at

	return at
}

// scheduleRound spreads LINK_REQ to every originator, and NODE_REQ to
// every originator not marked not-my-group, evenly over ViewerSpread.
func (v *Viewer) scheduleRound(now time.Time) {
	targets := v.sortedKnown()
	keys := make([]pullKey, 0, 2*len(targets))

	for _, mac := range targets {
		keys = append(keys, pullKey{mac: mac, kind: pullLink})

		if !v.isNotMine(mac, now) {
			keys = append(keys, pullKey{mac: mac, kind: pullNode})
		}
	}

	v.spread(now, keys, true)
}

// scheduleNeighbors spreads NODE_REQ to every neighbour pull target (the
// direct neighbours, and the probes for neighbour interfaces whose node is
// not known yet) not marked not-my-group over ViewerSpread.
func (v *Viewer) scheduleNeighbors(now time.Time) {
	keys := make([]pullKey, 0, len(v.direct))

	for _, mac := range v.sortedTargets() {
		if !v.isNotMine(mac, now) {
			keys = append(keys, pullKey{mac: mac, kind: pullNode})
		}
	}

	v.spread(now, keys, false)
}

func (v *Viewer) sortedTargets() []MAC {
	out := make([]MAC, 0, len(v.direct))
	for mac := range v.direct {
		out = append(out, mac)
	}

	slices.SortFunc(out, compareMAC)

	return out
}

// spreadMixed spreads keys evenly over ViewerSpread; round[i] marks a
// viewer pull.
func (v *Viewer) spreadMixed(now time.Time, keys []pullKey, round []bool) {
	if len(keys) == 0 {
		return
	}

	step := ViewerSpread / time.Duration(len(keys))

	for i, k := range keys {
		v.enqueue(pullJob{pullKey: k, at: now.Add(time.Duration(i) * step), round: round[i]})
	}
}

func (v *Viewer) spread(now time.Time, keys []pullKey, round bool) {
	if len(keys) == 0 {
		return
	}

	step := ViewerSpread / time.Duration(len(keys))

	for i, k := range keys {
		v.enqueue(pullJob{pullKey: k, at: now.Add(time.Duration(i) * step), round: round})
	}
}

func (v *Viewer) sortedKnown() []MAC {
	out := make([]MAC, 0, len(v.known))
	for mac := range v.known {
		out = append(out, mac)
	}

	slices.SortFunc(out, compareMAC)

	return out
}

// enqueue adds a pull unless one for the same node and kind is queued.
func (v *Viewer) enqueue(j pullJob) {
	if _, dup := v.queued[j.pullKey]; dup {
		return
	}

	v.queued[j.pullKey] = struct{}{}

	i, _ := slices.BinarySearchFunc(v.queue, j.at, func(e pullJob, t time.Time) int {
		if e.at.After(t) {
			return 1
		}

		return -1 // equal times keep insertion order
	})

	v.queue = slices.Insert(v.queue, i, j)
}

// dropRound drops the queued viewer pulls when nobody is watching.
func (v *Viewer) dropRound() {
	keep := v.queue[:0]

	for _, j := range v.queue {
		if j.round {
			delete(v.queued, j.pullKey)

			continue
		}

		keep = append(keep, j)
	}

	clear(v.queue[len(keep):])
	v.queue = keep
}

// dispatch starts the due pulls, at most viewerWorkers at once. It never
// waits for a worker: when all are busy the due pulls stay queued, and
// the next finished pull wakes Run. A pull of a node that left the
// originator table, a NODE_REQ to one marked not-my-group since it was
// queued, or a pull more than ViewerSpread late is skipped.
func (v *Viewer) dispatch(ctx context.Context, now time.Time) {
	v.saturated = false

	for len(v.queue) > 0 && !v.queue[0].at.After(now) {
		if ctx.Err() != nil {
			return
		}

		j := v.queue[0]

		if v.skip(j, now) {
			v.pop()

			continue
		}

		select {
		case v.sem <- struct{}{}:
		default:
			v.saturated = true

			return
		}

		v.pop()
		v.wg.Go(func() {
			defer v.finished()

			v.pull(ctx, j.pullKey)
		})
	}

	if len(v.queue) == 0 {
		v.queue = nil // let the backing array go after a large round
	}
}

func (v *Viewer) skip(j pullJob, now time.Time) bool {
	if _, ok := v.known[j.mac]; !ok {
		return true
	}

	if now.Sub(j.at) > ViewerSpread {
		return true
	}

	return j.kind == pullNode && v.isNotMine(j.mac, now)
}

func (v *Viewer) pop() {
	delete(v.queued, v.queue[0].pullKey)
	v.queue[0] = pullJob{}
	v.queue = v.queue[1:]
}

// finished frees the worker's token and wakes Run.
func (v *Viewer) finished() {
	<-v.sem

	select {
	case v.done <- struct{}{}:
	default:
	}
}

// pull sends one request. Failures are not retried; GROUP_MISMATCH marks
// the node not-my-group for NotMyGroup.
func (v *Viewer) pull(ctx context.Context, k pullKey) {
	switch k.kind {
	case pullLink:
		resp, err := v.deps.Asker.AskLink(ctx, k.mac)
		if err != nil {
			v.pullFailed(k, err)

			return
		}

		v.deps.Topology.SetLink(k.mac, resp)
	case pullNode:
		resp, err := v.deps.Asker.AskNode(ctx, k.mac)
		if err == nil && !validNodeResponse(resp) {
			err = errBadNodeResponse
		}

		if errors.Is(err, ErrGroupMismatch) {
			v.mu.Lock()
			v.notMine[k.mac] = v.deps.Clock.Now().Add(NotMyGroup)
			v.mu.Unlock()

			return
		}

		if err != nil {
			v.pullFailed(k, err)

			return
		}

		v.deps.Topology.SetNode(k.mac, resp)
		v.dirty.Store(true)
		v.record(ctx, k.mac, resp)
	}
}

func (v *Viewer) pullFailed(k pullKey, err error) {
	if errors.Is(err, ErrNoReply) || errors.Is(err, context.Canceled) {
		return
	}

	v.deps.Log.Debug().Err(err).Str("node", k.mac.String()).Msg("mind: node info pull")
}

// record writes a node's mesh_nodes row. Rows are keyed by bat0 MAC, and
// this node's own is never written (the ALFRED worker filtered by
// hostname, which hid two nodes sharing one).
func (v *Viewer) record(ctx context.Context, mac MAC, resp *mindv1.NodeResponse) {
	if v.deps.Nodes == nil || mac == v.deps.Self {
		return
	}

	row := NodeRow{MAC: mac, Hostname: resp.GetHostname()}

	if ip, ok := netip.AddrFromSlice(resp.GetIpv4()); ok {
		row.IPv4 = ip.Unmap()
	}

	if p := resp.GetPosition(); p != nil {
		row.Position = &Position{Latitude: p.GetLatitude(), Longitude: p.GetLongitude(), Altitude: p.GetAltitude()}
	}

	if s := resp.GetSlot(); s != nil {
		if start, err := v.deps.Subnet.DHCPStart(Space(s.GetSpace()), s.GetNumber()); err == nil {
			row.DHCPStart, row.DHCPLimit, row.HasDHCP = start, dhcpLimit, true
		}
	}

	if err := v.deps.Nodes.UpsertNode(ctx, row); err != nil {
		v.deps.Log.Warn().Err(err).Msg("mind: write mesh_nodes")
	}
}

func (v *Viewer) isNotMine(mac MAC, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	until, ok := v.notMine[mac]

	return ok && now.Before(until)
}

func (v *Viewer) pruneNotMine(now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()

	for mac, until := range v.notMine {
		if !now.Before(until) {
			delete(v.notMine, mac)
		}
	}
}

// writeBatHosts rewrites /tmp/bat-hosts when its content changed, and
// every batHostsRewrite whatever the cache says, since another writer
// (bat-hosts.lua, until ALFRED is removed) may have replaced the file.
func (v *Viewer) writeBatHosts(now time.Time) {
	if v.deps.WriteBatHosts == nil || !v.hasLocal {
		return
	}

	force := !now.Before(v.nextHosts)
	if !v.dirty.Swap(false) && !force {
		return
	}

	data := RenderBatHosts(v.deps.Self, &v.local, v.deps.Topology.Peers())
	if !force && v.batHosts != nil && string(data) == string(v.batHosts) {
		return
	}

	if err := v.deps.WriteBatHosts(data); err != nil {
		v.deps.Log.Warn().Err(err).Msg("mind: write bat-hosts")
		v.dirty.Store(true) // try again on the next refresh

		return
	}

	v.batHosts = data
	v.nextHosts = now.Add(batHostsRewrite)
}

// errBadNodeResponse is a NODE_RESP whose hostname or interface names
// fall outside [A-Za-z0-9._-]. The codec checks only their lengths, and
// these names reach /tmp/bat-hosts, mesh_nodes and the UI, so the whole
// answer is dropped.
var errBadNodeResponse = errors.New("mind: node response with unsafe names")

func validNodeResponse(resp *mindv1.NodeResponse) bool {
	if h := resp.GetHostname(); h != "" && !usableHostname(h) {
		return false
	}

	for _, ifc := range resp.GetInterfaces() {
		if !usableIfname(ifc.GetName()) {
			return false
		}
	}

	return true
}

// HandleLink answers LINK_REQ: the node's neighbour edges, its originator
// rows over BLOS and the slot it holds. Every mesh member gets it. Before
// the first refresh it carries only the slot, which the claimant's yield
// check reads. It is a HandlerFunc.
func (v *Viewer) HandleLink(_ context.Context, _ Request) (Reply, error) {
	resp := &mindv1.LinkResponse{Slot: v.heldSlot()}

	if b := v.built.Load(); b != nil {
		// The cached rows are shared read-only between workers.
		resp.Neighbors, resp.BlosOriginators, resp.Omitted = b.link.Neighbors, b.link.BlosOriginators, b.link.Omitted
	}

	return Reply{Type: TypeLinkResponse, Body: resp}, nil
}

// HandleNode answers NODE_REQ (group mismatches are the responder's).
// Before the first refresh, and while the mesh interface has no IPv4
// address (netifd bringing it up; a joining node is on its bootstrap
// address), it sends nothing: NodeResponse.ipv4 must be 4 bytes, and the
// viewer's next round covers the miss. It is a HandlerFunc.
func (v *Viewer) HandleNode(_ context.Context, _ Request) (Reply, error) {
	b := v.built.Load()
	if b == nil || len(b.node.GetIpv4()) == 0 {
		return Reply{}, nil
	}

	n := b.node
	resp := &mindv1.NodeResponse{
		Hostname:         n.Hostname,
		Ipv4:             n.Ipv4,
		Slot:             v.heldSlot(),
		Interfaces:       n.Interfaces,
		Position:         n.Position,
		Algorithm:        n.Algorithm,
		Neighbors:        n.Neighbors,
		NeighborsOmitted: n.NeighborsOmitted,
		ConfigVersion:    n.ConfigVersion,
	}

	return Reply{Type: TypeNodeResponse, Body: resp}, nil
}

func (v *Viewer) heldSlot() *mindv1.Slot {
	if v.deps.Holder == nil {
		return nil
	}

	space, slot, ok := v.deps.Holder.HeldClaim()
	if !ok {
		return nil
	}

	return &mindv1.Slot{Space: mindv1.SlotSpace(space), Number: slot}
}

// FileWriter writes a file atomically: a temporary file in the same
// directory, renamed over the target, so a reader never sees half a file.
func FileWriter(path string) func(data []byte) error {
	return func(data []byte) error {
		dir := filepath.Dir(path)

		f, err := os.CreateTemp(dir, ".bat-hosts-*")
		if err != nil {
			return err //nolint:wrapcheck // os errors name the path
		}

		tmp := f.Name()

		if _, err := f.Write(data); err != nil {
			_ = f.Close()      // the write error is the one to report
			_ = os.Remove(tmp) // best effort

			return err //nolint:wrapcheck // os errors name the path
		}

		if err := f.Chmod(0o644); err != nil { //nolint:gosec // bat-hosts is world-readable, as batctl expects
			_ = f.Close()      // the chmod error is the one to report
			_ = os.Remove(tmp) // best effort

			return err //nolint:wrapcheck // os errors name the path
		}

		if err := f.Close(); err != nil {
			_ = os.Remove(tmp) // best effort

			return err //nolint:wrapcheck // os errors name the path
		}

		return os.Rename(tmp, path) //nolint:wrapcheck // os errors name the path
	}
}
