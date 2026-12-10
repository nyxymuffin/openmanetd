package mind_test

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/digineo/go-uci/v2"
	"github.com/vishvananda/netlink"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

var errTransportClosed = errors.New("fake transport closed")

// fakeClock is a manual monotonic clock with timers that fire on Advance.
type fakeClock struct {
	added chan struct{} // buffered 1: wakes BlockUntil when a timer is added

	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock() *fakeClock {
	return &fakeClock{
		now:   time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		added: make(chan struct{}, 1),
	}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) mind.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()

	t := &fakeTimer{clock: c, at: c.now.Add(d), ch: make(chan time.Time, 1)} // buffered: Advance never blocks
	if d <= 0 {
		t.ch <- c.now

		return t
	}

	c.timers = append(c.timers, t)

	select {
	case c.added <- struct{}{}:
	default:
	}

	return t
}

// Advance moves the clock on and fires every timer that is due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)

	var due, keep []*fakeTimer

	for _, t := range c.timers {
		if !t.at.After(c.now) {
			due = append(due, t)
		} else {
			keep = append(keep, t)
		}
	}

	c.timers = keep
	now := c.now
	c.mu.Unlock()

	for _, t := range due {
		t.ch <- now
	}
}

// Pending returns the number of armed timers.
func (c *fakeClock) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.timers)
}

// Deadlines returns how far ahead of now each armed timer fires.
func (c *fakeClock) Deadlines() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]time.Duration, 0, len(c.timers))
	for _, t := range c.timers {
		out = append(out, t.at.Sub(c.now))
	}

	return out
}

// BlockUntil waits until at least n timers are armed.
func (c *fakeClock) BlockUntil(t *testing.T, n int) {
	t.Helper()

	deadline := time.After(5 * time.Second) // a safety net, not a test delay

	for c.Pending() < n {
		select {
		case <-c.added:
		case <-deadline:
			t.Fatalf("fake clock: %d timers armed, want %d", c.Pending(), n)
		}
	}
}

type fakeTimer struct {
	clock *fakeClock
	ch    chan time.Time
	at    time.Time
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Stop() bool {
	c := t.clock
	c.mu.Lock()
	defer c.mu.Unlock()

	for i, x := range c.timers {
		if x == t {
			c.timers = append(c.timers[:i], c.timers[i+1:]...)

			return true
		}
	}

	return false
}

// fakeTransport feeds queued frames to ReadFrame and records written ones.
type fakeTransport struct {
	in     chan []byte
	closed chan struct{}

	mu         sync.Mutex
	written    [][]byte
	closeCalls int
	writeErr   error
	wrote      chan struct{}
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{
		in:     make(chan []byte, 16), // tests queue a handful of frames up front
		closed: make(chan struct{}),
		wrote:  make(chan struct{}, 16), // one signal per written frame
	}
}

func (f *fakeTransport) ReadFrame(buf []byte) (int, error) {
	select {
	case b := <-f.in:
		return copy(buf, b), nil
	case <-f.closed:
		return 0, errTransportClosed
	}
}

func (f *fakeTransport) WriteFrame(frame []byte) error {
	f.mu.Lock()

	err := f.writeErr
	if err == nil {
		f.written = append(f.written, append([]byte(nil), frame...))
	}
	f.mu.Unlock()

	if err != nil {
		return err
	}

	f.wrote <- struct{}{}

	return nil
}

func (f *fakeTransport) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closeCalls++
	if f.closeCalls == 1 {
		close(f.closed)
	}

	return nil
}

func (f *fakeTransport) Written() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([][]byte(nil), f.written...)
}

func (f *fakeTransport) CloseCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.closeCalls
}

// fakeLinkHandle is a netlink link table.
type fakeLinkHandle struct {
	mu        sync.Mutex
	links     map[string]*netlink.Device
	byNameErr error
	setErr    error
	setCalls  int
}

func newFakeLinkHandle(name string, mac net.HardwareAddr) *fakeLinkHandle {
	return &fakeLinkHandle{links: map[string]*netlink.Device{
		name: {LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: mac}},
	}}
}

func (f *fakeLinkHandle) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.byNameErr != nil {
		return nil, f.byNameErr
	}

	l, ok := f.links[name]
	if !ok {
		return nil, netlink.LinkNotFoundError{}
	}

	return l, nil
}

func (f *fakeLinkHandle) LinkSetHardwareAddr(link netlink.Link, hw net.HardwareAddr) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.setCalls++
	if f.setErr != nil {
		return f.setErr
	}

	f.links[link.Attrs().Name].HardwareAddr = append(net.HardwareAddr(nil), hw...)

	return nil
}

func (f *fakeLinkHandle) SetCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.setCalls
}

func (f *fakeLinkHandle) MAC(name string) net.HardwareAddr {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.links[name].HardwareAddr
}

// askResult is one scripted answer from fakeGatewayAsker.
type askResult struct {
	resp *mindv1.GatewayResponse
	err  error
}

// fakeGatewayAsker answers GW_REQ from a per-gateway script.
type fakeGatewayAsker struct {
	mu      sync.Mutex
	answers map[mind.MAC]askResult
	asked   []mind.MAC
}

func newFakeGatewayAsker() *fakeGatewayAsker {
	return &fakeGatewayAsker{answers: make(map[mind.MAC]askResult)}
}

func (f *fakeGatewayAsker) Set(gw mind.MAC, resp *mindv1.GatewayResponse, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.answers[gw] = askResult{resp: resp, err: err}
}

func (f *fakeGatewayAsker) AskGateway(_ context.Context, gw mind.MAC) (*mindv1.GatewayResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.asked = append(f.asked, gw)

	r, ok := f.answers[gw]
	if !ok {
		return nil, mind.ErrNoReply
	}

	return r.resp, r.err
}

func (f *fakeGatewayAsker) Asked() []mind.MAC {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]mind.MAC(nil), f.asked...)
}

// routeCall is one call to fakeNode.Route.
type routeCall struct {
	gw    string
	iface string
}

// fakeNode is the follower's view of the node: gwj, the route table and
// DNS.
type fakeNode struct {
	routed chan routeCall // buffered: tests that wait on routes read it; others ignore it

	mu          sync.Mutex
	gateways    []mind.BatmanGateway
	gatewaysErr error
	routes      []routeCall
	routeErr    error
	dns         [][]netip.Addr
	dnsErr      error
}

func newFakeNode() *fakeNode {
	return &fakeNode{routed: make(chan routeCall, 64)}
}

func (f *fakeNode) SetGateways(gws ...mind.BatmanGateway) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.gateways = gws
}

func (f *fakeNode) Gateways(context.Context) ([]mind.BatmanGateway, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]mind.BatmanGateway(nil), f.gateways...), f.gatewaysErr
}

func (f *fakeNode) Route(gw net.IP, iface string) error {
	f.mu.Lock()
	err := f.routeErr
	c := routeCall{gw: gw.String(), iface: iface}
	f.routes = append(f.routes, c)
	f.mu.Unlock()

	select {
	case f.routed <- c:
	default:
	}

	return err
}

func (f *fakeNode) DNS(servers []netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.dns = append(f.dns, append([]netip.Addr(nil), servers...))

	return f.dnsErr
}

func (f *fakeNode) Routes() []routeCall {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]routeCall(nil), f.routes...)
}

func (f *fakeNode) DNSCalls() [][]netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([][]netip.Addr(nil), f.dns...)
}

// fakeClaimHolder reports a fixed held claim.
type fakeClaimHolder struct {
	mu    sync.Mutex
	space mind.Space
	slot  uint32
	held  bool
}

func (f *fakeClaimHolder) HeldClaim() (mind.Space, uint32, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.space, f.slot, f.held
}

// fakeConfigReader is an in-memory UCI tree (network.ConfigReader) that
// behaves like go-uci's: reads and writes go to a cached copy, Commit
// writes the whole cache to "disk", and ReloadConfig re-reads the cache
// from disk.
type fakeConfigReader struct {
	mu          sync.Mutex
	values      map[string][]string // the cached tree, "config.section.option"
	disk        map[string][]string // the files
	commitCalls int
	setErr      error
	reloadErr   error
}

func newFakeConfigReader() *fakeConfigReader {
	return &fakeConfigReader{values: make(map[string][]string), disk: make(map[string][]string)}
}

// WriteOnDisk changes the file behind the reader's back, as another
// writer would.
func (f *fakeConfigReader) WriteOnDisk(config, section, option string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.disk[config+"."+section+"."+option] = values
}

// OnDisk reads the file.
func (f *fakeConfigReader) OnDisk(config, section, option string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.disk[config+"."+section+"."+option]
}

func (f *fakeConfigReader) Get(config, section, option string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.values[config+"."+section+"."+option]

	return v, ok
}

func (f *fakeConfigReader) GetSections(string, string) ([]string, error) { return nil, nil }

func (f *fakeConfigReader) SetType(config, section, option string, _ uci.OptionType, values ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.setErr != nil {
		return f.setErr
	}

	f.values[config+"."+section+"."+option] = values

	return nil
}

func (f *fakeConfigReader) Del(string, string, string) error { return nil }

func (f *fakeConfigReader) AddSection(string, string, string) error { return nil }

func (f *fakeConfigReader) DelSection(string, string) error { return nil }

func (f *fakeConfigReader) Commit() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.commitCalls++
	f.disk = maps.Clone(f.values)

	return nil
}

func (f *fakeConfigReader) ReloadConfig() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.reloadErr != nil {
		return f.reloadErr
	}

	f.values = maps.Clone(f.disk)

	return nil
}

func (f *fakeConfigReader) CommitCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.commitCalls
}

// fakeHub is an in-memory bridge: a frame written by one hubTransport is
// read by the transport whose MAC is the frame's destination.
type fakeHub struct {
	mu    sync.Mutex
	ports map[mind.MAC]*hubTransport
}

func newFakeHub() *fakeHub { return &fakeHub{ports: make(map[mind.MAC]*hubTransport)} }

// Open returns a new transport for mac, replacing any earlier one.
func (h *fakeHub) Open(mac mind.MAC) *hubTransport {
	t := &hubTransport{
		hub:     h,
		in:      make(chan []byte, 64), // a few in-flight frames per test
		closed:  make(chan struct{}),
		reading: make(chan struct{}),
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.ports[mac] = t

	return t
}

func (h *fakeHub) deliver(frame []byte) {
	var dst mind.MAC
	copy(dst[:], frame)

	h.mu.Lock()
	t := h.ports[dst]
	h.mu.Unlock()

	if t == nil {
		return
	}

	select {
	case t.in <- append([]byte(nil), frame...):
	case <-t.closed:
	}
}

// hubTransport is one port on a fakeHub.
type hubTransport struct {
	hub     *fakeHub
	in      chan []byte
	closed  chan struct{}
	reading chan struct{} // closed on the first ReadFrame

	readOnce  sync.Once
	closeOnce sync.Once
}

func (t *hubTransport) ReadFrame(buf []byte) (int, error) {
	t.readOnce.Do(func() { close(t.reading) })

	select {
	case b := <-t.in:
		return copy(buf, b), nil
	case <-t.closed:
		return 0, errTransportClosed
	}
}

func (t *hubTransport) WriteFrame(frame []byte) error {
	select {
	case <-t.closed:
		return errTransportClosed
	default:
	}

	t.hub.deliver(frame)

	return nil
}

func (t *hubTransport) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })

	return nil
}

// indexedTransport is a hubTransport bound to an ifindex.
type indexedTransport struct {
	*hubTransport

	index int
}

func (t indexedTransport) Index() int { return t.index }

// claimCall is one CLAIM sent through fakeClaimNet.
type claimCall struct {
	claim *mindv1.Claim
	src   mind.MAC
	dst   mind.MAC
}

// fakeClaimNode is one node on a fakeClaimNet.
type fakeClaimNode struct {
	store    *mind.ClaimStore
	claimant *mind.Claimant
	boot     mind.BootID
}

// fakeClaimNet routes CLAIM, LINK_REQ and CLAIM_NOTICE between nodes'
// rendezvous stores and claimants in memory, synchronously.
type fakeClaimNet struct {
	mu      sync.Mutex
	nodes   map[mind.MAC]*fakeClaimNode
	silent  map[mind.MAC]bool                 // claims to these get no reply
	links   map[mind.MAC]*mindv1.LinkResponse // LINK_REQ answers overriding the claimant's
	claims  []claimCall
	linkReq []mind.MAC
	notices map[mind.MAC][]*mindv1.ClaimNotice
}

func newFakeClaimNet() *fakeClaimNet {
	return &fakeClaimNet{
		nodes:   make(map[mind.MAC]*fakeClaimNode),
		silent:  make(map[mind.MAC]bool),
		links:   make(map[mind.MAC]*mindv1.LinkResponse),
		notices: make(map[mind.MAC][]*mindv1.ClaimNotice),
	}
}

func (n *fakeClaimNet) Add(mac mind.MAC, node *fakeClaimNode) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.nodes[mac] = node
}

func (n *fakeClaimNet) SetSilent(mac mind.MAC) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.silent[mac] = true
}

func (n *fakeClaimNet) SetLink(mac mind.MAC, resp *mindv1.LinkResponse) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.links[mac] = resp
}

// Claims returns the CLAIMs src sent, in order.
func (n *fakeClaimNet) Claims(src mind.MAC) []claimCall {
	n.mu.Lock()
	defer n.mu.Unlock()

	var out []claimCall

	for _, c := range n.claims {
		if c.src == src {
			out = append(out, c)
		}
	}

	return out
}

func (n *fakeClaimNet) LinkRequests() []mind.MAC {
	n.mu.Lock()
	defer n.mu.Unlock()

	return append([]mind.MAC(nil), n.linkReq...)
}

func (n *fakeClaimNet) Notices(dst mind.MAC) []*mindv1.ClaimNotice {
	n.mu.Lock()
	defer n.mu.Unlock()

	return append([]*mindv1.ClaimNotice(nil), n.notices[dst]...)
}

// Notify is a rendezvous store's NoticeFunc: it records the notice and
// hands it to dst's claimant.
func (n *fakeClaimNet) Notify(dst mind.MAC, notice *mindv1.ClaimNotice) {
	n.mu.Lock()
	n.notices[dst] = append(n.notices[dst], notice)
	node := n.nodes[dst]
	n.mu.Unlock()

	if node != nil && node.claimant != nil {
		node.claimant.OnNotice(dst, notice)
	}
}

// Sender returns src's ClaimSender.
func (n *fakeClaimNet) Sender(src mind.MAC) mind.ClaimSender {
	return &fakeClaimSender{net: n, src: src}
}

type fakeClaimSender struct {
	net *fakeClaimNet
	src mind.MAC
}

func (s *fakeClaimSender) Claim(_ context.Context, dst mind.MAC, c *mindv1.Claim) (*mindv1.ClaimAck, error) {
	n := s.net

	n.mu.Lock()
	n.claims = append(n.claims, claimCall{src: s.src, dst: dst, claim: c})
	node, silent := n.nodes[dst], n.silent[dst]

	var boot mind.BootID
	if from := n.nodes[s.src]; from != nil {
		boot = from.boot
	}
	n.mu.Unlock()

	if node == nil || silent {
		return nil, mind.ErrNoReply
	}

	ack, err := node.store.Record(s.src, boot, c)
	if err != nil {
		return nil, mind.ErrNoReply // a dropped claim gets no answer
	}

	return ack, nil
}

func (s *fakeClaimSender) Link(ctx context.Context, dst mind.MAC) (*mindv1.LinkResponse, error) {
	n := s.net

	n.mu.Lock()
	n.linkReq = append(n.linkReq, dst)
	node, override := n.nodes[dst], n.links[dst]
	n.mu.Unlock()

	if override != nil {
		return override, nil
	}

	if node == nil || node.claimant == nil {
		return nil, mind.ErrNoReply
	}

	reply, err := node.claimant.HandleLink(ctx, mind.Request{})
	if err != nil {
		return nil, err
	}

	resp, _ := reply.Body.(*mindv1.LinkResponse)

	return resp, nil
}

// fakeClaimInput is a claimant's node state.
type fakeClaimInput struct {
	mu    sync.Mutex
	in    mind.ClaimInput
	err   error
	calls int
}

func (f *fakeClaimInput) SetErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.err = err
}

func (f *fakeClaimInput) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls
}

func (f *fakeClaimInput) Set(in mind.ClaimInput) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.in = in
}

func (f *fakeClaimInput) Input(context.Context) (mind.ClaimInput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls++
	in := f.in
	in.Originators = append([]mind.MAC(nil), f.in.Originators...)

	return in, f.err
}

// slotCall is one Renumber call.
type slotCall struct {
	space mind.Space
	slot  uint32
}

// fakeRenumberer records renumbers.
type fakeRenumberer struct {
	mu    sync.Mutex
	calls []slotCall
	err   error
}

func (f *fakeRenumberer) Renumber(_ context.Context, space mind.Space, slot uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, slotCall{space: space, slot: slot})

	return f.err
}

func (f *fakeRenumberer) SetErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.err = err
}

func (f *fakeRenumberer) Calls() []slotCall {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]slotCall(nil), f.calls...)
}

// fakeRenumberMark is an in-memory renumber mark.
type fakeRenumberMark struct {
	mu     sync.Mutex
	marked bool
	sets   int
	clears int
}

func (f *fakeRenumberMark) Renumbered() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.marked, nil
}

func (f *fakeRenumberMark) SetRenumbered() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.marked = true
	f.sets++

	return nil
}

func (f *fakeRenumberMark) ClearRenumbered() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.marked = false
	f.clears++

	return nil
}

func (f *fakeRenumberMark) Counts() (sets, clears int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.sets, f.clears
}

// fakeObserver records the headers handed to an Observe hook.
type fakeObserver struct {
	mu      sync.Mutex
	headers []mind.Header
}

func (f *fakeObserver) Observe(h mind.Header) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.headers = append(f.headers, h)
}

func (f *fakeObserver) Headers() []mind.Header {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]mind.Header(nil), f.headers...)
}

// fakeInfoAsker answers node info pulls from canned replies and records
// every pull. A target with no canned reply gets ErrNoReply.
type fakeInfoAsker struct {
	mu        sync.Mutex
	links     map[mind.MAC]*mindv1.LinkResponse
	nodes     map[mind.MAC]*mindv1.NodeResponse
	nodeErr   map[mind.MAC]error
	linkCalls []mind.MAC
	nodeCalls []mind.MAC
}

func newFakeInfoAsker() *fakeInfoAsker {
	return &fakeInfoAsker{
		links:   make(map[mind.MAC]*mindv1.LinkResponse),
		nodes:   make(map[mind.MAC]*mindv1.NodeResponse),
		nodeErr: make(map[mind.MAC]error),
	}
}

func (f *fakeInfoAsker) SetLink(mac mind.MAC, r *mindv1.LinkResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.links[mac] = r
}

func (f *fakeInfoAsker) SetNode(mac mind.MAC, r *mindv1.NodeResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nodes[mac] = r
}

func (f *fakeInfoAsker) SetNodeErr(mac mind.MAC, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nodeErr[mac] = err
}

func (f *fakeInfoAsker) AskLink(_ context.Context, dst mind.MAC) (*mindv1.LinkResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.linkCalls = append(f.linkCalls, dst)
	if r, ok := f.links[dst]; ok {
		return r, nil
	}

	return nil, mind.ErrNoReply
}

func (f *fakeInfoAsker) AskNode(_ context.Context, dst mind.MAC) (*mindv1.NodeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nodeCalls = append(f.nodeCalls, dst)
	if err, ok := f.nodeErr[dst]; ok {
		return nil, err
	}

	if r, ok := f.nodes[dst]; ok {
		return r, nil
	}

	return nil, mind.ErrNoReply
}

// Calls returns the pulls so far and forgets them.
func (f *fakeInfoAsker) Calls() (links, nodes []mind.MAC) {
	f.mu.Lock()
	defer f.mu.Unlock()

	links, nodes = f.linkCalls, f.nodeCalls
	f.linkCalls, f.nodeCalls = nil, nil

	return links, nodes
}

// fakeNodeStore records mesh_nodes writes.
type fakeNodeStore struct {
	mu        sync.Mutex
	rows      []mind.NodeRow
	expires   []time.Duration
	expireErr error
	clearErr  error
	clears    int
	expired   chan struct{} // buffered 4: one signal per sweep the tests wait for
}

func newFakeNodeStore() *fakeNodeStore { return &fakeNodeStore{expired: make(chan struct{}, 4)} }

func (f *fakeNodeStore) UpsertNode(_ context.Context, row mind.NodeRow) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rows = append(f.rows, row)

	return nil
}

func (f *fakeNodeStore) ExpireNodes(_ context.Context, olderThan time.Duration) error {
	f.mu.Lock()
	f.expires = append(f.expires, olderThan)
	err := f.expireErr
	f.mu.Unlock()

	select {
	case f.expired <- struct{}{}:
	default:
	}

	return err
}

func (f *fakeNodeStore) ClearNodes(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.clears++
	if f.clearErr != nil {
		return f.clearErr
	}

	f.rows = nil

	return nil
}

func (f *fakeNodeStore) SetClearErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.clearErr = err
}

func (f *fakeNodeStore) Clears() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.clears
}

func (f *fakeNodeStore) Rows() []mind.NodeRow {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]mind.NodeRow(nil), f.rows...)
}

func (f *fakeNodeStore) Expires() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]time.Duration(nil), f.expires...)
}

// fakeBatHosts records /tmp/bat-hosts writes.
type fakeBatHosts struct {
	mu     sync.Mutex
	writes [][]byte
}

func (f *fakeBatHosts) Write(data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.writes = append(f.writes, append([]byte(nil), data...))

	return nil
}

func (f *fakeBatHosts) Writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([]string, 0, len(f.writes))
	for _, w := range f.writes {
		out = append(out, string(w))
	}

	return out
}

// fakeLinks serves a batman-adv table the tests change.
type fakeLinks struct {
	mu    sync.Mutex
	links mind.LocalLinks
	err   error
}

func (f *fakeLinks) Set(l mind.LocalLinks) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.links = l
}

func (f *fakeLinks) Links(context.Context) (mind.LocalLinks, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.links, f.err
}

// fakeBlockingAsker holds every pull until release is closed (or the
// pull's context ends), like a mesh of silent nodes, and counts pulls.
type fakeBlockingAsker struct {
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	calls   int
}

func newFakeBlockingAsker() *fakeBlockingAsker {
	return &fakeBlockingAsker{release: make(chan struct{})}
}

func (f *fakeBlockingAsker) wait(ctx context.Context) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()

	select {
	case <-f.release:
	case <-ctx.Done():
	}
}

func (f *fakeBlockingAsker) AskLink(ctx context.Context, _ mind.MAC) (*mindv1.LinkResponse, error) {
	f.wait(ctx)

	return nil, mind.ErrNoReply
}

func (f *fakeBlockingAsker) AskNode(ctx context.Context, _ mind.MAC) (*mindv1.NodeResponse, error) {
	f.wait(ctx)

	return nil, mind.ErrNoReply
}

func (f *fakeBlockingAsker) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls
}

// Release lets every held and later pull return; it may be called again.
func (f *fakeBlockingAsker) Release() { f.once.Do(func() { close(f.release) }) }

// countingLinks wraps fakeLinks and counts reads.
type countingLinks struct {
	*fakeLinks
	mu    sync.Mutex
	reads int
}

func (c *countingLinks) Links(ctx context.Context) (mind.LocalLinks, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()

	return c.fakeLinks.Links(ctx)
}

func (c *countingLinks) Reads() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.reads
}

// fakeGroupLoader returns a fixed group record or error, and a fixed
// previous record: ErrNotFound when prev has no name, prevErr when set.
type fakeGroupLoader struct {
	retiredAt time.Time
	err       error
	prevErr   error
	rec       meshgroup.Record
	prev      meshgroup.Record
}

func (f fakeGroupLoader) Load() (meshgroup.Record, error) { return f.rec, f.err }

func (f fakeGroupLoader) LoadPrevious(time.Time, time.Duration) (meshgroup.Record, time.Time, error) {
	switch {
	case f.prevErr != nil:
		return meshgroup.Record{}, time.Time{}, f.prevErr
	case f.prev.Name == "":
		return meshgroup.Record{}, time.Time{}, meshgroup.ErrNotFound
	default:
		return f.prev, f.retiredAt, nil
	}
}
