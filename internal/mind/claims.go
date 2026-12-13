package mind

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
)

// Claim timers (spec section 3, Timers).
const (
	// ClaimCheck is how often the claimant recomputes its rendezvous pair.
	ClaimCheck = 10 * time.Second
	// ClaimJitter is the most the claimant waits before its first claim
	// at a new rendezvous member.
	ClaimJitter = 30 * time.Second
	// ClaimRefresh is how often the claimant re-claims at every member.
	ClaimRefresh = 600 * time.Second
	// SilentRetry is how long a rendezvous node that did not answer stays
	// out of the pair before it is claimed at again.
	SilentRetry = 60 * time.Second
	// ConfirmDelayMin and ConfirmDelayMax bound the wait between the two
	// claim rounds that must both come back OK before a renumber.
	ConfirmDelayMin = 5 * time.Second
	ConfirmDelayMax = 15 * time.Second
	// RenumberHold is the least time between two renumbers of an
	// established node.
	RenumberHold = 30 * time.Minute
	// JoinSettleUp is how long bat0 must have been up before a joining
	// node's first claim.
	JoinSettleUp = 60 * time.Second
	// JoinSettleQuiet is how long the originator table must have gone
	// without a new originator before a joining node's first claim.
	JoinSettleQuiet = 30 * time.Second

	// maxYieldsPerCheck bounds how many slots a joining node moves through
	// in one check, so a run of taken slots cannot hold the loop; the next
	// check carries on.
	maxYieldsPerCheck = 4
	// applyRetry is how long the claimant waits to confirm and renumber
	// again after the renumber itself failed.
	applyRetry = 60 * time.Second
	// minWake is the shortest sleep Run takes between checks, so a deadline
	// already in the past can never make it spin.
	minWake = time.Second
)

// ErrBadClaimAck is returned for a CLAIM_ACK about another slot than the
// one claimed.
var ErrBadClaimAck = errors.New("mind: claim ack for another slot")

// ClaimInput is the node state one claim check reads.
type ClaimInput struct {
	// Address is the mesh interface's first IPv4 address; invalid when it
	// has none.
	Address netip.Addr
	// Originators are the originators in batctl oj.
	Originators []MAC
	// Gateway is whether batman-adv is in gw_mode server, which picks the
	// gateway slot space (G0-G127) over the node space.
	Gateway bool
	// Configured is openmanetd.config.dhcpconfigured.
	Configured bool
	// OriginatorsRead is set by an Input that fails after it has read
	// Originators, so the rendezvous store's originator table is still
	// refreshed: the table must not depend on this node's own claim
	// inputs (gw_mode, dhcpconfigured, its address). It is ignored when
	// Input succeeds.
	OriginatorsRead bool
}

// ClaimSender sends the claimant's requests.
type ClaimSender interface {
	// Claim sends CLAIM to a rendezvous node and returns its answer.
	Claim(ctx context.Context, dst MAC, c *mindv1.Claim) (*mindv1.ClaimAck, error)
	// Link sends LINK_REQ, for the yield check.
	Link(ctx context.Context, dst MAC) (*mindv1.LinkResponse, error)
}

// RequesterClaims sends claims through a Requester.
type RequesterClaims struct{ R *Requester }

// Claim sends CLAIM to dst. It returns ErrNoReply as Requester.Do does.
func (r RequesterClaims) Claim(ctx context.Context, dst MAC, c *mindv1.Claim) (*mindv1.ClaimAck, error) {
	resp, err := r.R.Do(ctx, dst, TypeClaim, c)
	if err != nil {
		return nil, err
	}

	ack, ok := resp.Body.(*mindv1.ClaimAck)
	if !ok {
		return nil, ErrBodyType
	}

	return ack, nil
}

// Link sends LINK_REQ to dst.
func (r RequesterClaims) Link(ctx context.Context, dst MAC) (*mindv1.LinkResponse, error) {
	resp, err := r.R.Do(ctx, dst, TypeLinkRequest, &mindv1.LinkRequest{})
	if err != nil {
		return nil, err
	}

	link, ok := resp.Body.(*mindv1.LinkResponse)
	if !ok {
		return nil, ErrBodyType
	}

	return link, nil
}

// Renumberer moves the node to a slot: it writes the slot's address and
// DHCP start to UCI, sets dhcpconfigured and reboots (UCIRenumber).
type Renumberer interface {
	Renumber(ctx context.Context, space Space, slot uint32) error
}

// RenumberMark remembers across the renumber's reboot that the node has
// just renumbered (FileMark), so RenumberHold survives it without the wall
// clock: a node that boots with the mark set counts the hold from its
// start, which is within seconds of the renumber.
type RenumberMark interface {
	Renumbered() (bool, error)
	SetRenumbered() error
	ClearRenumbered() error
}

// ClaimantDeps are the claimant's inputs and side effects.
type ClaimantDeps struct {
	// Input reads the node state for a check. Required.
	Input func(ctx context.Context) (ClaimInput, error)
	// Sender sends CLAIM and LINK_REQ. Required.
	Sender ClaimSender
	// Store is this node's rendezvous store, where the claimant records
	// its own claim when it is in its own pair. Required.
	Store *ClaimStore
	// Renumber applies a slot. Required.
	Renumber Renumberer
	// Mark keeps the renumber hold across the reboot; nil keeps none.
	Mark RenumberMark
	// Clock is the monotonic clock; nil means SystemClock.
	Clock Clock
	// Rand draws the jitter and confirm delay; nil means no jitter and the
	// shortest confirm delay (tests).
	Rand   io.Reader
	Log    zerolog.Logger
	Subnet Subnet
	Self   MAC
	Boot   BootID
}

type choice struct {
	slot        uint32
	space       Space
	established bool
}

type claimPhase uint8

const (
	// phaseClaiming: claiming the slot, not (yet) acknowledged, or held by
	// an established node.
	phaseClaiming claimPhase = iota
	// phaseConfirmWait: the first round came back OK; the confirm round
	// runs at confirmAt.
	phaseConfirmWait
	// phaseConfirmRound: the confirm round is out; OK from it renumbers.
	phaseConfirmRound
	// phaseApplied: the slot is written and the node is rebooting.
	phaseApplied
)

type ackAnswer struct {
	winner MAC
	ok     bool
}

// Claimant is the claimant role (spec section 3, Address slots and
// Claims). It picks the node's slot, claims it at the slot's rendezvous
// nodes, yields only on a unanimous, confirmed conflict, and renumbers
// through Renumberer after two OK rounds.
//
// Check and Run must be called from one goroutine. HeldClaim, HandleLink,
// ObserveBoot and OnNotice may be called from any.
type Claimant struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	deps ClaimantDeps
	wake chan struct{} // buffered 1: a signal is never lost and never blocks

	// Check state, touched only by the Check goroutine.
	started     time.Time
	lastNewOrig time.Time
	nextRefresh time.Time
	confirmAt   time.Time
	holdUntil   time.Time
	cur         choice
	leaving     choice // an established slot being renumbered away from
	rv          Rendezvous
	answers     map[MAC]ackAnswer
	due         map[MAC]time.Time
	silent      map[MAC]time.Time // when each rendezvous node went silent
	known       map[MAC]struct{}
	counter     uint64
	linkAt      time.Time // when the winner was last asked
	answerGen   uint64    // bumped by every new answer
	linkGen     uint64    // answerGen when the winner was last asked
	hasChoice   bool
	settledOnce bool
	marked      bool
	alerted     bool
	planned     bool // the last check got as far as planning claims
	phase       claimPhase

	mu          sync.Mutex // protects the fields below
	held        bool
	pub         choice // the current choice, for OnNotice and HeldClaim
	targets     map[MAC]struct{}
	boots       map[MAC]BootID
	reclaim     map[MAC]struct{}
	lastReclaim map[MAC]time.Time // when a boot change last re-claimed at each member
	lastNotice  time.Time
	noticed     bool
	published   bool
}

// NewClaimant builds a claimant. Its join settle counts from now.
func NewClaimant(deps ClaimantDeps) (*Claimant, error) {
	if deps.Input == nil || deps.Sender == nil || deps.Store == nil || deps.Renumber == nil {
		return nil, errors.New("mind: claimant: missing dependency")
	}

	if !deps.Subnet.Prefix().IsValid() {
		return nil, fmt.Errorf("mind: claimant: %w", ErrMeshSubnet)
	}

	if deps.Clock == nil {
		deps.Clock = SystemClock{}
	}

	c := &Claimant{
		deps:    deps,
		wake:    make(chan struct{}, 1),
		started: deps.Clock.Now(),
		answers: make(map[MAC]ackAnswer),
		due:     make(map[MAC]time.Time),
		silent:  make(map[MAC]time.Time),
		known:   make(map[MAC]struct{}),
		targets: make(map[MAC]struct{}),
		boots:   make(map[MAC]BootID),
		reclaim: make(map[MAC]struct{}),

		lastReclaim: make(map[MAC]time.Time),
	}

	if deps.Mark != nil {
		marked, err := deps.Mark.Renumbered()
		if err != nil {
			deps.Log.Warn().Err(err).Msg("mind: read renumber mark")
		}

		if marked {
			c.marked = true
			c.holdUntil = c.started.Add(RenumberHold)
		}
	}

	return c, nil
}

// HeldClaim reports the slot this node holds with an acknowledged claim.
// It satisfies ClaimHolder.
func (c *Claimant) HeldClaim() (Space, uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.pub.space, c.pub.slot, c.held
}

// HandleLink answers LINK_REQ with the held slot, which is what the yield
// check reads. It is a HandlerFunc. The manager uses it only when the node
// info role is off; otherwise Viewer.HandleLink answers, with the
// neighbour edges and BLOS originators as well.
func (c *Claimant) HandleLink(_ context.Context, _ Request) (Reply, error) {
	resp := &mindv1.LinkResponse{}

	if space, slot, held := c.HeldClaim(); held {
		resp.Slot = &mindv1.Slot{Space: mindv1.SlotSpace(space), Number: slot}
	}

	return Reply{Type: TypeLinkResponse, Body: resp}, nil
}

// ObserveBoot notes the boot ID in a frame from src. When a current
// rendezvous member's boot ID changes it has lost its records, so the
// claimant re-claims at it, at once but at most once per member per
// ClaimCheck (takeSignals), so a forged header alternating two boot IDs
// costs at most one CLAIM per member per ClaimCheck. The manager feeds it
// only frames that passed the responder's rate limit (and opened, in
// group scope) or matched a pending request. It never blocks.
func (c *Claimant) ObserveBoot(src MAC, boot BootID) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.targets[src]; !ok {
		return
	}

	prev, seen := c.boots[src]
	c.boots[src] = boot

	if seen && prev != boot {
		c.reclaim[src] = struct{}{}
		c.signal()
	}
}

// OnNotice handles a CLAIM_NOTICE from src for the current slot: the
// claimant re-claims at every member at once, at most once per
// ClaimCheck. The notice decides nothing else, so a forged one costs one
// re-claim. It never blocks.
func (c *Claimant) OnNotice(_ MAC, n *mindv1.ClaimNotice) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.published || Space(n.GetSpace()) != c.pub.space || n.GetSlot() != c.pub.slot {
		return
	}

	c.noticed = true
	c.signal()
}

// signal wakes Run. The caller holds mu.
func (c *Claimant) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Run runs a check every ClaimCheck, sooner when a claim falls due, the
// confirm round is due, or a notice or boot change arrives, until ctx
// ends.
func (c *Claimant) Run(ctx context.Context) {
	for {
		if err := c.Check(ctx); err != nil && ctx.Err() == nil {
			c.deps.Log.Warn().Err(err).Msg("mind: claim check")
		}

		t := c.deps.Clock.NewTimer(c.nextWake())

		select {
		case <-ctx.Done():
			t.Stop()

			return
		case <-t.C():
		case <-c.wake:
			t.Stop()
		}
	}
}

// nextWake returns how long Run may sleep. Claim and confirm deadlines
// count only when the last check reached plan, which is what acts on
// them: a check that stopped early (an Input error, no peers, the join
// settle, an applied slot) left them as they were, so the next one runs at
// the ClaimCheck cadence. The sleep is never shorter than minWake.
func (c *Claimant) nextWake() time.Duration {
	if c.phase == phaseApplied || !c.planned {
		return ClaimCheck
	}

	now := c.deps.Clock.Now()
	d := ClaimCheck

	for _, at := range c.due {
		d = min(d, at.Sub(now))
	}

	if c.phase == phaseConfirmWait {
		d = min(d, c.confirmAt.Sub(now))
	}

	return max(d, minWake)
}

// Check runs one claim check: it reads the node state, picks or keeps the
// slot, plans claims at new and refreshed rendezvous members, sends those
// due, and acts on the answers.
func (c *Claimant) Check(ctx context.Context) error {
	c.planned = false

	if c.phase == phaseApplied {
		return nil
	}

	in, err := c.deps.Input(ctx)
	if err != nil {
		if in.OriginatorsRead {
			c.deps.Store.SetOriginators(in.Originators)
			c.deps.Store.Prune()
		}

		return fmt.Errorf("mind: claim input: %w", err)
	}

	now := c.deps.Clock.Now()

	c.trackOriginators(in.Originators, now)
	c.deps.Store.SetOriginators(in.Originators)
	c.deps.Store.Prune()
	c.expireHold(now)

	want := c.initial(&in)

	switch {
	case !c.hasChoice, c.cur.space != want.space,
		c.cur.established && c.cur != want,
		want.established && !c.cur.established && want != c.leaving:
		c.setChoice(want, now)
	}

	// An established node has run on its address and needs no settle, and
	// one that loses it and renumbers moves on without one.
	if c.cur.established {
		c.settledOnce = true
	} else if !c.settled(now) {
		return nil
	}

	if len(in.Originators) == 0 {
		// Alone: the first choice is taken provisionally and recorded
		// locally, so a claimant that appears meets it here; it is claimed
		// as soon as peers appear. Answers from before the peers left are
		// stale and a confirm round in progress starts over, so the two OK
		// rounds a renumber needs are both taken after they return.
		c.setHeld(false)
		c.dropConfirm()
		clear(c.answers)
		clear(c.due)
		c.recordSelf()

		return nil
	}

	for range maxYieldsPerCheck + 1 {
		c.plan(in.Originators, now)
		c.planned = true
		c.runDue(ctx, in.Originators, now)

		changed, evalErr := c.evaluate(ctx, now)
		if evalErr != nil || !changed {
			return evalErr
		}
	}

	return nil
}

// initial is the slot the node's state calls for: the slot its address
// maps to when it has a configured address in its space's range (nodes
// numbered by ALFRED keep their addresses), otherwise its first choice,
// which it joins, renumbering once from an out-of-range or bootstrap
// address.
func (c *Claimant) initial(in *ClaimInput) choice {
	space := SpaceNode
	if in.Gateway {
		space = SpaceGateway
	}

	if in.Configured && in.Address.IsValid() {
		if sp, slot, ok := c.deps.Subnet.SlotOf(in.Address); ok && sp == space {
			return choice{space: space, slot: slot, established: true}
		}
	}

	first, _ := FirstChoice(space, c.deps.Self) // space is always valid here

	return choice{space: space, slot: first}
}

// setChoice starts claiming ch afresh.
func (c *Claimant) setChoice(ch choice, now time.Time) {
	c.cur, c.hasChoice = ch, true
	c.phase = phaseClaiming
	c.nextRefresh = now.Add(ClaimRefresh)

	clear(c.answers)
	clear(c.due)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.pub, c.published, c.held = ch, true, false
	c.noticed = false
	clear(c.reclaim)
}

func (c *Claimant) setHeld(held bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.held = held
}

// settled reports whether a joining node may claim: bat0 has been up for
// JoinSettleUp (counted from the claimant's start, which waits for
// batman-adv's hard interface) and no originator has appeared for
// JoinSettleQuiet. The settle comes before the first claim only: once
// settled, a node stays settled, so one that took its first choice
// provisionally while alone claims as soon as peers appear.
func (c *Claimant) settled(now time.Time) bool {
	if !c.settledOnce {
		c.settledOnce = now.Sub(c.started) >= JoinSettleUp && now.Sub(c.lastNewOrig) >= JoinSettleQuiet
	}

	return c.settledOnce
}

func (c *Claimant) trackOriginators(origs []MAC, now time.Time) {
	present := make(map[MAC]struct{}, len(origs))

	for _, o := range origs {
		present[o] = struct{}{}

		if _, ok := c.known[o]; !ok {
			c.known[o] = struct{}{}
			c.lastNewOrig = now
		}
	}

	for o := range c.known {
		if _, ok := present[o]; !ok {
			delete(c.known, o)
		}
	}

	for o := range c.silent {
		if _, ok := present[o]; !ok {
			delete(c.silent, o)
		}
	}
}

func (c *Claimant) expireHold(now time.Time) {
	if !c.marked || now.Before(c.holdUntil) {
		return
	}

	c.marked, c.alerted = false, false

	if err := c.deps.Mark.ClearRenumbered(); err != nil {
		c.deps.Log.Warn().Err(err).Msg("mind: clear renumber mark")
	}
}

// pairFor ranks the originators that have not gone silent.
func (c *Claimant) pairFor(origs []MAC) Rendezvous {
	live := make([]MAC, 0, len(origs))

	for _, o := range origs {
		if _, ok := c.silent[o]; !ok {
			live = append(live, o)
		}
	}

	return RendezvousFor(c.cur.space, c.cur.slot, c.deps.Self, live)
}

// plan recomputes the pair and decides which members to claim at, and
// when. A rendezvous node that went silent stays out of the pair for
// SilentRetry rather than until the next check (spec: "until the next
// check"): re-adding it at every check would spend three tries every 10 s
// on a node batman-adv keeps listing for up to its purge time. It comes
// back after SilentRetry, at the refresh, or when it leaves and re-enters
// the table. Keeping it out until the refresh instead let two rivals that
// each met a node not yet answering (a store drops a claim from a node it
// does not list yet) hold one address for up to ClaimRefresh.
func (c *Claimant) plan(origs []MAC, now time.Time) {
	refresh := !now.Before(c.nextRefresh)
	if refresh {
		clear(c.silent)
		c.nextRefresh = now.Add(ClaimRefresh)
	}

	for o, at := range c.silent {
		if now.Sub(at) >= SilentRetry {
			delete(c.silent, o)
		}
	}

	confirm := c.phase == phaseConfirmWait && !now.Before(c.confirmAt)
	if confirm {
		c.phase = phaseConfirmRound

		clear(c.answers)
	}

	c.rv = c.pairFor(origs)
	c.publishTargets()
	reclaim, notice := c.takeSignals(now)
	// No member has answered this choice yet: claim at once. Later
	// members are new and wait out the jitter.
	_, selfAnswered := c.answers[c.deps.Self]
	fresh := len(c.answers) == 0 || selfAnswered && len(c.answers) == 1

	for m := range c.answers {
		if m != c.deps.Self && !slices.Contains(c.rv.Targets, m) {
			delete(c.answers, m)
		}
	}

	for m := range c.due {
		if !slices.Contains(c.rv.Targets, m) {
			delete(c.due, m)
		}
	}

	for _, t := range c.rv.Targets {
		_, answered := c.answers[t]
		_, pending := c.due[t]
		_, boot := reclaim[t]

		switch {
		case refresh, confirm, notice, boot:
			c.due[t] = now
		case answered, pending:
		case fresh:
			c.due[t] = now
		default:
			c.due[t] = now.Add(c.jitter(ClaimJitter))
		}
	}
}

// publishTargets publishes the targets for ObserveBoot and forgets the
// boot IDs of nodes no longer among them.
func (c *Claimant) publishTargets() {
	c.mu.Lock()
	defer c.mu.Unlock()

	clear(c.targets)

	for _, t := range c.rv.Targets {
		c.targets[t] = struct{}{}
	}

	for m := range c.boots {
		if _, ok := c.targets[m]; !ok {
			delete(c.boots, m)
		}
	}

	for m := range c.lastReclaim {
		if _, ok := c.targets[m]; !ok {
			delete(c.lastReclaim, m)
		}
	}
}

// takeSignals takes the pending boot-change re-claims and notice. A
// notice within ClaimCheck of the last one acted on stays pending for a
// later check, which coalesces a burst of notices into one re-claim; a
// boot-change re-claim is coalesced the same way, per member.
func (c *Claimant) takeSignals(now time.Time) (map[MAC]struct{}, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	reclaim := make(map[MAC]struct{}, len(c.reclaim))

	for m := range c.reclaim {
		if last, ok := c.lastReclaim[m]; ok && now.Sub(last) < ClaimCheck {
			continue
		}

		reclaim[m] = struct{}{}
		c.lastReclaim[m] = now
	}

	for m := range reclaim {
		delete(c.reclaim, m)
	}

	notice := c.noticed && now.Sub(c.lastNotice) >= ClaimCheck
	if notice {
		c.noticed = false
		c.lastNotice = now
	}

	return reclaim, notice
}

// runDue claims at every member that is due, records the node's own claim
// when it is in its pair, and replaces members that stay silent with the
// next-ranked node.
func (c *Claimant) runDue(ctx context.Context, origs []MAC, now time.Time) {
	for range len(origs) + 1 {
		var batch []MAC

		for t, at := range c.due {
			if !at.After(now) {
				batch = append(batch, t)
			}
		}

		if _, ok := c.answers[c.deps.Self]; len(batch) > 0 || !ok {
			c.recordSelf()
		}

		if len(batch) == 0 || ctx.Err() != nil {
			return
		}

		for _, t := range batch {
			delete(c.due, t)
		}

		if !c.claimAll(ctx, batch) {
			return
		}

		// Some member went silent: the next-ranked node takes its place
		// and is claimed at once.
		c.rv = c.pairFor(origs)
		c.publishTargets()

		for _, t := range c.rv.Targets {
			_, answered := c.answers[t]
			_, pending := c.due[t]

			if !answered && !pending {
				c.due[t] = now
			}
		}
	}
}

type claimResult struct {
	ack *mindv1.ClaimAck
	err error
	dst MAC
}

// claimAll claims at every node in batch at once and records the answers.
// It reports whether any of them went silent.
func (c *Claimant) claimAll(ctx context.Context, batch []MAC) bool {
	results := make([]claimResult, len(batch))

	var wg sync.WaitGroup

	for i, dst := range batch {
		body := c.claimBody()

		wg.Go(func() {
			ack, err := c.deps.Sender.Claim(ctx, dst, body)
			results[i] = claimResult{dst: dst, ack: ack, err: err}
		})
	}

	wg.Wait()

	silent := false

	for _, r := range results {
		ans, err := c.answerFrom(r.ack, r.err)

		switch {
		case err == nil:
			c.answers[r.dst] = ans
			c.answerGen++
		case errors.Is(err, ErrNoReply), errors.Is(err, ErrBadClaimAck):
			c.silent[r.dst] = c.deps.Clock.Now()
			silent = true

			c.deps.Log.Debug().Str("rendezvous", r.dst.String()).Err(err).Msg("mind: rendezvous node silent")
		default:
			// No socket, or ctx ended: the next check plans it again.
			c.deps.Log.Debug().Str("rendezvous", r.dst.String()).Err(err).Msg("mind: claim not sent")
		}
	}

	return silent
}

func (c *Claimant) answerFrom(ack *mindv1.ClaimAck, err error) (ackAnswer, error) {
	if err != nil {
		return ackAnswer{}, err
	}

	if Space(ack.GetSpace()) != c.cur.space || ack.GetSlot() != c.cur.slot {
		return ackAnswer{}, ErrBadClaimAck
	}

	if ack.GetStatus() == mindv1.ClaimStatus_CLAIM_STATUS_OK {
		return ackAnswer{ok: true}, nil
	}

	winner, macErr := MACFromBytes(ack.GetWinnerMac())
	if macErr != nil || winner == c.deps.Self {
		return ackAnswer{}, ErrBadClaimAck
	}

	return ackAnswer{winner: winner}, nil
}

// recordSelf records the node's own claim in its rendezvous store. It does
// so whether or not the node is in its own pair, which the spec asks only
// of a pair member: a claimant ranked third for its own slot is then still
// a rendezvous node for a rival that ranks it third, and must answer that
// rival CONFLICT rather than OK, or the rival never sees a unanimous
// conflict. The local answer counts toward the yield only when the node
// is in its pair.
func (c *Claimant) recordSelf() {
	ack, err := c.deps.Store.Record(c.deps.Self, c.deps.Boot, c.claimBody())
	if err != nil {
		c.deps.Log.Warn().Err(err).Msg("mind: record own claim")

		return
	}

	if ans, ansErr := c.answerFrom(ack, nil); ansErr == nil {
		c.answers[c.deps.Self] = ans
		c.answerGen++
	}
}

// claimBody builds the next CLAIM; its counter rises with every claim.
func (c *Claimant) claimBody() *mindv1.Claim {
	c.counter++

	addr, _ := c.deps.Subnet.Address(c.cur.space, c.cur.slot) // the choice is always in range
	ip := addr.As4()

	return &mindv1.Claim{
		Space:       mindv1.SlotSpace(c.cur.space),
		Slot:        c.cur.slot,
		Ipv4:        ip[:],
		Established: c.cur.established,
		Counter:     c.counter,
	}
}

// evaluate acts on the members' answers once every member has answered:
// all OK holds the slot (and, for a slot not yet applied, starts or
// finishes the confirm round); all CONFLICT naming one winner, confirmed
// by the winner over LINK_REQ, yields. Any answer other than OK drops a
// confirm in progress, so a renumber needs two consecutive all-OK rounds;
// mixed answers change nothing else until the next refresh or notice. It
// reports whether the choice changed.
//
// Only an OK from a pair member holds a yield back. A claimant in its own
// pair also claims at the third-ranked node, but a holder outside the pair
// claims only at the pair, so that node may never learn of the holder and
// would answer OK for ever. Its CONFLICT still counts: a winner it names
// must be the one the pair names.
func (c *Claimant) evaluate(ctx context.Context, now time.Time) (bool, error) {
	members := slices.Clone(c.rv.Targets)
	if c.rv.SelfInPair {
		members = append(members, c.deps.Self)
	}

	var (
		oks, pairOKs int
		winners      []MAC
	)

	for _, m := range members {
		ans, ok := c.answers[m]
		if !ok {
			return false, nil
		}

		switch {
		case ans.ok:
			oks++

			if slices.Contains(c.rv.Pair, m) {
				pairOKs++
			}
		case !slices.Contains(winners, ans.winner):
			winners = append(winners, ans.winner)
		}
	}

	if len(winners) > 0 {
		c.dropConfirm()
	}

	switch {
	case len(members) == 0:
		return false, nil
	case len(winners) == 0:
		return false, c.acked(ctx, now)
	case pairOKs == 0 && len(winners) == 1:
		return c.lost(ctx, winners[0], now), nil
	default:
		c.deps.Log.Debug().Int("ok", oks).Int("winners", len(winners)).Uint32("slot", c.cur.slot).
			Msg("mind: rendezvous nodes disagree; waiting for the next round")

		return false, nil
	}
}

func (c *Claimant) acked(ctx context.Context, now time.Time) error {
	c.setHeld(true)

	if c.cur.established {
		return nil
	}

	switch c.phase {
	case phaseClaiming:
		c.phase = phaseConfirmWait
		c.confirmAt = now.Add(ConfirmDelayMin + c.jitter(ConfirmDelayMax-ConfirmDelayMin))
	case phaseConfirmRound:
		return c.apply(ctx, now)
	case phaseConfirmWait, phaseApplied:
	}

	return nil
}

// dropConfirm abandons a confirm in progress: the next all-OK round is a
// first round again.
func (c *Claimant) dropConfirm() {
	if c.phase == phaseConfirmWait || c.phase == phaseConfirmRound {
		c.phase = phaseClaiming
		c.confirmAt = time.Time{}
	}
}

// apply writes the slot and reboots, after both rounds came back OK.
//
// Only an established node's yield starts the renumber hold: a joining
// node's renumber from the wizard's bootstrap address, a one-time move from
// an out-of-range ALFRED address or a gateway-mode switch is not a lost
// address. The mark is written before Renumber rather than after its UCI
// writes, because Renumber ends by rebooting and the process may not live
// to write it afterwards; a failed Renumber clears it again.
func (c *Claimant) apply(ctx context.Context, now time.Time) error {
	addr, _ := c.deps.Subnet.Address(c.cur.space, c.cur.slot) // the choice is always in range

	mark := c.leaving.established && c.deps.Mark != nil
	if mark {
		if err := c.deps.Mark.SetRenumbered(); err != nil {
			c.deps.Log.Warn().Err(err).Msg("mind: set renumber mark; the hold will not survive the reboot")
		}
	}

	c.deps.Log.Info().Str("space", c.cur.space.String()).Uint32("slot", c.cur.slot).Str("address", addr.String()).
		Msg("mind: slot confirmed twice; writing address and DHCP window and rebooting")

	if err := c.deps.Renumber.Renumber(ctx, c.cur.space, c.cur.slot); err != nil {
		if mark {
			if clearErr := c.deps.Mark.ClearRenumbered(); clearErr != nil {
				c.deps.Log.Warn().Err(clearErr).Msg("mind: clear renumber mark after a failed renumber")
			}
		}

		c.phase = phaseConfirmWait
		c.confirmAt = now.Add(applyRetry)

		return fmt.Errorf("mind: renumber to %s: %w", addr, err)
	}

	c.phase = phaseApplied

	return nil
}

// afterLoss is the slot to claim after losing the current one. ALFRED
// numbers nodes from the bottom of the node space, so a large mesh has a
// dense run of taken slots there, and a loser that walked it one slot at a
// time kept its duplicate address for minutes. An established node, whose
// slot came from its configured address, moves to its first choice; a
// node already on or past its first choice, or whose first choice is the
// slot it lost, moves to its NextChoice. Both are hashes spread over the
// whole space, so the next slot is almost always free.
func (c *Claimant) afterLoss() choice {
	space := c.cur.space

	if c.cur.established {
		if first, err := FirstChoice(space, c.deps.Self); err == nil && first != c.cur.slot {
			return choice{space: space, slot: first}
		}
	}

	next, err := NextChoice(space, c.cur.slot, c.deps.Self)
	if err != nil { // space is always valid here
		next = (c.cur.slot + 1) % space.Size()
	}

	return choice{space: space, slot: next}
}

// lost handles a unanimous conflict naming winner. The node yields only if
// the winner, asked directly, reports that it holds the slot. A joining
// node then claims the slot afterLoss picks; an established node renumbers to
// it at most once per RenumberHold and raises an operator
// alert on a loss inside it.
// The winner is asked on every new set of answers, and again at most once
// per ClaimCheck while the unanimous conflict lasts, so a winner that was
// still in its first round, or a lost LINK_REQ, is retried within seconds
// rather than at the next refresh. An established node inside its hold
// that has already raised the alert asks no more until the hold ends.
func (c *Claimant) lost(ctx context.Context, winner MAC, now time.Time) bool {
	if c.cur.established && c.alerted && now.Before(c.holdUntil) {
		return false
	}

	if c.linkGen == c.answerGen && now.Sub(c.linkAt) < ClaimCheck {
		return false
	}

	c.linkGen, c.linkAt = c.answerGen, now

	link, err := c.deps.Sender.Link(ctx, winner)
	if err != nil || link.GetSlot() == nil ||
		Space(link.GetSlot().GetSpace()) != c.cur.space || link.GetSlot().GetNumber() != c.cur.slot {
		c.deps.Log.Warn().Str("winner", winner.String()).Uint32("slot", c.cur.slot).Err(err).
			Msg("mind: rendezvous nodes name a winner that does not confirm the slot; not yielding")

		return false
	}

	c.setHeld(false)

	next := c.afterLoss()

	if !c.cur.established {
		c.deps.Log.Info().Str("winner", winner.String()).Uint32("slot", c.cur.slot).Uint32("next", next.slot).
			Msg("mind: slot taken; trying another")
		c.setChoice(next, now)

		return true
	}

	if now.Before(c.holdUntil) {
		if !c.alerted {
			c.alerted = true
			c.deps.Log.Error().Bool("alert", true).Str("winner", winner.String()).Uint32("slot", c.cur.slot).
				Dur("hold", c.holdUntil.Sub(now)).
				Msg("mind: address lost again within the renumber hold; keeping it until the hold ends")
		}

		return false
	}

	c.deps.Log.Warn().Str("winner", winner.String()).Uint32("slot", c.cur.slot).Uint32("next", next.slot).
		Msg("mind: address conflict lost; renumbering")

	c.leaving = c.cur
	c.setChoice(next, now)

	return true
}

// jitter draws a random duration in [0, maxD] from deps.Rand; 0 without
// one.
func (c *Claimant) jitter(maxD time.Duration) time.Duration {
	if c.deps.Rand == nil || maxD <= 0 {
		return 0
	}

	var b [8]byte
	if _, err := io.ReadFull(c.deps.Rand, b[:]); err != nil {
		return 0
	}

	return time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(maxD+1)) //nolint:gosec // bounded by maxD
}
