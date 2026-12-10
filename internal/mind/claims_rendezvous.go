package mind

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
)

// ClaimantExpiry is how long a rendezvous node keeps a claimant that has
// stopped claiming: two refreshes and a minute (2 x 600 s + 60 s).
const ClaimantExpiry = 2*ClaimRefresh + 60*time.Second

// maxReplacedBoots bounds the boot IDs a rendezvous node remembers as
// replaced per claimant. A node reboots rarely; four covers a boot loop
// within ClaimantExpiry well enough, and the oldest is forgotten first.
const maxReplacedBoots = 4

var (
	// ErrClaimNotOriginator is returned for a claim whose source MAC is not
	// in the rendezvous node's originator table.
	ErrClaimNotOriginator = errors.New("mind: claimant is not an originator")
	// ErrClaimAddress is returned for a claim whose address is not the one
	// its slot maps to.
	ErrClaimAddress = errors.New("mind: claim address does not match its slot")
	// ErrClaimStale is returned for a claim older than one already seen
	// from the same MAC: a lower counter from the same boot, or a boot ID
	// seen replaced within ClaimantExpiry.
	ErrClaimStale = errors.New("mind: stale claim")
)

// NoticeFunc sends a CLAIM_NOTICE to dst. The rendezvous store calls it
// without holding its lock, on the goroutine that recorded the claim.
type NoticeFunc func(dst MAC, n *mindv1.ClaimNotice)

type slotKey struct {
	space Space
	slot  uint32
}

// claimRecord is one claimant of a slot at a rendezvous node.
type claimRecord struct {
	seen        time.Time
	established bool
	// answeredOK is set while the last answer this node gave the claimant
	// was OK; a claimant that loses the slot after that gets a notice.
	answeredOK bool
}

// freshness is the newest (boot ID, counter) seen in a claim from one MAC,
// and the boot IDs seen replaced.
type freshness struct {
	last     time.Time
	replaced []replacedBoot
	counter  uint64
	boot     BootID
}

type replacedBoot struct {
	at   time.Time
	boot BootID
}

// ClaimStore is the rendezvous role (spec section 3, Claims): it records
// every claimant of a slot, answers CLAIM_ACK OK to the winner and
// CONFLICT naming the winner to the rest, and sends CLAIM_NOTICE to a
// claimant it answered OK when a newer claim takes the slot from it. An
// established claimant beats a joining one; between two of the same kind
// the lower bat0 MAC wins.
//
// It is safe for concurrent use: the responder's workers record remote
// claims while the claimant records its own.
type ClaimStore struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	subnet Subnet
	now    func() time.Time
	notify NoticeFunc
	self   MAC

	dropped atomic.Uint64

	mu          sync.Mutex // protects the fields below
	originators map[MAC]struct{}
	slots       map[slotKey]map[MAC]*claimRecord
	holds       map[MAC]slotKey
	fresh       map[MAC]*freshness
}

// NewClaimStore builds an empty rendezvous store. now is the local
// monotonic clock; notify may be nil, which sends no notices.
func NewClaimStore(self MAC, subnet Subnet, now func() time.Time, notify NoticeFunc) *ClaimStore {
	if now == nil {
		now = time.Now
	}

	return &ClaimStore{
		self:        self,
		subnet:      subnet,
		now:         now,
		notify:      notify,
		originators: make(map[MAC]struct{}),
		slots:       make(map[slotKey]map[MAC]*claimRecord),
		holds:       make(map[MAC]slotKey),
		fresh:       make(map[MAC]*freshness),
	}
}

// SetOriginators replaces the originator table a claim's source must be
// in. The claimant refreshes it on every claim check from batctl oj, so a
// claim never waits on batctl.
func (s *ClaimStore) SetOriginators(origs []MAC) {
	set := make(map[MAC]struct{}, len(origs))
	for _, o := range origs {
		set[o] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.originators = set
}

// Dropped counts claims dropped without an answer: not from an
// originator, for the wrong address, or stale.
func (s *ClaimStore) Dropped() uint64 { return s.dropped.Load() }

// Claimants returns the MACs recorded for a slot, winner first.
func (s *ClaimStore) Claimants(space Space, slot uint32) []MAC {
	s.mu.Lock()
	defer s.mu.Unlock()

	recs := s.slots[slotKey{space: space, slot: slot}]
	out := make([]MAC, 0, len(recs))

	for m := range recs {
		out = append(out, m)
	}

	slices.SortFunc(out, func(a, b MAC) int {
		switch {
		case beats(a, recs[a], b, recs[b]):
			return -1
		case beats(b, recs[b], a, recs[a]):
			return 1
		default:
			return 0
		}
	})

	return out
}

// Handle answers CLAIM. It is a HandlerFunc; a dropped claim gets no
// answer.
func (s *ClaimStore) Handle(_ context.Context, req Request) (Reply, error) {
	c, ok := req.Body.(*mindv1.Claim)
	if !ok {
		return Reply{}, ErrBodyType
	}

	ack, err := s.Record(req.Header.Src, req.Header.Boot, c)
	if err != nil {
		return Reply{}, err
	}

	return Reply{Type: TypeClaimAck, Body: ack}, nil
}

// Record records a claim from src, sent in a frame carrying boot, and
// returns the answer. The claim's MAC is the frame's source MAC: the Claim
// body carries none, so the spec's "claim MAC must equal the header
// source" holds by construction. src must be in the originator table,
// except for this node's own claim, which its claimant records locally
// when it is in its own rendezvous pair. A MAC holds one slot: a claim for
// a new slot replaces its old one.
//
// It returns ErrClaimNotOriginator, ErrClaimAddress or ErrClaimStale, and
// no answer, for a claim it drops.
func (s *ClaimStore) Record(src MAC, boot BootID, c *mindv1.Claim) (*mindv1.ClaimAck, error) {
	ack, notices, err := s.record(src, boot, c)
	if err != nil {
		s.dropped.Add(1)

		return nil, err
	}

	// Only src's record changed, so a claimant that lost the slot lost it
	// to src.
	if s.notify != nil {
		for _, n := range notices {
			s.notify(n, &mindv1.ClaimNotice{Space: c.GetSpace(), Slot: c.GetSlot(), WinnerMac: slices.Clone(src[:])})
		}
	}

	return ack, nil
}

func (s *ClaimStore) record(src MAC, boot BootID, c *mindv1.Claim) (*mindv1.ClaimAck, []MAC, error) {
	key := slotKey{space: Space(c.GetSpace()), slot: c.GetSlot()}

	want, err := s.subnet.Address(key.space, key.slot)
	if err != nil {
		return nil, nil, err
	}

	if got, ok := netip.AddrFromSlice(c.GetIpv4()); !ok || got.Unmap() != want {
		return nil, nil, ErrClaimAddress
	}

	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.originators[src]; !ok && src != s.self {
		return nil, nil, ErrClaimNotOriginator
	}

	if !s.fresher(src, boot, c.GetCounter(), now) {
		return nil, nil, ErrClaimStale
	}

	if old, ok := s.holds[src]; ok && old != key {
		s.remove(src, old)
	}

	if recs := s.slots[key]; recs != nil {
		s.expire(key, recs, now) // drops the slot's map when it empties
	}

	recs := s.slots[key]
	if recs == nil {
		recs = make(map[MAC]*claimRecord)
		s.slots[key] = recs
	}

	prev := winnerOf(recs)

	rec := recs[src]
	if rec == nil {
		rec = &claimRecord{}
		recs[src] = rec
	}

	rec.seen, rec.established = now, c.GetEstablished()
	s.holds[src] = key

	winner := winnerOf(recs)
	ack := &mindv1.ClaimAck{Space: c.GetSpace(), Slot: c.GetSlot()}

	if winner == src {
		ack.Status = mindv1.ClaimStatus_CLAIM_STATUS_OK
		rec.answeredOK = true
	} else {
		ack.Status = mindv1.ClaimStatus_CLAIM_STATUS_CONFLICT
		ack.WinnerMac = slices.Clone(winner[:])
		rec.answeredOK = false
	}

	var notices []MAC

	if prev != winner && prev != src {
		if p := recs[prev]; p != nil && p.answeredOK {
			p.answeredOK = false

			notices = append(notices, prev)
		}
	}

	return ack, notices, nil
}

// fresher reports whether a claim from src with (boot, counter) is at
// least as new as the newest seen, recording it if so. The caller holds
// mu. A lower counter from the same boot is stale (a delayed or duplicated
// claim), as is a boot ID already seen replaced within ClaimantExpiry. An
// equal counter is accepted: it is the same claim's retry.
func (s *ClaimStore) fresher(src MAC, boot BootID, counter uint64, now time.Time) bool {
	f := s.fresh[src]
	if f == nil {
		s.fresh[src] = &freshness{boot: boot, counter: counter, last: now}

		return true
	}

	f.replaced = slices.DeleteFunc(f.replaced, func(r replacedBoot) bool { return now.Sub(r.at) >= ClaimantExpiry })

	switch {
	case f.boot == boot:
		if counter < f.counter {
			return false
		}
	case slices.ContainsFunc(f.replaced, func(r replacedBoot) bool { return r.boot == boot }):
		return false
	default:
		if len(f.replaced) == maxReplacedBoots {
			f.replaced = f.replaced[1:]
		}

		f.replaced = append(f.replaced, replacedBoot{boot: f.boot, at: now})
		f.boot = boot
	}

	f.counter, f.last = counter, now

	return true
}

// Prune forgets claimants that have not claimed for ClaimantExpiry, and
// freshness records idle that long with no boot still remembered as
// replaced. The claimant calls it on every claim check, which bounds the
// store by the originators seen within ClaimantExpiry.
func (s *ClaimStore) Prune() {
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	for key, recs := range s.slots {
		s.expire(key, recs, now)
	}

	for m, f := range s.fresh {
		f.replaced = slices.DeleteFunc(f.replaced, func(r replacedBoot) bool { return now.Sub(r.at) >= ClaimantExpiry })
		if now.Sub(f.last) >= ClaimantExpiry && len(f.replaced) == 0 {
			delete(s.fresh, m)
		}
	}
}

// expire drops a slot's claimants that are ClaimantExpiry old. The caller
// holds mu.
func (s *ClaimStore) expire(key slotKey, recs map[MAC]*claimRecord, now time.Time) {
	for m, r := range recs {
		if now.Sub(r.seen) >= ClaimantExpiry {
			delete(recs, m)
			delete(s.holds, m)
		}
	}

	if len(recs) == 0 {
		delete(s.slots, key)
	}
}

// remove drops m's claim on key. The caller holds mu.
func (s *ClaimStore) remove(m MAC, key slotKey) {
	recs := s.slots[key]
	delete(recs, m)

	if len(recs) == 0 {
		delete(s.slots, key)
	}

	delete(s.holds, m)
}

// winnerOf returns the slot's winning claimant; the zero MAC for none.
func winnerOf(recs map[MAC]*claimRecord) MAC {
	var (
		best  MAC
		found bool
	)

	for m, r := range recs {
		if !found || beats(m, r, best, recs[best]) {
			best, found = m, true
		}
	}

	return best
}

// beats reports whether claimant a wins the slot over b: established beats
// joining, then the lower bat0 MAC.
func beats(a MAC, ra *claimRecord, b MAC, rb *claimRecord) bool {
	if ra.established != rb.established {
		return ra.established
	}

	return bytes.Compare(a[:], b[:]) < 0
}
