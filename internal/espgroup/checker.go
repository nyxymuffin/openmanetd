package espgroup

import (
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	// FreshnessWindow is how far a frame's timestamp may be from the
	// receiver's clock. Freshness rests on the mesh's synchronized clocks.
	FreshnessWindow = 30 * time.Second
	// AnswerGap is the least time between two answers to one requester for
	// one destination.
	AnswerGap = 500 * time.Millisecond
)

// Errors returned by the Checker.
var (
	ErrWrongKind      = errors.New("espgroup: wrong frame kind")
	ErrSourceMismatch = errors.New("espgroup: frame source is not the sending address")
	ErrOwnFrame       = errors.New("espgroup: frame from this node")
	ErrNotForUs       = errors.New("espgroup: announce is not for this node")
	ErrStale          = errors.New("espgroup: frame timestamp is outside the freshness window")
	ErrOldTimestamp   = errors.New("espgroup: announce is not newer than the last one")
	ErrSPICollision   = errors.New("espgroup: SPI is in use by another sender")
	ErrTableFull      = errors.New("espgroup: too many SAs tracked")
	ErrRateLimited    = errors.New("espgroup: request rate limited")
	ErrReservedSPI    = errors.New("espgroup: SPI is in the reserved range")
)

// Verdict is what an accepted announce asks the caller to do.
type Verdict uint8

// Verdicts.
const (
	// Install a new inbound SA.
	Install Verdict = iota + 1
	// Refresh: the SA is already installed; nothing to change.
	Refresh
	// Replace the inbound SA under Accepted.OldSPI with the announced one.
	Replace
)

// Accepted is the outcome of an announce the Checker let through.
type Accepted struct {
	Verdict Verdict
	// OldSPI is the SA being replaced (Replace only).
	OldSPI uint32
}

// flow is one inbound SA slot: a sender, a destination, and whether it is
// the gateway tunnel (a node may hold both with its gateway).
type flow struct {
	src, dst netip.Addr
	tunnel   bool
}

type spiKey struct {
	dst netip.Addr
	spi uint32
}

type inbound struct {
	timeMs uint64
	spi    uint32
	nonce  Nonce
}

// Checker applies the receive-side rules to decoded frames: source,
// destination, freshness, ordering and SPI collisions for announces, and
// source and freshness for requests, plus the answer rate. Its tables are
// bounded by maxFlows. Entries never expire on their own: the caller ages
// out inbound SAs with Forget. A Checker is safe for concurrent use.
type Checker struct { //nolint:govet // fieldalignment: mu must sit directly above the fields it guards (.claude/rules/concurrency.md); the pointer-scan-optimal layout would separate them.
	local    netip.Addr
	maxFlows int

	mu       sync.Mutex // protects the fields below
	rx       map[flow]inbound
	owner    map[spiKey]netip.Addr
	answered map[flow]time.Time
}

// NewChecker returns a Checker for the node at local that tracks at most
// maxFlows inbound SAs and as many pending answers.
func NewChecker(local netip.Addr, maxFlows int) *Checker {
	return &Checker{
		local:    local,
		maxFlows: maxFlows,
		rx:       make(map[flow]inbound),
		owner:    make(map[spiKey]netip.Addr),
		answered: make(map[flow]time.Time),
	}
}

// Announce checks an announce received from the address from at time now.
// On success the Checker records the SA as current for (Src, Dst); if the
// caller then fails to install it, it calls Forget.
func (c *Checker) Announce(m Message, from netip.Addr, now time.Time) (Accepted, error) {
	if m.Kind != KindAnnounce && m.Kind != KindAnnounceTunnel {
		return Accepted{}, ErrWrongKind
	}

	tunnel := m.Kind == KindAnnounceTunnel

	if m.Src != from {
		return Accepted{}, ErrSourceMismatch
	}

	if m.Src == c.local {
		return Accepted{}, ErrOwnFrame
	}

	if m.SPI < minSPI {
		return Accepted{}, ErrReservedSPI
	}

	if m.Dst != c.local && (tunnel || !m.Dst.IsMulticast()) {
		return Accepted{}, ErrNotForUs
	}

	if !fresh(m.TimeMs, now) {
		return Accepted{}, ErrStale
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	f := flow{src: m.Src, dst: m.Dst, tunnel: tunnel}
	known, have := c.rx[f]

	if have && m.TimeMs <= known.timeMs {
		return Accepted{}, ErrOldTimestamp
	}

	next := inbound{timeMs: m.TimeMs, spi: m.SPI, nonce: m.Nonce}

	if have && known.spi == m.SPI {
		c.rx[f] = next

		if known.nonce == m.Nonce {
			return Accepted{Verdict: Refresh}, nil
		}

		// Same SPI, new key (the sender restarted and drew its SPI again).
		return Accepted{Verdict: Replace, OldSPI: known.spi}, nil
	}

	k := spiKey{dst: m.Dst, spi: m.SPI}
	if owner, taken := c.owner[k]; taken && owner != m.Src {
		return Accepted{}, ErrSPICollision
	}

	if !have && len(c.rx) >= c.maxFlows {
		return Accepted{}, ErrTableFull
	}

	c.rx[f] = next
	c.owner[k] = m.Src

	if !have {
		return Accepted{Verdict: Install}, nil
	}

	delete(c.owner, spiKey{dst: m.Dst, spi: known.spi})

	return Accepted{Verdict: Replace, OldSPI: known.spi}, nil
}

// Forget drops the inbound SA recorded for (src, dst), after a failed
// install or when the SA is aged out, and returns its SPI so the caller can
// remove it from the kernel.
func (c *Checker) Forget(src, dst netip.Addr) (uint32, bool) {
	return c.forget(flow{src: src, dst: dst})
}

func (c *Checker) forget(f flow) (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	known, have := c.rx[f]
	if have {
		delete(c.owner, spiKey{dst: f.dst, spi: known.spi})
		delete(c.rx, f)
	}

	return known.spi, have
}

// ForgetSPI is Forget for an SA removed for idleness: it drops the record
// only while it still names spi, so an SA the same sender announced since
// stays recorded. It reports whether it dropped one.
func (c *Checker) ForgetSPI(src, dst netip.Addr, spi uint32) bool {
	return c.forgetSPI(flow{src: src, dst: dst}, spi)
}

func (c *Checker) forgetSPI(f flow, spi uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	known, have := c.rx[f]
	if !have || known.spi != spi {
		return false
	}

	delete(c.owner, spiKey{dst: f.dst, spi: spi})
	delete(c.rx, f)

	return true
}

// Inbound returns the SPI of the inbound SA recorded for (src, dst).
func (c *Checker) Inbound(src, dst netip.Addr) (uint32, bool) {
	return c.lookup(flow{src: src, dst: dst})
}

func (c *Checker) lookup(f flow) (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	known, have := c.rx[f]

	return known.spi, have
}

// Request checks a request received from the address from at time now. On
// success the caller checks that m.SPI is its current outbound SPI for
// m.Dst, then calls AllowAnswer before answering.
func (c *Checker) Request(m Message, from netip.Addr, now time.Time) error {
	if m.Kind != KindRequest {
		return ErrWrongKind
	}

	if m.Src != from {
		return ErrSourceMismatch
	}

	if m.Src == c.local {
		return ErrOwnFrame
	}

	if !fresh(m.TimeMs, now) {
		return ErrStale
	}

	return nil
}

// AllowAnswer applies AnswerGap per requester and destination and records
// the answer. Call it only for requests that name one of the caller's
// outbound SAs, so made-up destinations cannot fill the table.
func (c *Checker) AllowAnswer(requester, dst netip.Addr, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	f := flow{src: requester, dst: dst}
	if at, have := c.answered[f]; have && now.Sub(at) < AnswerGap {
		return ErrRateLimited
	}

	if len(c.answered) >= c.maxFlows {
		for k, at := range c.answered {
			if now.Sub(at) >= AnswerGap {
				delete(c.answered, k)
			}
		}

		if len(c.answered) >= c.maxFlows {
			return ErrRateLimited
		}
	}

	c.answered[f] = now

	return nil
}

// UnixMs returns t as the Unix milliseconds frames carry.
func UnixMs(t time.Time) uint64 {
	ms := t.UnixMilli()
	if ms < 0 {
		return 0
	}

	return uint64(ms)
}

func fresh(timeMs uint64, now time.Time) bool {
	if timeMs > math.MaxInt64 {
		return false
	}

	diff := now.UnixMilli() - int64(timeMs) // no overflow: both are within [0, MaxInt64]
	if diff < 0 {
		diff = -diff
	}

	return diff <= FreshnessWindow.Milliseconds()
}
