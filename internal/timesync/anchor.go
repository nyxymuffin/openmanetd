package timesync

import (
	"bytes"
	"net"
	"time"
)

const (
	// anchorStartDelay is how long a client must hear no GPS-derived or
	// anchor broadcast before it offers itself as the anchor. It covers a
	// GPS node's cold start (about five minutes without a drift file).
	anchorStartDelay = 5 * time.Minute
	// anchorJitter spreads the start of nodes that lost their source at the
	// same moment, so one usually starts before the others hear nothing.
	anchorJitter = 3 * time.Minute
)

// anchorElection decides whether a client without GPS acts as the mesh time
// anchor. Plain broadcast clients never send, so ntpd's orphan mode cannot
// make them agree; one broadcasting node can (see anchorStratum). A node
// that hears neither GPS-derived time nor an anchor for its start delay
// becomes the anchor. An anchor stands down when it hears a better source:
// GPS-derived time (below the anchor stratum) or another anchor with a lower
// address. That leaves one anchor per mesh, the same airtime as one GPS node.
//
// The zero value is a node that is not the anchor; callers serialize access.
type anchorElection struct {
	lonelySince time.Time
	delay       time.Duration
	active      bool
}

// update feeds one ntpd snapshot taken at now and returns whether the node
// should broadcast as the anchor.
func (e *anchorElection) update(st ControlStatus, now time.Time) bool {
	heard, better := hearSources(st)

	if e.active {
		if better {
			e.active = false
			e.lonelySince = time.Time{}
		}

		return e.active
	}

	if heard {
		e.lonelySince = time.Time{}

		return false
	}

	if e.lonelySince.IsZero() {
		e.lonelySince = now
	}

	if now.Sub(e.lonelySince) >= e.delay {
		e.active = true
	}

	return e.active
}

// reset is for a node that has GPS, where the election does not apply.
func (e *anchorElection) reset() {
	e.active = false
	e.lonelySince = time.Time{}
}

// hearSources reports whether ntpd hears an authenticated mesh source at or
// below the anchor stratum, and whether one of them outranks this node as an
// anchor.
func hearSources(st ControlStatus) (heard, better bool) {
	for _, p := range st.Peers {
		if isRefclock(p.SrcAddr) || !p.Authentic || p.Reach == 0 || p.Stratum > anchorStratum {
			continue
		}

		heard = true

		if p.Stratum < anchorStratum || lowerAddr(p.SrcAddr, p.DstAddr) {
			better = true
		}
	}

	return heard, better
}

// lowerAddr reports whether src sorts below dst. An unknown local address
// counts as lower, so a node that cannot compare stands down rather than
// leave two anchors.
func lowerAddr(src, dst string) bool {
	s, d := net.ParseIP(src), net.ParseIP(dst)
	if s == nil || d == nil {
		return d == nil
	}

	return bytes.Compare(s.To16(), d.To16()) < 0
}
