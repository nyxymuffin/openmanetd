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
	// same moment. It is several broadcast intervals wide, so the first
	// anchor is usually heard before most other nodes' delays run out.
	anchorJitter = 5 * time.Minute
	// anchorOrphanWait is ntpd's orphanwait on an anchor: how long after a
	// restart ntpd waits before it runs on its own clock and broadcasts. The
	// default is 300 s; the election already waited longer than that.
	anchorOrphanWait = 15
	// fullReach is ntpd's reach register after eight answered polls.
	fullReach = 0xff
)

// anchorElection decides whether a client without GPS acts as the mesh time
// anchor. Plain broadcast clients never send, so ntpd's orphan mode cannot
// make them agree; one broadcasting node can (see anchorStratum). A node
// that hears neither GPS-derived time nor an anchor for its start delay
// becomes the anchor. An anchor stands down when it hears a better source:
// GPS-derived time steadily (a full reach register, so a flapping fix does
// not restart it each time), a pinned anchor (alwaysBroadcast, at
// pinnedStratum), or another elected anchor with a lower address. That
// leaves one anchor per mesh, the same airtime as one GPS node.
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
	// A node on real time of its own (a gateway following internet time) is
	// not lonely either; once its uplink fails it drops to orphan stratum.
	heard = heard || onRealTime(st.Sys)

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

// restartLonely starts the listening period again: after ntpd was silent
// or restarted, its empty association list says nothing about the mesh.
func (e *anchorElection) restartLonely() {
	e.lonelySince = time.Time{}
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

		switch {
		case p.Stratum < pinnedStratum:
			better = better || p.Reach == fullReach
		case p.Stratum == pinnedStratum:
			better = true
		case lowerAddr(p.SrcAddr, p.DstAddr):
			better = true
		}
	}

	return heard, better
}

// onRealTime reports whether ntpd is synchronized to a real time source
// rather than running in orphan mode.
func onRealTime(sys SysVars) bool {
	return sys.Synced() && sys.Stratum > 0 && sys.Stratum < pinnedStratum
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
