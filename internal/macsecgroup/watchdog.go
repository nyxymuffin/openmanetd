package macsecgroup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// WatchInterval is how often the watchdog checks running groups.
	WatchInterval = 5 * time.Second

	// stuckAfter is how long a key server may hold fewer keyed receive
	// channels than live peers before its supplicant is restarted. MKA
	// distributes and installs a new SAK within a few hello times (2 s),
	// so 20 s is well past a normal key change.
	stuckAfter = 20 * time.Second

	// restartBackoff spaces restarts of one group. Emulation sometimes needed a
	// second restart; a restart settles in about 8 s, so 30 s (on top of the
	// 20 s stuck window) still rules out restart loops.
	restartBackoff = 30 * time.Second
)

// ParseKeyedRXSCs counts the receive secure channels in `ip macsec show`
// output that have at least one receive SA in state on.
func ParseKeyedRXSCs(out string) int {
	keyed := 0
	inSC, scKeyed := false, false

	flush := func() {
		if inSC && scKeyed {
			keyed++
		}

		inSC, scKeyed = false, false
	}

	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())

		switch {
		case strings.HasPrefix(line, "RXSC:"):
			flush()

			inSC = true
		case strings.HasPrefix(line, "TXSC:"), strings.HasPrefix(line, "offload:"):
			flush()
		case inSC && strings.Contains(line, "PN ") && strings.Contains(line, "state on"):
			scKeyed = true
		}
	}

	flush()

	return keyed
}

// WatchState is the watchdog's memory of one group; only one goroutine
// (Watch, or a test calling CheckStuck) touches it.
type WatchState struct {
	stuckSince  time.Time
	lastRestart time.Time
}

// Watch checks every running group each WatchInterval until ctx ends.
//
// hostap 2024.09.15 has a merge bug (Phase 0 T5): after a member
// rejoins following a mesh split, the key server reports a Secured group
// but never installs a receive SA for that member, so traffic between
// the two stays down. Restarting the key server's supplicant clears it in
// about 8 s; restarting the member does not. A rarer second failure
// leaves members unable to see each other (peers stuck as potential).
// Watch detects either state (see stuck) and restarts this node's
// supplicant once it has lasted stuckAfter. Comparing keyed channels
// against live peers keeps a long split, where a departed peer's channel
// has no key, from triggering restarts.
func (m *Manager) Watch(ctx context.Context, onRestart func(n int, err error)) {
	ticker := time.NewTicker(WatchInterval)
	defer ticker.Stop()

	states := make(map[int]*WatchState, MaxGroup)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.CheckStuck(ctx, states, onRestart)
		}
	}
}

// CheckStuck runs one watchdog pass. states carries memory between
// passes and is owned by the caller.
func (m *Manager) CheckStuck(ctx context.Context, states map[int]*WatchState, onRestart func(n int, err error)) {
	recs, err := m.Store.List()
	if err != nil {
		return
	}

	now := m.now()

	for _, rec := range recs {
		n := rec.GroupNumber

		st := states[n]
		if st == nil {
			st = &WatchState{}
			states[n] = st
		}

		if !rec.Enabled || !m.stuck(ctx, n) {
			st.stuckSince = time.Time{}

			continue
		}

		if st.stuckSince.IsZero() {
			st.stuckSince = now

			continue
		}

		if now.Sub(st.stuckSince) < stuckAfter || now.Sub(st.lastRestart) < restartBackoff {
			continue
		}

		err := m.restartSupplicant(ctx, rec)
		st.lastRestart, st.stuckSince = now, time.Time{}

		if onRestart != nil {
			onRestart(n, err)
		}
	}
}

// stuck reports whether group n shows one of the two merge failures seen
// in the MKA emulation:
//   - this node is key server and holds fewer keyed receive channels than
//     it has live peers (it never installed a rejoined member's key);
//   - the group is Secured but peers stay potential and never become live
//     (members that cannot see each other after the merge). A settled
//     group has no potential peers; a joining one has them only briefly.
func (m *Manager) stuck(ctx context.Context, n int) bool {
	out, err := m.Sys.SupplicantStatus(ctx, n, VLANName(m.Parent(), n))
	if err != nil {
		return false
	}

	kay := ParseStatus(out)
	if !kay.Secured {
		return false
	}

	if kay.PotentialPeers > 0 {
		return true
	}

	if !kay.IsKeyServer || kay.LivePeers == 0 {
		return false
	}

	show, err := m.Sys.MACsecShow(ctx, LinkName(n))
	if err != nil {
		return false
	}

	return ParseKeyedRXSCs(show) < kay.LivePeers
}

// restartSupplicant stops and restarts group n's supplicant only; the
// VLAN, link, bridge and address stay. It takes the operation slot so it
// never interleaves with an API call.
func (m *Manager) restartSupplicant(ctx context.Context, rec Record) error {
	ctx, done, err := m.begin(ctx)
	if err != nil {
		return err
	}
	defer done()

	// Re-read: an API call may have disabled or replaced the group
	// between the check and now.
	cur, err := m.Store.Get(rec.GroupNumber)
	if err != nil || !cur.Enabled {
		return errors.Join(err, errNotRunning)
	}

	n := cur.GroupNumber
	if err := m.Sys.RemoveSupplicantConfig(n); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("stop supplicant for group %d: %w", n, err)
	}

	if err := m.Sys.WriteSupplicantConfig(n, VLANName(m.Parent(), n), RenderConfig(cur, m.priority())); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("start supplicant for group %d: %w", n, err)
	}

	m.started.set(n, m.now())

	return nil
}

var errNotRunning = errors.New("macsecgroup: group no longer enabled")
