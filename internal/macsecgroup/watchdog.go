package macsecgroup

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// WatchInterval is how often the watchdog checks running groups.
	WatchInterval = 5 * time.Second

	// stuckAfter is how long a key leader may hold fewer keyed receive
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

// WatchState is the watchdog's memory of the group; only one goroutine
// (Watch, or a test calling CheckStuck) touches it.
type WatchState struct {
	stuckSince   time.Time
	lastRestart  time.Time
	missingSince time.Time
	lastRebuild  time.Time
}

// Watch checks the running group each WatchInterval until ctx ends.
//
// hostap 2024.09.15 has a merge bug (Phase 0 T5): after a member
// rejoins following a mesh split, the key leader reports a Secured group
// but never installs a receive SA for that member, so traffic between
// the two stays down. Restarting the key leader's supplicant clears it in
// about 8 s; restarting the member does not. A rarer second failure
// leaves members unable to see each other (peers stuck as potential).
// The firmware's supplicant carries a fix for the first; Watch is the
// safety net. It detects either state (see stuck) and restarts this
// node's supplicant once it has lasted stuckAfter. Comparing keyed
// channels against live peers keeps a long split, where a departed
// peer's channel has no key, from triggering restarts.
//
// Each pass first checks that the group's VLAN and link still exist (see
// CheckLinks) and rebuilds them if not, reporting through onRebuild.
func (m *Manager) Watch(ctx context.Context, onRestart, onRebuild func(err error)) {
	ticker := time.NewTicker(WatchInterval)
	defer ticker.Stop()

	var st WatchState

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !m.CheckLinks(ctx, &st, onRebuild) {
				m.CheckStuck(ctx, &st, onRestart)
			}
		}
	}
}

// CheckStuck runs one watchdog pass. st carries memory between passes
// and is owned by the caller.
func (m *Manager) CheckStuck(ctx context.Context, st *WatchState, onRestart func(err error)) {
	rec, err := m.Store.Load()
	if err != nil || !rec.Enabled || !m.stuck(ctx, rec) {
		st.stuckSince = time.Time{}

		return
	}

	now := m.now()

	if st.stuckSince.IsZero() {
		st.stuckSince = now

		return
	}

	if now.Sub(st.stuckSince) < stuckAfter || now.Sub(st.lastRestart) < restartBackoff {
		return
	}

	err = m.restartSupplicant(ctx, rec)
	st.lastRestart, st.stuckSince = now, time.Time{}

	if onRestart != nil {
		onRestart(err)
	}
}

// CheckLinks runs one link pass: an enabled group whose VLAN or MACsec
// link is gone (deleted by netifd or by hand) has its supplicant
// crash-looping on a missing interface and never recovers alone. A link
// missing on two passes in a row is rebuilt, at most once per
// restartBackoff. It reports whether the links were missing, so the caller
// skips the MKA checks on that pass.
func (m *Manager) CheckLinks(ctx context.Context, st *WatchState, onRebuild func(err error)) bool {
	rec, err := m.Store.Load()
	if err != nil || !rec.Enabled || !m.linksMissing(rec) {
		st.missingSince = time.Time{}

		return false
	}

	now := m.now()

	if st.missingSince.IsZero() {
		st.missingSince = now

		return true
	}

	if now.Sub(st.lastRebuild) < restartBackoff {
		return true
	}

	err = m.rebuild(ctx, rec)
	st.lastRebuild, st.missingSince = now, time.Time{}

	if onRebuild != nil {
		onRebuild(err)
	}

	return true
}

func (m *Manager) linksMissing(rec Record) bool {
	return !m.Sys.LinkExists(LinkName) || !m.Sys.LinkExists(VLANName(m.Parent(), rec.Identity()))
}

// rebuild stops the group's supplicant (procd may have given up on it
// after its crash loop) and starts the group again. It takes the operation
// slot and re-checks, so an API call that changed the group wins.
func (m *Manager) rebuild(ctx context.Context, rec Record) error {
	ctx, done, err := m.begin(ctx)
	if err != nil {
		return err
	}
	defer done()

	cur, err := m.Store.Load()
	if err != nil || !cur.Enabled || !bytes.Equal(cur.CKN, rec.CKN) {
		return errors.Join(err, errNotRunning)
	}

	if !m.linksMissing(cur) {
		return nil
	}

	if err := m.Sys.RemoveSupplicantConfig(NetworkName); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("stop group supplicant: %w", err)
	}

	return m.start(ctx, cur)
}

// stuck reports whether the group shows one of the two merge failures
// seen in the MKA emulation:
//   - this node is key leader and holds fewer keyed receive channels than
//     it has live peers (it never installed a rejoined member's key);
//   - the group is Secured but peers stay potential and never become live
//     (members that cannot see each other after the merge). A settled
//     group has no potential peers; a joining one has them only briefly.
func (m *Manager) stuck(ctx context.Context, rec Record) bool {
	out, err := m.Sys.SupplicantStatus(ctx, NetworkName, VLANName(m.Parent(), rec.Identity()))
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

	show, err := m.Sys.MACsecShow(ctx, LinkName)
	if err != nil {
		return false
	}

	return ParseKeyedRXSCs(show) < kay.LivePeers
}

// restartSupplicant stops and restarts the group's supplicant only; the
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
	cur, err := m.Store.Load()
	if err != nil || !cur.Enabled || !bytes.Equal(cur.CKN, rec.CKN) {
		return errors.Join(err, errNotRunning)
	}

	if err := m.Sys.RemoveSupplicantConfig(NetworkName); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("stop group supplicant: %w", err)
	}

	vlan := VLANName(m.Parent(), cur.Identity())
	if err := m.Sys.WriteSupplicantConfig(NetworkName, vlan, RenderConfig(cur, m.priority())); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("start group supplicant: %w", err)
	}

	m.started.set(m.now())

	return nil
}

var errNotRunning = errors.New("macsecgroup: group no longer enabled")
