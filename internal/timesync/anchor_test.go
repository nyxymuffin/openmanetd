package timesync_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

const testAnchorDelay = 5 * time.Minute

// fakeNTPDStatus serves ntpd snapshots to the anchor election, on a fake clock.
type fakeNTPDStatus struct {
	mu  sync.Mutex
	st  timesync.ControlStatus
	err error
	now time.Time
}

func (f *fakeNTPDStatus) status(_ context.Context) (timesync.ControlStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.st, f.err
}

func (f *fakeNTPDStatus) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

func (f *fakeNTPDStatus) set(peers []timesync.PeerVars, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.st = timesync.ControlStatus{Peers: peers}
	f.err = err
}

func (f *fakeNTPDStatus) setSys(sys timesync.SysVars) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.st.Sys = sys
}

func (f *fakeNTPDStatus) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = f.now.Add(d)
}

// meshPeer is an authenticated, reachable broadcaster heard by node 10.41.0.5.
func meshPeer(src string, stratum int) timesync.PeerVars {
	return timesync.PeerVars{SrcAddr: src, DstAddr: "10.41.0.5", Stratum: stratum, Reach: 0xff, Authentic: true}
}

func newAnchorManager(t *testing.T, facts timesync.Facts, alwaysBroadcast bool) (*timesync.Manager, *fakeNTPDStatus, *fakeNode) {
	t.Helper()

	node := &fakeNode{facts: facts}
	ntpd := &fakeNTPDStatus{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	deps := timesync.Deps{
		Paths: testPaths(t), Facts: node.readFacts, Files: newFakeFileStore(),
		EnsureServer: node.ensure, RestartNTPD: node.restart, NTPGroupID: func() int { return testNTPGroup },
		NTPDStatus: ntpd.status, AnchorDelay: testAnchorDelay, Now: ntpd.clock,
	}

	return timesync.NewManager(zerolog.Nop(), deps, alwaysBroadcast, 0), ntpd, node
}

func reconcileBroadcasts(t *testing.T, m *timesync.Manager) bool {
	t.Helper()

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)

	return params.Broadcasts()
}

// becomeAnchor runs a lonely client past its start delay.
func becomeAnchor(t *testing.T, m *timesync.Manager, ntpd *fakeNTPDStatus) {
	t.Helper()

	require.False(t, reconcileBroadcasts(t, m), "first config: ntpd restarts")
	require.False(t, reconcileBroadcasts(t, m), "listening starts after the restart")
	ntpd.advance(testAnchorDelay)
	require.True(t, reconcileBroadcasts(t, m), "anchor after hearing nothing for the delay")
}

func TestAnchorElection_lonelyClientBecomesAnchor(t *testing.T) {
	m, ntpd, node := newAnchorManager(t, clientFacts(t), false)

	assert.False(t, reconcileBroadcasts(t, m))
	ntpd.advance(time.Hour)
	assert.False(t, reconcileBroadcasts(t, m), "the restart for the first config restarted the listening period")
	ntpd.advance(testAnchorDelay - time.Second)
	assert.False(t, reconcileBroadcasts(t, m), "one second short of the delay")
	ntpd.advance(time.Second)
	assert.True(t, reconcileBroadcasts(t, m))
	assert.Equal(t, 2, node.restartCount(), "first config, then the anchor config")

	ntpd.advance(time.Hour)
	assert.True(t, reconcileBroadcasts(t, m), "stays the anchor while nothing better is heard")
	assert.Equal(t, 2, node.restartCount())
}

func TestAnchorElection_heardSourcePreventsElection(t *testing.T) {
	tests := []struct {
		name string
		peer timesync.PeerVars
		want bool
	}{
		{name: "GPS-derived broadcast", peer: meshPeer("10.41.0.1", 1)},
		{name: "GPS-derived broadcast with partial reach", peer: timesync.PeerVars{SrcAddr: "10.41.0.1", DstAddr: "10.41.0.5", Stratum: 1, Reach: 1, Authentic: true}},
		{name: "existing anchor, higher address", peer: meshPeer("10.41.0.9", 8)},
		{name: "pinned anchor", peer: meshPeer("10.41.0.9", 7)},
		{name: "unauthenticated broadcast is ignored", peer: timesync.PeerVars{SrcAddr: "10.41.0.1", Stratum: 1, Reach: 0xff}, want: true},
		{name: "unreachable broadcaster is ignored", peer: timesync.PeerVars{SrcAddr: "10.41.0.1", Stratum: 1, Authentic: true}, want: true},
		{name: "orphan stratum broadcaster is not an anchor", peer: meshPeer("10.41.0.1", 10), want: true},
		{name: "local refclock is not a mesh source", peer: timesync.PeerVars{SrcAddr: "127.127.28.0", Stratum: 0, Reach: 0xff, Authentic: true}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, ntpd, _ := newAnchorManager(t, clientFacts(t), false)
			ntpd.set([]timesync.PeerVars{tc.peer}, nil)

			reconcileBroadcasts(t, m)
			reconcileBroadcasts(t, m)
			ntpd.advance(2 * testAnchorDelay)
			assert.Equal(t, tc.want, reconcileBroadcasts(t, m))
		})
	}
}

func TestAnchorElection_anchorStandsDown(t *testing.T) {
	tests := []struct {
		name     string
		peer     timesync.PeerVars
		wantKeep bool
	}{
		{name: "GPS node heard steadily", peer: meshPeer("10.41.0.9", 1)},
		{
			name:     "GPS node heard once (fix flapping) keeps the anchor",
			peer:     timesync.PeerVars{SrcAddr: "10.41.0.9", DstAddr: "10.41.0.5", Stratum: 1, Reach: 0x01, Authentic: true},
			wantKeep: true,
		},
		{name: "pinned anchor, even with a higher address", peer: meshPeer("10.41.0.9", 7)},
		{name: "anchor with a lower address", peer: meshPeer("10.41.0.2", 8)},
		{name: "anchor with an unknown local address", peer: timesync.PeerVars{SrcAddr: "10.41.0.9", Stratum: 8, Reach: 1, Authentic: true}},
		{name: "anchor with a higher address yields to us", peer: meshPeer("10.41.0.9", 8), wantKeep: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, ntpd, _ := newAnchorManager(t, clientFacts(t), false)
			becomeAnchor(t, m, ntpd)

			ntpd.set([]timesync.PeerVars{tc.peer}, nil)
			assert.Equal(t, tc.wantKeep, reconcileBroadcasts(t, m))
		})
	}
}

// After standing down, a node waits the full delay again once the better
// source goes quiet.
func TestAnchorElection_reElectsAfterSourceGoesQuiet(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, clientFacts(t), false)
	becomeAnchor(t, m, ntpd)

	ntpd.set([]timesync.PeerVars{meshPeer("10.41.0.1", 1)}, nil)
	require.False(t, reconcileBroadcasts(t, m))

	ntpd.set(nil, nil)
	assert.False(t, reconcileBroadcasts(t, m), "the delay starts again")
	ntpd.advance(testAnchorDelay)
	assert.True(t, reconcileBroadcasts(t, m))
}

func TestAnchorElection_ntpdSilenceKeepsDecision(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, clientFacts(t), false)
	becomeAnchor(t, m, ntpd)

	ntpd.set(nil, errors.New("ntpd restarting"))
	assert.True(t, reconcileBroadcasts(t, m))
}

// A lonely node whose ntpd stops answering listens for the full delay again
// once ntpd is back: a fresh ntpd's empty peer list says nothing.
func TestAnchorElection_ntpdSilenceRestartsListening(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, clientFacts(t), false)
	reconcileBroadcasts(t, m)
	reconcileBroadcasts(t, m)

	ntpd.advance(testAnchorDelay - time.Second)
	ntpd.set(nil, errors.New("ntpd down"))
	require.False(t, reconcileBroadcasts(t, m))

	ntpd.set(nil, nil)
	ntpd.advance(time.Second)
	assert.False(t, reconcileBroadcasts(t, m), "listening starts again")
	ntpd.advance(testAnchorDelay)
	assert.True(t, reconcileBroadcasts(t, m))
}

func TestAnchorElection_gpsNodeNeverAnchors(t *testing.T) {
	f := clientFacts(t)
	f.GPS = true
	m, ntpd, node := newAnchorManager(t, f, false)

	reconcileBroadcasts(t, m)
	ntpd.advance(2 * testAnchorDelay)

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.False(t, params.Anchor, "a GPS node broadcasts as itself, not as an anchor")
	assert.Equal(t, 1, node.restartCount())
}

func TestAnchorElection_gpsLossStartsFresh(t *testing.T) {
	f := clientFacts(t)
	f.GPS = true
	m, ntpd, node := newAnchorManager(t, f, false)

	reconcileBroadcasts(t, m)
	ntpd.advance(2 * testAnchorDelay)
	reconcileBroadcasts(t, m)

	node.setFacts(clientFacts(t))
	assert.False(t, reconcileBroadcasts(t, m), "GPS loss: ntpd restarts as a client")
	assert.False(t, reconcileBroadcasts(t, m), "listening starts after the restart")
	ntpd.advance(testAnchorDelay)
	assert.True(t, reconcileBroadcasts(t, m))
}

func TestAnchorElection_alwaysBroadcastNeverStandsDown(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, clientFacts(t), true)
	ntpd.set([]timesync.PeerVars{meshPeer("10.41.0.1", 1)}, nil)

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.True(t, params.Broadcasts())
	assert.False(t, params.Anchor, "pinned, not elected")
}

func TestAnchorElection_stateReportsAnchor(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, clientFacts(t), false)
	becomeAnchor(t, m, ntpd)

	runManager(t, m)

	require.Eventually(t, func() bool { return !m.State().Applied.IsZero() }, 5*time.Second, time.Millisecond)
	assert.True(t, m.State().Anchor)
	assert.True(t, m.State().Broadcasts)
}

func TestAnchorElection_offWithoutNTPDStatus(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, _ := newTestManager(t, node, files, testNTPGroup, false)

	for range 3 {
		assert.False(t, reconcileBroadcasts(t, m))
	}
}
