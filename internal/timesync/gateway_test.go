package timesync_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

const testResumeDelay = 3 * time.Minute

func testUpstream() []string { return []string{"0.pool.example.org", "192.0.2.10"} }

func gatewayFacts(t *testing.T) timesync.Facts {
	t.Helper()

	f := clientFacts(t)
	f.Gateway = true
	f.Upstream = testUpstream()

	return f
}

// gpsPeer is a GPS node's authenticated stratum-1 broadcast with the given reach.
func gpsPeer(reach uint8) timesync.PeerVars {
	p := meshPeer("10.41.0.9", 1)
	p.Reach = reach

	return p
}

func reconcileParams(t *testing.T, m *timesync.Manager) timesync.Params {
	t.Helper()

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)

	return params
}

func TestGatewayFallback_broadcastsInternetTime(t *testing.T) {
	m, _, _ := newAnchorManager(t, gatewayFacts(t), false)

	params := reconcileParams(t, m)
	assert.True(t, params.Gateway)
	assert.True(t, params.Broadcasts())
	assert.Equal(t, testUpstream(), params.Upstream)

	frag, err := timesync.RenderFragment(params)
	require.NoError(t, err)
	assert.Contains(t, string(frag), "server 0.pool.example.org iburst\nserver 192.0.2.10 iburst\n")
}

func TestGatewayFallback_stateReportsGateway(t *testing.T) {
	m, _, _ := newAnchorManager(t, gatewayFacts(t), false)

	runManager(t, m)

	require.Eventually(t, func() bool { return !m.State().Applied.IsZero() }, 5*time.Second, time.Millisecond)

	st := m.State()
	assert.True(t, st.Gateway)
	assert.True(t, st.GatewayBroadcast)
	assert.True(t, st.Broadcasts)
	assert.False(t, st.Anchor)
}

func TestGatewayFallback_standsDownOnlyForSteadyGPS(t *testing.T) {
	internet := timesync.PeerVars{SrcAddr: "192.0.2.10", Stratum: 1, Reach: 0xff}

	tests := []struct {
		name  string
		peers []timesync.PeerVars
		want  bool
	}{
		{name: "nothing heard", want: true},
		{name: "GPS node heard steadily", peers: []timesync.PeerVars{gpsPeer(0xff)}, want: false},
		{name: "GPS node heard partly", peers: []timesync.PeerVars{gpsPeer(0x0f)}, want: true},
		{name: "unauthenticated internet stratum 1", peers: []timesync.PeerVars{internet}, want: true},
		{name: "another gateway at stratum 2", peers: []timesync.PeerVars{meshPeer("10.41.0.2", 2)}, want: true},
		{name: "an anchor at stratum 8", peers: []timesync.PeerVars{meshPeer("10.41.0.2", 8)}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, ntpd, _ := newAnchorManager(t, gatewayFacts(t), false)
			require.True(t, reconcileParams(t, m).Gateway)

			ntpd.set(tc.peers, nil)
			assert.Equal(t, tc.want, reconcileParams(t, m).Gateway)
			assert.Equal(t, testUpstream(), reconcileParams(t, m).Upstream, "the gateway keeps its upstream servers")
		})
	}
}

func TestGatewayFallback_resumesAfterGPSGoesQuiet(t *testing.T) {
	m, ntpd, node := newAnchorManager(t, gatewayFacts(t), false)
	require.True(t, reconcileParams(t, m).Gateway)

	ntpd.set([]timesync.PeerVars{gpsPeer(0xff)}, nil)
	require.False(t, reconcileParams(t, m).Gateway)

	ntpd.set([]timesync.PeerVars{gpsPeer(0xfe)}, nil)
	ntpd.advance(time.Hour)
	assert.False(t, reconcileParams(t, m).Gateway, "a GPS node still heard keeps it standing down")

	ntpd.set(nil, nil)
	assert.False(t, reconcileParams(t, m).Gateway, "quiet period starts")
	ntpd.advance(testResumeDelay - time.Second)
	assert.False(t, reconcileParams(t, m).Gateway, "one second short")
	ntpd.advance(time.Second)
	assert.True(t, reconcileParams(t, m).Gateway, "resumes after the quiet period")
	assert.Equal(t, 3, node.restartCount(), "first config, stand-down, resume")
}

func TestGatewayFallback_ntpdSilenceRestartsQuietPeriod(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, gatewayFacts(t), false)
	require.True(t, reconcileParams(t, m).Gateway)

	ntpd.set([]timesync.PeerVars{gpsPeer(0xff)}, nil)
	require.False(t, reconcileParams(t, m).Gateway)

	ntpd.set(nil, nil)
	require.False(t, reconcileParams(t, m).Gateway)
	ntpd.advance(testResumeDelay - time.Second)

	ntpd.set(nil, assert.AnError)
	assert.False(t, reconcileParams(t, m).Gateway, "ntpd silent: the decision stands")

	ntpd.set(nil, nil)
	ntpd.advance(time.Second)
	assert.False(t, reconcileParams(t, m).Gateway, "the quiet period started again")
	ntpd.advance(testResumeDelay)
	assert.True(t, reconcileParams(t, m).Gateway)
}

func TestGatewayFallback_anchorsOnlyWithoutItsUplink(t *testing.T) {
	m, ntpd, _ := newAnchorManager(t, gatewayFacts(t), false)

	ntpd.setSys(timesync.SysVars{Leap: 0, Stratum: 2})
	reconcileParams(t, m)
	reconcileParams(t, m)
	ntpd.advance(time.Hour)
	assert.False(t, reconcileParams(t, m).Anchor, "on internet time: not lonely")

	ntpd.setSys(timesync.SysVars{Leap: 0, Stratum: 10})
	assert.False(t, reconcileParams(t, m).Anchor, "uplink lost: listening starts")
	ntpd.advance(testAnchorDelay)

	params := reconcileParams(t, m)
	assert.True(t, params.Anchor, "orphan with nothing heard: becomes the anchor")
	assert.True(t, params.Gateway)
}

func TestGatewayFallback_notAGatewayOrHasGPS(t *testing.T) {
	gps := gatewayFacts(t)
	gps.GPS = true

	for name, facts := range map[string]timesync.Facts{"client": clientFacts(t), "gateway with GPS": gps} {
		t.Run(name, func(t *testing.T) {
			m, _, _ := newAnchorManager(t, facts, false)

			params := reconcileParams(t, m)
			assert.False(t, params.Gateway)
			assert.Empty(t, params.Upstream)
		})
	}
}

func TestGatewayFallback_withoutNTPDStatusAlwaysBroadcasts(t *testing.T) {
	node := &fakeNode{facts: gatewayFacts(t)}
	deps := timesync.Deps{
		Paths: testPaths(t), Facts: node.readFacts, Files: newFakeFileStore(),
		EnsureServer: node.ensure, RestartNTPD: node.restart, NTPGroupID: func() int { return testNTPGroup },
	}
	m := timesync.NewManager(zerolog.Nop(), deps, false, 0)

	params := reconcileParams(t, m)
	assert.True(t, params.Gateway)
	assert.Equal(t, testUpstream(), params.Upstream)
}

func TestValidUpstream(t *testing.T) {
	in := []string{"0.pool.example.org", "bad name", "2001:db8::1", "x\nserver evil", "-flag", "192.0.2.1", "a.example", "b.example"}
	assert.Equal(t, []string{"0.pool.example.org", "2001:db8::1", "192.0.2.1", "a.example"}, timesync.ValidUpstream(in))
	assert.Empty(t, timesync.ValidUpstream(nil))
}

func TestReadUpstreamServers(t *testing.T) {
	dir := t.TempDir()

	saved := filepath.Join(dir, "saved")
	require.NoError(t, os.WriteFile(saved, []byte("time.example.org\n192.0.2.1\n"), 0o600))
	assert.Equal(t, []string{"time.example.org", "192.0.2.1"}, timesync.ReadUpstreamServers(saved))

	junk := filepath.Join(dir, "junk")
	require.NoError(t, os.WriteFile(junk, []byte("bad;name\n"), 0o600))
	assert.Equal(t, timesync.DefaultUpstreamServers(), timesync.ReadUpstreamServers(junk), "nothing usable")

	assert.Equal(t, timesync.DefaultUpstreamServers(), timesync.ReadUpstreamServers(filepath.Join(dir, "missing")))
}
