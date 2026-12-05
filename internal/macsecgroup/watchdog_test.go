package macsecgroup_test

import (
	"context"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// macsecStuck is `ip macsec show macsec-grp1` on key server a after the
// failed T5 merge in the MKA namespace emulation: the rejoined member's
// channel (…030001) has no receive SA. Key identifiers are elided.
const macsecStuck = `5: macsec-grp1: protect on validate strict sc on sa on encrypt on send_sci on end_station off scb off replay on window 0
    cipher suite: GCM-AES-128, using ICV length 16
    TXSC: 0200000000010001 on SA 2
        2: PN 11, state on, key <ki>
    RXSC: 0200000000030001, state on
    RXSC: 0200000000020001, state on
        2: PN 9, state on, key <ki>
    offload: off
`

// macsecHealthy is the same device with both receive channels keyed.
const macsecHealthy = `5: macsec-grp1: protect on validate strict sc on sa on encrypt on send_sci on end_station off scb off replay on window 0
    cipher suite: GCM-AES-128, using ICV length 16
    TXSC: 0200000000010001 on SA 2
        2: PN 11, state on, key <ki>
    RXSC: 0200000000030001, state on
        2: PN 40, state on, key <ki>
    RXSC: 0200000000020001, state on
        2: PN 9, state on, key <ki>
    offload: off
`

// statusKeyServerOnePeer is key server a during a split: one live peer.
const statusKeyServerOnePeer = `PAE KaY status=Active
Secured=Yes
actor_sci=02:00:00:00:00:01@1
key_server_sci=02:00:00:00:00:01@1
live_peers=1
`

func TestParseKeyedRXSCs(t *testing.T) {
	assert.Equal(t, 1, macsecgroup.ParseKeyedRXSCs(macsecStuck))
	assert.Equal(t, 2, macsecgroup.ParseKeyedRXSCs(macsecHealthy))
	assert.Equal(t, 0, macsecgroup.ParseKeyedRXSCs(""))
	assert.Equal(t, 0, macsecgroup.ParseKeyedRXSCs("    RXSC: 0200000000030001, state on\n        0: PN 1, state off, key <ki>\n"),
		"an SA in state off does not count")
}

func newWatchEnv(t *testing.T) *testEnv {
	t.Helper()

	env := newTestManager(t)
	_, err := env.mgr.Generate(context.Background(), "Blue", 1, nil, true)
	require.NoError(t, err)

	return env
}

// pass advances the clock by d and runs one watchdog pass.
func pass(env *testEnv, states map[int]*macsecgroup.WatchState, d time.Duration, restarts *[]int) {
	env.clock.advance(d)
	env.mgr.CheckStuck(context.Background(), states, func(n int, err error) {
		if err == nil {
			*restarts = append(*restarts, n)
		}
	})
}

func TestCheckStuck_restartsKeyServerAfterGrace(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(1, statusKeyServer)
	env.sys.setMACsec("macsec-grp1", macsecStuck)

	states := map[int]*macsecgroup.WatchState{}

	var restarts []int

	pass(env, states, 0, &restarts)
	pass(env, states, 15*time.Second, &restarts)
	assert.Empty(t, restarts, "not before 20 s")

	before := len(env.reload.list())
	pass(env, states, 10*time.Second, &restarts)
	assert.Equal(t, []int{1}, restarts)

	calls := env.sys.callLog()
	assert.Equal(t, "remove conf 1", calls[len(calls)-2])
	assert.Equal(t, "write conf 1", calls[len(calls)-1])
	assert.Equal(t, []string{"openmanet-macsec", "openmanet-macsec"}, env.reload.list()[before:],
		"only the supplicant restarts, not network or firewall")
	assert.True(t, env.sys.hasLink("macsec-grp1"), "the link stays")
}

func TestCheckStuck_backoffBetweenRestarts(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(1, statusKeyServer)
	env.sys.setMACsec("macsec-grp1", macsecStuck)

	states := map[int]*macsecgroup.WatchState{}

	var restarts []int

	pass(env, states, 0, &restarts)
	pass(env, states, 25*time.Second, &restarts)
	require.Len(t, restarts, 1)

	// Still stuck: the next restart waits for the 30 s backoff.
	for range 5 {
		pass(env, states, 5*time.Second, &restarts)
	}

	assert.Len(t, restarts, 1, "within backoff")

	for range 2 {
		pass(env, states, 5*time.Second, &restarts)
	}

	assert.Len(t, restarts, 2, "after backoff")
}

func TestCheckStuck_leavesHealthyAndNonKeyServersAlone(t *testing.T) {
	tests := []struct {
		name   string
		status string
		macsec string
	}{
		{"healthy key server", statusKeyServer, macsecHealthy},
		{"member, not key server", statusMember, macsecStuck},
		{"split: one live peer, one keyed channel", statusKeyServerOnePeer, macsecStuck},
		{"not secured", "PAE KaY status=Active\nSecured=No\nactor_sci=02:00:00:00:00:01@1\nkey_server_sci=02:00:00:00:00:01@1\nlive_peers=2\n", macsecStuck},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newWatchEnv(t)
			env.sys.setStatus(1, tc.status)
			env.sys.setMACsec("macsec-grp1", tc.macsec)

			states := map[int]*macsecgroup.WatchState{}

			var restarts []int

			for range 10 {
				pass(env, states, 10*time.Second, &restarts)
			}

			assert.Empty(t, restarts)
		})
	}
}

func TestCheckStuck_recoveryResetsTimer(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(1, statusKeyServer)
	env.sys.setMACsec("macsec-grp1", macsecStuck)

	states := map[int]*macsecgroup.WatchState{}

	var restarts []int

	pass(env, states, 0, &restarts)
	pass(env, states, 15*time.Second, &restarts)

	// A normal key change finishes in time.
	env.sys.setMACsec("macsec-grp1", macsecHealthy)
	pass(env, states, 5*time.Second, &restarts)

	env.sys.setMACsec("macsec-grp1", macsecStuck)
	pass(env, states, 5*time.Second, &restarts)
	pass(env, states, 15*time.Second, &restarts)
	assert.Empty(t, restarts, "the 20 s window restarted when keys came back")
}

func TestCheckStuck_skipsDisabledGroups(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(1, statusKeyServer)
	env.sys.setMACsec("macsec-grp1", macsecStuck)

	_, err := env.mgr.SetEnabled(context.Background(), 1, false)
	require.NoError(t, err)

	states := map[int]*macsecgroup.WatchState{}

	var restarts []int

	for range 10 {
		pass(env, states, 10*time.Second, &restarts)
	}

	assert.Empty(t, restarts)
}

// statusMemberPotential is member b in the second merge failure seen in
// emulation: Secured, but c stays a potential peer and never goes live.
const statusMemberPotential = `PAE KaY status=Active
Secured=Yes
actor_sci=02:00:00:00:00:02@1
key_server_sci=02:00:00:00:00:01@1
live_peers=1
potential_peers=6
`

func TestCheckStuck_restartsMemberWithPotentialPeers(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(1, statusMemberPotential)
	env.sys.setMACsec("macsec-grp1", macsecHealthy)

	states := map[int]*macsecgroup.WatchState{}

	var restarts []int

	pass(env, states, 0, &restarts)
	pass(env, states, 25*time.Second, &restarts)
	assert.Equal(t, []int{1}, restarts)
}

func TestParseStatus_potentialPeers(t *testing.T) {
	assert.Equal(t, 6, macsecgroup.ParseStatus(statusMemberPotential).PotentialPeers)
	assert.Equal(t, 0, macsecgroup.ParseStatus(statusMember).PotentialPeers)
}
