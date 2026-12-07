package macsecgroup_test

import (
	"context"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// macsecStuck is `ip macsec show` on key leader a after the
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
	_, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.NoError(t, err)

	return env
}

// pass advances the clock by d and runs one watchdog pass, counting
// successful restarts.
func pass(env *testEnv, st *macsecgroup.WatchState, d time.Duration, restarts *int) {
	env.clock.advance(d)
	env.mgr.CheckStuck(context.Background(), st, func(err error) {
		if err == nil {
			*restarts++
		}
	})
}

func TestCheckStuck_restartsKeyServerAfterGrace(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(statusKeyServer)
	env.sys.setMACsec("macsec-grp", macsecStuck)

	var st macsecgroup.WatchState

	var restarts int

	pass(env, &st, 0, &restarts)
	pass(env, &st, 15*time.Second, &restarts)
	assert.Zero(t, restarts, "not before 20 s")

	before := len(env.reload.list())
	pass(env, &st, 10*time.Second, &restarts)
	assert.Equal(t, 1, restarts)

	calls := env.sys.callLog()
	assert.Equal(t, "remove conf grp", calls[len(calls)-2])
	assert.Equal(t, "write conf grp", calls[len(calls)-1])
	assert.Equal(t, blueVLAN, env.sys.iface, "restarted on the group VLAN")
	assert.Equal(t, []string{"openmanet-macsec", "openmanet-macsec"}, env.reload.list()[before:],
		"only the supplicant restarts, not network or firewall")
	assert.True(t, env.sys.hasLink("macsec-grp"), "the link stays")
}

func TestCheckStuck_backoffBetweenRestarts(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(statusKeyServer)
	env.sys.setMACsec("macsec-grp", macsecStuck)

	var st macsecgroup.WatchState

	var restarts int

	pass(env, &st, 0, &restarts)
	pass(env, &st, 25*time.Second, &restarts)
	require.Equal(t, 1, restarts)

	// Still stuck: the next restart waits for the 30 s backoff.
	for range 5 {
		pass(env, &st, 5*time.Second, &restarts)
	}

	assert.Equal(t, 1, restarts, "within backoff")

	for range 2 {
		pass(env, &st, 5*time.Second, &restarts)
	}

	assert.Equal(t, 2, restarts, "after backoff")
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
			env.sys.setStatus(tc.status)
			env.sys.setMACsec("macsec-grp", tc.macsec)

			var st macsecgroup.WatchState

			var restarts int

			for range 10 {
				pass(env, &st, 10*time.Second, &restarts)
			}

			assert.Zero(t, restarts)
		})
	}
}

func TestCheckStuck_recoveryResetsTimer(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(statusKeyServer)
	env.sys.setMACsec("macsec-grp", macsecStuck)

	var st macsecgroup.WatchState

	var restarts int

	pass(env, &st, 0, &restarts)
	pass(env, &st, 15*time.Second, &restarts)

	// A normal key change finishes in time.
	env.sys.setMACsec("macsec-grp", macsecHealthy)
	pass(env, &st, 5*time.Second, &restarts)

	env.sys.setMACsec("macsec-grp", macsecStuck)
	pass(env, &st, 5*time.Second, &restarts)
	pass(env, &st, 15*time.Second, &restarts)
	assert.Zero(t, restarts, "the 20 s window restarted when keys came back")
}

func TestCheckStuck_skipsDisabledGroup(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.setStatus(statusKeyServer)
	env.sys.setMACsec("macsec-grp", macsecStuck)

	_, err := env.mgr.SetEnabled(context.Background(), false)
	require.NoError(t, err)

	var st macsecgroup.WatchState

	var restarts int

	for range 10 {
		pass(env, &st, 10*time.Second, &restarts)
	}

	assert.Zero(t, restarts)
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
	env.sys.setStatus(statusMemberPotential)
	env.sys.setMACsec("macsec-grp", macsecHealthy)

	var st macsecgroup.WatchState

	var restarts int

	pass(env, &st, 0, &restarts)
	pass(env, &st, 25*time.Second, &restarts)
	assert.Equal(t, 1, restarts)
}

func TestCheckStuck_noGroup(t *testing.T) {
	env := newTestManager(t)

	var (
		st       macsecgroup.WatchState
		restarts int
	)

	for range 10 {
		pass(env, &st, 10*time.Second, &restarts)
	}

	assert.Zero(t, restarts)
	assert.Empty(t, env.reload.list())
}

func TestParseStatus_potentialPeers(t *testing.T) {
	assert.Equal(t, 6, macsecgroup.ParseStatus(statusMemberPotential).PotentialPeers)
	assert.Equal(t, 0, macsecgroup.ParseStatus(statusMember).PotentialPeers)
}

// passLinks advances the clock by d and runs one link pass, counting
// successful rebuilds. It returns what CheckLinks returned.
func passLinks(env *testEnv, st *macsecgroup.WatchState, d time.Duration, rebuilds *int) bool {
	env.clock.advance(d)

	return env.mgr.CheckLinks(context.Background(), st, func(err error) {
		if err == nil {
			*rebuilds++
		}
	})
}

func TestCheckLinks_rebuildsMissingLinks(t *testing.T) {
	env := newWatchEnv(t)
	env.sys.dropLink("macsec-grp")
	env.sys.dropLink(blueVLAN)

	var (
		st       macsecgroup.WatchState
		rebuilds int
	)

	assert.True(t, passLinks(env, &st, 0, &rebuilds))
	assert.Zero(t, rebuilds, "not on the first pass")

	before := len(env.reload.list())
	assert.True(t, passLinks(env, &st, macsecgroup.WatchInterval, &rebuilds))
	assert.Equal(t, 1, rebuilds)

	assert.True(t, env.sys.hasLink(blueVLAN))
	assert.True(t, env.sys.hasLink("macsec-grp"))
	assert.Equal(t, blueVLAN, env.sys.iface, "supplicant config on the group VLAN")
	assert.Equal(t, "openmanet-macsec", env.reload.list()[before], "the dead supplicant is stopped first")

	assert.False(t, passLinks(env, &st, macsecgroup.WatchInterval, &rebuilds), "healthy again")
}

func TestCheckLinks_backoffBetweenRebuilds(t *testing.T) {
	env := newWatchEnv(t)

	var (
		st       macsecgroup.WatchState
		rebuilds int
	)

	env.sys.dropLink("macsec-grp")
	passLinks(env, &st, 0, &rebuilds)
	passLinks(env, &st, macsecgroup.WatchInterval, &rebuilds)
	require.Equal(t, 1, rebuilds)

	env.sys.dropLink("macsec-grp")
	passLinks(env, &st, macsecgroup.WatchInterval, &rebuilds)
	passLinks(env, &st, macsecgroup.WatchInterval, &rebuilds)
	assert.Equal(t, 1, rebuilds, "no second rebuild within the backoff")

	passLinks(env, &st, 30*time.Second, &rebuilds)
	assert.Equal(t, 2, rebuilds)
}

func TestCheckLinks_leavesHealthyAndDisabledGroupsAlone(t *testing.T) {
	env := newWatchEnv(t)

	var (
		st       macsecgroup.WatchState
		rebuilds int
	)

	assert.False(t, passLinks(env, &st, 0, &rebuilds), "links present")

	_, err := env.mgr.SetEnabled(context.Background(), false)
	require.NoError(t, err)

	assert.False(t, passLinks(env, &st, 0, &rebuilds))
	assert.False(t, passLinks(env, &st, time.Minute, &rebuilds))
	assert.Zero(t, rebuilds)
	assert.False(t, env.sys.hasLink("macsec-grp"), "a disabled group is not rebuilt")
}
