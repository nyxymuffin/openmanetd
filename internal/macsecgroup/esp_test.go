package macsecgroup_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/openmanet/openmanetd/internal/espgroup"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newESPManager(t *testing.T) (*testEnv, *fakeESP) {
	t.Helper()

	env := newTestManager(t)
	esp := &fakeESP{}
	env.mgr.ESP = &macsecgroup.ESPSettings{
		Runner: esp,
		Local:  func() (netip.Addr, error) { return netip.MustParseAddr("10.41.0.1"), nil },
		Peers: func(context.Context) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.41.0.2")}, nil
		},
	}

	return env, esp
}

func TestIdentity_GroupID(t *testing.T) {
	gid, err := macsecgroup.DeriveIdentity("Blue").GroupID()
	require.NoError(t, err)
	assert.Equal(t, espgroup.GroupID{0x8e, 0x40}, gid, "the ID shown next to the name, as bytes")

	_, err = macsecgroup.Identity{ID: "XYZ"}.GroupID()
	assert.Error(t, err)
}

func TestESP_startRunsDaemonWithoutMACsec(t *testing.T) {
	env, esp := newESPManager(t)
	ctx := context.Background()

	g, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)
	assert.True(t, g.Enabled)

	rec, err := env.mgr.Export()
	require.NoError(t, err)

	cfg := esp.config()
	assert.Equal(t, netip.MustParseAddr("10.41.0.1"), cfg.Local)
	assert.Equal(t, espgroup.GroupID{0x8e, 0x40}, cfg.Group)
	assert.Equal(t, rec.CAK, cfg.CAK)
	assert.Equal(t, "br-ahwlan", cfg.CaptureIface)
	require.NotNil(t, cfg.Peers)

	assert.False(t, env.sys.hasLink("macsec-grp"), "no MACsec link")
	assert.Empty(t, env.sys.callLog(), "no VLAN, link or supplicant")
	assert.Equal(t, plainPorts(), env.uci.meshPorts(), "bat0 stays in the mesh bridge")
}

func TestESP_startRemovesMACsecLeftovers(t *testing.T) {
	env, esp := newTestManager(t), &fakeESP{}

	_, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.NoError(t, err)
	require.Equal(t, groupPorts(), env.uci.meshPorts(), "precondition: a MACsec group runs")

	// Upgrade: the next start carries the group with ESP.
	env.mgr.ESP = &macsecgroup.ESPSettings{
		Runner: esp,
		Local:  func() (netip.Addr, error) { return netip.MustParseAddr("10.41.0.1"), nil },
	}

	require.NoError(t, env.mgr.Reconcile(context.Background()))

	assert.False(t, env.sys.hasLink("macsec-grp"))
	assert.Equal(t, plainPorts(), env.uci.meshPorts())
	assert.True(t, esp.Stats().Running)
}

func TestESP_disableStopsDaemon(t *testing.T) {
	env, esp := newESPManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	g, err := env.mgr.SetEnabled(ctx, false)
	require.NoError(t, err)
	assert.Equal(t, macsecgroup.StateDisabled, g.Status.State)

	starts, stops := esp.counts()
	assert.Equal(t, 1, starts)
	assert.Equal(t, 1, stops)
	assert.False(t, esp.Stats().Running)
}

func TestESP_newKeySameGroupRekeysInPlace(t *testing.T) {
	env, esp := newESPManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	old, err := env.mgr.Export()
	require.NoError(t, err)

	g, err := env.mgr.Generate(ctx, "Blue", nil, true, true)
	require.NoError(t, err)
	assert.True(t, g.Enabled)

	rec, err := env.mgr.Export()
	require.NoError(t, err)
	require.NotEqual(t, old.CAK, rec.CAK, "precondition: a new key")
	assert.True(t, rec.Enabled)

	starts, stops := esp.counts()
	assert.Equal(t, 1, starts, "no restart")
	assert.Equal(t, 0, stops, "no stop: policies and SAs stay, nothing goes out in clear")
	assert.Equal(t, 1, esp.rekeyCount())
	assert.Equal(t, rec.CAK, esp.config().CAK)
}

func TestESP_otherGroupRestarts(t *testing.T) {
	env, esp := newESPManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	_, err = env.mgr.Generate(ctx, "Red", nil, true, true)
	require.NoError(t, err)

	starts, stops := esp.counts()
	assert.Equal(t, 2, starts)
	assert.Equal(t, 1, stops)
	assert.Zero(t, esp.rekeyCount(), "another group ID is a new run, not a new key")
}

func TestESP_refusedRekeyRestarts(t *testing.T) {
	env, esp := newESPManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	esp.rekeyErr = espgroup.ErrRekeyScope

	_, err = env.mgr.Generate(ctx, "Blue", nil, true, true)
	require.NoError(t, err)

	rec, err := env.mgr.Export()
	require.NoError(t, err)

	starts, stops := esp.counts()
	assert.Equal(t, 2, starts)
	assert.Equal(t, 1, stops)
	assert.Equal(t, rec.CAK, esp.config().CAK)
}

func TestESP_failedStartRollsBack(t *testing.T) {
	env, esp := newESPManager(t)
	esp.startErr = errors.New("no xfrm")

	_, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.Error(t, err)

	rec, err := env.mgr.Export()
	require.NoError(t, err)
	assert.False(t, rec.Enabled, "stored disabled after a failed start")
}

func TestESP_status(t *testing.T) {
	for name, tc := range map[string]struct {
		stats  espgroup.Stats
		state  macsecgroup.State
		peers  int
		detail string
	}{
		"secured": {
			stats: espgroup.Stats{Running: true, Peers: 3, InboundSenders: 2},
			state: macsecgroup.StateSecured, peers: 2,
		},
		"no mesh nodes": {
			stats: espgroup.Stats{Running: true},
			state: macsecgroup.StateNoPeers, detail: "no mesh nodes known yet",
		},
		"a known node uncovered": {
			stats: espgroup.Stats{Running: true, Peers: 3, InboundSenders: 2, Unprotected: 1},
			state: macsecgroup.StateStarting, peers: 2, detail: "1 mesh nodes not yet covered by ESP",
		},
		"covered, nobody sent": {
			stats: espgroup.Stats{Running: true, Cover: 1},
			state: macsecgroup.StateNoPeers, detail: "no group member has sent yet",
		},
		"nobody sent": {
			stats: espgroup.Stats{Running: true, Peers: 3},
			state: macsecgroup.StateNoPeers, detail: "3 mesh nodes known",
		},
		"stopped": {
			stats: espgroup.Stats{},
			state: macsecgroup.StateFailed, detail: "ESP is not running; mesh IP traffic is blocked until it starts",
		},
		"error shown": {
			stats: espgroup.Stats{Running: true, Peers: 1, InboundSenders: 1, LastError: "send announce: boom"},
			state: macsecgroup.StateSecured, peers: 1, detail: "send announce: boom",
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, esp := newESPManager(t)
			ctx := context.Background()

			_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
			require.NoError(t, err)

			esp.setStats(tc.stats)

			g, err := env.mgr.Get(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.state, g.Status.State)
			assert.Equal(t, tc.peers, g.Status.PeerCount)
			assert.Equal(t, "esp", g.Status.Interface)
			assert.Contains(t, g.Status.Detail, tc.detail)
		})
	}
}
