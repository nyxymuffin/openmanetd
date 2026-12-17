package openmanet

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
)

func TestAlfredWorkerEnabled(t *testing.T) {
	tests := []struct {
		name            string
		gatewayDataType bool
		mindRunning     bool
		want            bool
	}{
		{name: "alfred gateway type on, mind not running", gatewayDataType: true, want: true},
		{name: "mind replaces the alfred worker", gatewayDataType: true, mindRunning: true},
		{name: "alfred gateway type off", gatewayDataType: false},
		{name: "both off", mindRunning: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, alfredWorkerEnabled(tc.gatewayDataType, tc.mindRunning))
		})
	}
}

func TestMindGateways(t *testing.T) {
	assert.Nil(t, mindGateways(nil, nil))

	gws := batmanadv.Gateways{
		{OrigAddress: "02:00:00:00:00:0a", Router: "02:00:00:00:00:0b", Throughput: 900, Best: true},
		{OrigAddress: "02:00:00:00:00:0c", TQ: 200},
	}

	assert.Equal(t, []mind.BatmanGateway{
		{OrigAddress: "02:00:00:00:00:0a", Throughput: 900, Best: true},
		{OrigAddress: "02:00:00:00:00:0c", TQ: 200},
	}, mindGateways(&gws, nil), "without oj rows LastSeen is unknown")

	origs := []batmanadv.Originator{
		{OrigAddress: "02:00:00:00:00:0a", LastSeenMs: 45000},
		{OrigAddress: "02:00:00:00:00:0a", LastSeenMs: 31000}, // shortest over the rows
		{OrigAddress: "02:00:00:00:00:0d", LastSeenMs: 10},
	}

	got := mindGateways(&gws, origs)
	assert.Equal(t, 31*time.Second, got[0].LastSeen)
	assert.Zero(t, got[1].LastSeen)
}

func newMindBoot(t *testing.T, links *fakeLinkHandle, mc func() (*batmanadv.MeshConfig, error), waits *int) mindBoot {
	t.Helper()

	return mindBoot{
		log:        zerolog.Nop(),
		meshConfig: mc,
		links:      links,
		batIface:   "bat0",
		wait: func(context.Context, time.Duration) bool {
			*waits++

			return true
		},
	}
}

func batLink(t *testing.T, mac string) *netlink.Dummy {
	t.Helper()

	hw, err := net.ParseMAC(mac)
	require.NoError(t, err)

	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "bat0", HardwareAddr: hw}}
}

func TestMindBoot_pinsBatToHardAddress(t *testing.T) {
	links := &fakeLinkHandle{link: batLink(t, "aa:bb:cc:00:00:99")}
	waits := 0
	b := newMindBoot(t, links, func() (*batmanadv.MeshConfig, error) {
		return &batmanadv.MeshConfig{HardAddress: "02:00:00:00:00:01"}, nil
	}, &waits)

	self, ok := b.self(t.Context())
	require.True(t, ok)
	assert.Equal(t, "02:00:00:00:00:01", self.String())
	assert.Equal(t, 1, links.Sets())
	assert.Equal(t, "02:00:00:00:00:01", links.link.Attrs().HardwareAddr.String())
	assert.Zero(t, waits)

	_, ok = b.self(t.Context())
	require.True(t, ok)
	assert.Equal(t, 1, links.Sets(), "already pinned: not set again")
}

func TestMindBoot_retriesUntilBatmanReady(t *testing.T) {
	links := &fakeLinkHandle{link: batLink(t, "02:00:00:00:00:01")}
	calls, waits := 0, 0
	b := newMindBoot(t, links, func() (*batmanadv.MeshConfig, error) {
		calls++

		switch calls {
		case 1:
			return nil, errors.New("batctl: no bat0")
		case 2:
			return &batmanadv.MeshConfig{HardAddress: ""}, nil // no hard interface yet
		default:
			return &batmanadv.MeshConfig{HardAddress: "02:00:00:00:00:01"}, nil
		}
	}, &waits)

	self, ok := b.self(t.Context())
	require.True(t, ok)
	assert.Equal(t, "02:00:00:00:00:01", self.String())
	assert.Equal(t, 2, waits)
	assert.Zero(t, links.Sets())
}

func TestMindBoot_stopsWhenContextEnds(t *testing.T) {
	links := &fakeLinkHandle{findErr: errors.New("no bat0")}
	b := newMindBoot(t, links, func() (*batmanadv.MeshConfig, error) {
		return &batmanadv.MeshConfig{HardAddress: "02:00:00:00:00:01"}, nil
	}, new(int))
	b.wait = func(context.Context, time.Duration) bool { return false }

	_, ok := b.self(t.Context())
	assert.False(t, ok)

	b.run(t.Context()) // returns without starting the manager
}

func mindConfig(values map[string]any) *config.Config {
	v := viper.New()
	for k, val := range values {
		v.Set(k, val)
	}

	return config.NewWithoutWatch(v)
}

func TestPlanMind_offOrUnstartableGivesNoPlan(t *testing.T) {
	tests := []struct {
		values map[string]any
		groups mind.GroupLoader
		name   string
	}{
		{name: "disabled", values: map[string]any{"mind.enable": false}},
		{
			name:   "bad subnet",
			values: map[string]any{"mind.enable": true, "blos.advertisedMeshSubnet": "10.41.0.0/24"},
			groups: fakeGroupLoader{err: meshgroup.ErrNotFound},
		},
		{name: "corrupt group store", values: map[string]any{"mind.enable": true}, groups: fakeGroupLoader{err: meshgroup.ErrCorrupt}},
		{
			name:   "zero CAK",
			values: map[string]any{"mind.enable": true},
			groups: fakeGroupLoader{rec: meshgroup.Record{Name: "alpha", Enabled: true}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mindConfig(tc.values)

			plan := planMind(cfg, tc.groups, time.Now(), zerolog.Nop())
			assert.Nil(t, plan)
			assert.False(t, startMind(t.Context(), cfg, plan, nil, mindNodeInfo{}, zerolog.Nop()))
		})
	}
}

func TestPlanMind_noGroupIsMeshScope(t *testing.T) {
	plan := planMind(mindConfig(map[string]any{"mind.enable": true}), fakeGroupLoader{err: meshgroup.ErrNotFound}, time.Now(), zerolog.Nop())
	require.NotNil(t, plan)
	assert.True(t, plan.keys.Group().IsZero())
}

// TestMindWiring_unstartableMindFallsBackToAlfred checks the three choices
// the daemon makes from one plan: a node with mind.enable whose group store
// cannot be keyed keeps the ALFRED workers and the batadv-vis providers
// rather than running neither MIND nor ALFRED behind an empty topology.
func TestMindWiring_unstartableMindFallsBackToAlfred(t *testing.T) {
	cfg := mindConfig(map[string]any{"mind.enable": true, "alfred.enable": true})

	tests := []struct {
		groups      mind.GroupLoader
		name        string
		mindRunning bool
	}{
		{name: "corrupt store falls back to ALFRED", groups: fakeGroupLoader{err: meshgroup.ErrCorrupt}},
		{
			name:        "keyable store runs MIND only",
			groups:      fakeGroupLoader{rec: meshgroup.Record{Name: "alpha", CAK: testCAK(t), Enabled: true}},
			mindRunning: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := planMind(cfg, tc.groups, time.Now(), zerolog.Nop())
			running := plan != nil
			assert.Equal(t, tc.mindRunning, running)

			assert.Equal(t, !tc.mindRunning, alfredWorkerEnabled(true, running), "exactly one of MIND and the ALFRED gateway workers runs")

			snap := handlers.NewBatctlSnapshotter(zerolog.Nop(), "bat0", 0)
			topo, provider := newMindProviders(running, snap)
			assert.Equal(t, tc.mindRunning, topo != nil, "the MIND topology exists only when MIND runs")
			assert.Equal(t, tc.mindRunning, provider != nil)

			if !tc.mindRunning {
				assert.False(t, startMind(t.Context(), cfg, plan, nil, mindNodeInfo{}, zerolog.Nop()))
			}
		})
	}
}

func testCAK(t *testing.T) meshgroup.CAK {
	t.Helper()

	raw := make([]byte, meshgroup.CAKLen)
	for i := range raw {
		raw[i] = byte(i + 1)
	}

	cak, err := meshgroup.CAKFromBytes(raw)
	require.NoError(t, err)

	return cak
}

func TestMindOriginators(t *testing.T) {
	assert.Empty(t, mindOriginators(nil))

	rows := []batmanadv.Originator{
		{OrigAddress: "02:00:00:00:00:0a", BestNeigh: "02:00:00:00:00:0b"},
		{OrigAddress: "02:00:00:00:00:0a", BestNeigh: "02:00:00:00:00:0c"},
		{OrigAddress: "02:00:00:00:00:0c"},
		{OrigAddress: "not a mac"},
		{OrigAddress: "01:00:5e:00:00:01"},
		{OrigAddress: "00:00:00:00:00:00"},
	}

	assert.Equal(t, []mind.MAC{{2, 0, 0, 0, 0, 0x0a}, {2, 0, 0, 0, 0, 0x0c}}, mindOriginators(rows))
}

// TestReloadGroup checks the watcher's single read: a group added after
// start moves the shared keyring to group scope, a lasting store error is
// reported once, and deleting the group returns to mesh scope.
func TestReloadGroup(t *testing.T) {
	now := time.Now()
	rec := meshgroup.Record{Name: "alpha", CAK: testCAK(t), Enabled: true}

	alpha, err := meshgroup.DeriveID("alpha")
	require.NoError(t, err)

	plan := planMind(mindConfig(map[string]any{"mind.enable": true}), fakeGroupLoader{err: meshgroup.ErrNotFound}, now, zerolog.Nop())
	require.NotNil(t, plan)
	require.True(t, plan.keys.Group().IsZero(), "booted in mesh scope")

	last := reloadGroup(fakeGroupLoader{rec: rec}, plan.keys, now, "", zerolog.Nop())
	assert.Empty(t, last)
	assert.Equal(t, alpha, plan.keys.Group(), "group added after start")

	last = reloadGroup(fakeGroupLoader{err: meshgroup.ErrCorrupt}, plan.keys, now, last, zerolog.Nop())
	assert.NotEmpty(t, last)
	assert.Equal(t, last, reloadGroup(fakeGroupLoader{err: meshgroup.ErrCorrupt}, plan.keys, now, last, zerolog.Nop()), "same error reported once")
	assert.Equal(t, alpha, plan.keys.Group(), "unreadable store keeps the group")

	last = reloadGroup(fakeGroupLoader{err: meshgroup.ErrNotFound}, plan.keys, now, last, zerolog.Nop())
	assert.Empty(t, last)
	assert.True(t, plan.keys.Group().IsZero(), "group deleted")
}

// TestWatchGroup runs the watcher on a short poll and checks it picks up a
// group written to a real store after start, then stops with ctx.
func TestWatchGroup(t *testing.T) {
	store := meshgroup.NewStore(t.TempDir())

	keys, err := mind.LoadKeyring(store, time.Now())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		watchGroup(ctx, store, keys, 10*time.Millisecond, zerolog.Nop())
		close(done)
	}()

	require.NoError(t, store.Save(meshgroup.Record{Name: "alpha", CAK: testCAK(t), Enabled: true}))

	alpha, err := meshgroup.DeriveID("alpha")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return keys.Group() == alpha }, 5*time.Second, 10*time.Millisecond)

	cancel()
	<-done
}
