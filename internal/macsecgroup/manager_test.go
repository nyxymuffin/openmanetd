package macsecgroup_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

type testEnv struct {
	mgr      *macsecgroup.Manager
	sys      *fakeSystem
	uci      *fakeUCI
	reload   *fakeReloader
	clock    *fakeClock
	warnings *warnLog
}

// warnLog collects Manager.Warn messages.
type warnLog struct {
	mu   sync.Mutex
	msgs []string
}

func (w *warnLog) add(msg string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.msgs = append(w.msgs, msg)
}

func (w *warnLog) list() []string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return append([]string(nil), w.msgs...)
}

// groupPorts and plainPorts are br-ahwlan's ports with the group running
// and on the plain mesh.
func groupPorts() []string { return []string{"eth0", "eth1", "macsec-grp"} }
func plainPorts() []string { return []string{"eth0", "eth1", "bat0"} }

// Blue's derived identity (see TestDeriveIdentity_golden): VLAN 2237,
// port 43514.
const (
	blueVLAN = "bat0.2237"
	ctVLAN   = "bat0.3566"
	conf     = "grp"
)

func newTestManager(t *testing.T) *testEnv {
	t.Helper()

	env := &testEnv{
		sys:      newFakeSystem(),
		uci:      newFakeUCI(),
		reload:   &fakeReloader{},
		clock:    &fakeClock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)},
		warnings: &warnLog{},
	}
	env.mgr = &macsecgroup.Manager{
		Store:      macsecgroup.NewStore(t.TempDir()),
		Sys:        env.sys,
		UCI:        func() network.ConfigReader { return env.uci },
		Reloader:   env.reload,
		Parent:     func() string { return "bat0" },
		MeshBridge: func() string { return "br-ahwlan" },
		MeshNet: func() (*net.IPNet, error) {
			return &net.IPNet{IP: net.IPv4(10, 41, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}, nil
		},
		Warn: env.warnings.add,
		Now:  env.clock.Now,
	}
	env.uci.addMeshBridge()

	return env
}

func TestGenerate_storesAndStarts(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	g, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	assert.Equal(t, "Blue", g.Name)
	assert.Equal(t, "8E40", g.ID)
	assert.Equal(t, 2237, g.VLAN)
	assert.Equal(t, "10.41.0.0/16", g.Subnet, "the group carries the mesh subnet")
	assert.Len(t, g.CKN, 16)
	assert.Len(t, g.Fingerprint, 8)
	assert.True(t, g.Enabled)
	assert.Equal(t, macsecgroup.StateStarting, g.Status.State, "unreachable supplicant within grace reads as starting")

	rec, err := env.mgr.Export()
	require.NoError(t, err)
	assert.Len(t, rec.CAK, 32)
	assert.Equal(t, macsecgroup.CipherGCMAES128, rec.Cipher, "zero DefaultCipher is GCM-AES-128")

	assert.True(t, env.sys.hasLink("macsec-grp"))
	assert.Contains(t, string(env.sys.config(conf)), "macsec_port=43514")
	assert.Equal(t, blueVLAN, env.sys.iface, "the supplicant runs on the group VLAN")

	assert.Equal(t, groupPorts(), env.uci.meshPorts(), "the group link takes bat0's place in br-ahwlan")
	assert.Equal(t, []string{"network", "firewall", "openmanet-macsec"}, env.reload.list())
	assert.Equal(t, 1500, env.sys.mtu("macsec-grp"), "full Ethernet payload through the group")
	assert.Equal(t, 1532, env.sys.mtu("bat0"))
	assert.Empty(t, env.warnings.list())

	assert.Equal(t, []string{
		"up bat0",
		"vlan " + blueVLAN + " on bat0 id 2237",
		"create macsec-grp on " + blueVLAN + " port 43514",
		"mtu bat0 1532", "mtu " + blueVLAN + " 1532", "mtu macsec-grp 1500",
		"up macsec-grp",
		"write conf grp",
	}, env.sys.callLog(), "bat0 up, then VLAN, link and MTU, all before the supplicant config")
}

func TestGenerate_disabledTouchesNothing(t *testing.T) {
	env := newTestManager(t)

	cipher := macsecgroup.CipherGCMAES256
	g, err := env.mgr.Generate(context.Background(), "Red", &cipher, false, false)
	require.NoError(t, err)

	assert.Equal(t, macsecgroup.StateDisabled, g.Status.State)
	assert.Equal(t, macsecgroup.CipherGCMAES256, g.Cipher)
	assert.Empty(t, env.sys.callLog())
	assert.Empty(t, env.reload.list())
}

func TestGenerate_conflictWithoutReplace(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, false, false)
	require.NoError(t, err)

	before, _ := env.mgr.Export()

	_, err = env.mgr.Generate(ctx, "CT", nil, false, false)

	var conflict *macsecgroup.ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Equal(t, "Blue", conflict.Name)

	after, _ := env.mgr.Export()
	assert.Equal(t, before, after, "the stored group is untouched")
}

func TestGenerate_replaceSwitchesGroups(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	old, _ := env.mgr.Export()

	g, err := env.mgr.Generate(ctx, "CT", nil, true, true)
	require.NoError(t, err)
	assert.Equal(t, "CT", g.Name)

	rec, _ := env.mgr.Export()
	assert.NotEqual(t, old.CAK, rec.CAK, "fresh keys")
	assert.NotEqual(t, old.CKN, rec.CKN)

	assert.False(t, env.sys.hasLink(blueVLAN), "the old group's VLAN is gone")
	assert.True(t, env.sys.hasLink(ctVLAN), "the new group runs on its own VLAN")
	assert.Equal(t, ctVLAN, env.sys.iface)

	assert.Equal(t, groupPorts(), env.uci.meshPorts(), "still behind the group link")
}

func TestGenerate_rejectsInvalidName(t *testing.T) {
	env := newTestManager(t)

	for _, name := range []string{"", "tab\there", "café", "123456789012345678901234567890123"} {
		_, err := env.mgr.Generate(context.Background(), name, nil, false, false)
		assert.ErrorIs(t, err, macsecgroup.ErrInvalid, "name %q", name)
	}

	_, err := env.mgr.Export()
	assert.ErrorIs(t, err, macsecgroup.ErrNotFound, "nothing stored")
}

func TestGet(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Get(ctx)
	require.ErrorIs(t, err, macsecgroup.ErrNotFound)

	_, err = env.mgr.Generate(ctx, "Blue", nil, false, false)
	require.NoError(t, err)

	g, err := env.mgr.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, "Blue", g.Name)
	assert.Equal(t, macsecgroup.StateDisabled, g.Status.State)
}

func TestApply_orderedChecks(t *testing.T) {
	ctx := context.Background()

	t.Run("check 1: same CKN different CAK wins over replace", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		require.NoError(t, env.mgr.Store.Save(stored))

		payload := stored
		payload.CAK = randomBytes(t, 32)

		_, err := env.mgr.Apply(ctx, payload, false, true)
		assert.ErrorIs(t, err, macsecgroup.ErrKeyMismatch)
	})

	t.Run("check 1: same CKN different cipher", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		require.NoError(t, env.mgr.Store.Save(stored))

		payload := stored
		payload.Cipher = macsecgroup.CipherGCMAES256

		_, err := env.mgr.Apply(ctx, payload, false, false)
		assert.ErrorIs(t, err, macsecgroup.ErrKeyMismatch)
	})

	t.Run("check 1: same CKN different name", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		require.NoError(t, env.mgr.Store.Save(stored))

		payload := stored
		payload.Name = "Renamed"

		_, err := env.mgr.Apply(ctx, payload, false, true)
		assert.ErrorIs(t, err, macsecgroup.ErrKeyMismatch, "the name sets VLAN and subnet, so it must match")
	})

	t.Run("check 2: re-scan, enable starts", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		require.NoError(t, env.mgr.Store.Save(stored))

		g, err := env.mgr.Apply(ctx, stored, false, false)
		require.NoError(t, err)
		assert.False(t, g.Enabled)
		assert.Empty(t, env.sys.callLog(), "enable=false does nothing")

		g, err = env.mgr.Apply(ctx, stored, true, false)
		require.NoError(t, err)
		assert.True(t, g.Enabled)
		assert.True(t, env.sys.hasLink("macsec-grp"))
	})

	t.Run("check 2: enable false never stops", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		stored.Enabled = true
		require.NoError(t, env.mgr.Store.Save(stored))

		g, err := env.mgr.Apply(ctx, stored, false, false)
		require.NoError(t, err)
		assert.True(t, g.Enabled)
	})

	t.Run("check 3: conflict names stored group", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		require.NoError(t, env.mgr.Store.Save(stored))

		_, err := env.mgr.Apply(ctx, makeRecord(t, "CT"), false, false)

		var conflict *macsecgroup.ConflictError
		require.ErrorAs(t, err, &conflict)
		assert.Equal(t, "Blue", conflict.Name)
		assert.Len(t, conflict.Fingerprint, 8)
		assert.NotContains(t, err.Error(), string(stored.CAK))
	})

	t.Run("check 3: another key under the same name still conflicts", func(t *testing.T) {
		env := newTestManager(t)
		require.NoError(t, env.mgr.Store.Save(makeRecord(t, "Blue")))

		_, err := env.mgr.Apply(ctx, makeRecord(t, "Blue"), false, false)

		var conflict *macsecgroup.ConflictError
		assert.ErrorAs(t, err, &conflict, "same name, different team: a different group")
	})

	t.Run("check 4: replace switches and keeps it running", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, "Blue")
		stored.Enabled = true
		require.NoError(t, env.mgr.Store.Save(stored))
		require.NoError(t, env.mgr.Reconcile(ctx))
		require.True(t, env.sys.hasLink(blueVLAN))

		payload := makeRecord(t, "CT")
		payload.Cipher = macsecgroup.CipherGCMAES256

		g, err := env.mgr.Apply(ctx, payload, false, true)
		require.NoError(t, err)
		assert.True(t, g.Enabled, "old group was running, so the new one runs")

		assert.Contains(t, env.sys.callLog(), "delete macsec-grp", "old link removed (cipher may change)")
		assert.False(t, env.sys.hasLink(blueVLAN), "old VLAN removed")
		assert.True(t, env.sys.hasLink(ctVLAN))

		rec, _ := env.mgr.Export()
		assert.Equal(t, payload.CKN, rec.CKN)
		assert.Equal(t, macsecgroup.CipherGCMAES256, env.sys.links["macsec-grp"])
	})

	t.Run("check 4: replacing a disabled group stays disabled", func(t *testing.T) {
		env := newTestManager(t)
		require.NoError(t, env.mgr.Store.Save(makeRecord(t, "Blue")))

		g, err := env.mgr.Apply(ctx, makeRecord(t, "CT"), false, true)
		require.NoError(t, err)
		assert.False(t, g.Enabled)
		assert.Empty(t, env.reload.list(), "nothing ran, so nothing to tear down")
	})

	t.Run("check 5: new group stored", func(t *testing.T) {
		env := newTestManager(t)

		g, err := env.mgr.Apply(ctx, makeRecord(t, "TA"), false, false)
		require.NoError(t, err)
		assert.Equal(t, "TA", g.Name)
		assert.Equal(t, "E94B", g.ID)
		assert.False(t, g.Enabled)
	})
}

func TestSetEnabled(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.SetEnabled(ctx, true)
	require.ErrorIs(t, err, macsecgroup.ErrNotFound)

	_, err = env.mgr.Generate(ctx, "Blue", nil, false, false)
	require.NoError(t, err)

	g, err := env.mgr.SetEnabled(ctx, true)
	require.NoError(t, err)
	assert.True(t, g.Enabled)
	assert.Equal(t, groupPorts(), env.uci.meshPorts())

	g, err = env.mgr.SetEnabled(ctx, false)
	require.NoError(t, err)
	assert.Equal(t, macsecgroup.StateDisabled, g.Status.State)
	assert.False(t, env.sys.hasLink("macsec-grp"))
	assert.False(t, env.sys.hasLink(blueVLAN), "the group VLAN goes too")
	assert.Nil(t, env.sys.config(conf))
	assert.Equal(t, plainPorts(), env.uci.meshPorts(), "disabled: back on the plain mesh")
}

func TestStop_supplicantGoesBeforeLink(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	_, err = env.mgr.SetEnabled(ctx, false)
	require.NoError(t, err)

	calls := env.sys.callLog()
	removeAt, deleteAt := -1, -1

	for i, c := range calls {
		switch c {
		case "remove conf grp":
			removeAt = i
		case "delete macsec-grp":
			deleteAt = i
		}
	}

	require.GreaterOrEqual(t, removeAt, 0)
	assert.Less(t, removeAt, deleteAt)
}

func TestDelete(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	require.NoError(t, env.mgr.Delete(ctx))
	_, err = env.mgr.Export()
	assert.ErrorIs(t, err, macsecgroup.ErrNotFound)
	assert.False(t, env.sys.hasLink("macsec-grp"))

	assert.ErrorIs(t, env.mgr.Delete(ctx), macsecgroup.ErrNotFound)
}

func TestReconcile(t *testing.T) {
	t.Run("enabled group starts", func(t *testing.T) {
		env := newTestManager(t)
		on := makeRecord(t, "Blue")
		on.Enabled = true
		require.NoError(t, env.mgr.Store.Save(on))

		require.NoError(t, env.mgr.Reconcile(context.Background()))

		assert.True(t, env.sys.hasLink("macsec-grp"))
		assert.NotNil(t, env.sys.config(conf))
	})

	t.Run("present disabled group is torn down", func(t *testing.T) {
		env := newTestManager(t)
		require.NoError(t, env.mgr.Store.Save(makeRecord(t, "Blue")))
		env.sys.addLink(blueVLAN)

		require.NoError(t, env.mgr.Reconcile(context.Background()))
		assert.False(t, env.sys.hasLink(blueVLAN))
	})

	t.Run("no group, nothing present: no reloads", func(t *testing.T) {
		env := newTestManager(t)

		require.NoError(t, env.mgr.Reconcile(context.Background()))
		assert.Empty(t, env.reload.list())
		assert.Empty(t, env.sys.callsWith("delete "))
	})
}

func TestReconcile_skipsAbsentDisabledGroup(t *testing.T) {
	env := newTestManager(t)
	require.NoError(t, env.mgr.Store.Save(makeRecord(t, "Blue")))

	require.NoError(t, env.mgr.Reconcile(context.Background()))
	assert.Empty(t, env.reload.list(), "nothing to tear down, so no reloads")
	assert.Empty(t, env.sys.callsWith("delete "))
	assert.Empty(t, env.sys.callsWith("vlan "))
}

func TestReconcile_removesLegacyGroups(t *testing.T) {
	env := newTestManager(t)
	env.sys.addLink("macsec-grp2")
	env.sys.addLink("bat0.3002")
	addLegacyNetwork(t, env.uci, "grp2", "br_grp2")
	addLegacyNetwork(t, env.uci, "grp", "br_grp")

	on := makeRecord(t, "Blue")
	on.Enabled = true
	require.NoError(t, env.mgr.Store.Save(on))

	require.NoError(t, env.mgr.Reconcile(context.Background()))

	assert.False(t, env.sys.hasLink("macsec-grp2"))
	assert.False(t, env.sys.hasLink("bat0.3002"))
	assert.False(t, env.uci.has("network", "grp2"))
	assert.False(t, env.uci.has("firewall", "grp2"))
	assert.Contains(t, env.sys.callLog(), "remove conf grp2")

	assert.False(t, env.uci.has("network", "br_grp"), "piece-1 group bridge removed")
	assert.True(t, env.sys.hasLink("macsec-grp"), "the current group still starts")
	assert.Equal(t, groupPorts(), env.uci.meshPorts())
}

func TestReconcile_reportsErrors(t *testing.T) {
	env := newTestManager(t)
	env.sys.createErr = errors.New("no macsec module")

	on := makeRecord(t, "Blue")
	on.Enabled = true
	require.NoError(t, env.mgr.Store.Save(on))

	assert.ErrorContains(t, env.mgr.Reconcile(context.Background()), "no macsec module")
}

func TestReconcile_keepsEnabledOnFailureForRetry(t *testing.T) {
	env := newTestManager(t)
	env.mgr.MeshBridge = func() string { return "br-missing" }

	on := makeRecord(t, "Blue")
	on.Enabled = true
	require.NoError(t, env.mgr.Store.Save(on))

	require.Error(t, env.mgr.Reconcile(context.Background()))

	rec, _ := env.mgr.Export()
	assert.True(t, rec.Enabled, "a boot-time failure must not disable the group")

	env.mgr.MeshBridge = func() string { return "br-ahwlan" }
	require.NoError(t, env.mgr.Reconcile(context.Background()))
	assert.NotNil(t, env.sys.config(conf))
}

func TestStatus(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name   string
		status string
		want   macsecgroup.State
		peers  int
	}{
		{"secured", statusMember, macsecgroup.StateSecured, 2},
		{"no peers", "PAE KaY status=Active\nlive_peers=0\n", macsecgroup.StateNoPeers, 0},
		{"not active", "PAE KaY status=Not-Active\n", macsecgroup.StateStarting, 0},
		{"failed", "PAE KaY status=Active\nFailed=Yes\nlive_peers=1\n", macsecgroup.StateFailed, 1},
		{"peers not yet secured", "PAE KaY status=Active\nSecured=No\nlive_peers=1\n", macsecgroup.StateStarting, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestManager(t)
			_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
			require.NoError(t, err)

			env.sys.setStatus(tc.status)

			g, err := env.mgr.Get(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, g.Status.State)
			assert.Equal(t, tc.peers, g.Status.PeerCount)
			assert.Equal(t, "macsec-grp", g.Status.Interface)
			assert.Equal(t, "br-grp", g.Status.Bridge)
		})
	}
}

func TestStatus_unreachableAfterGraceFails(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	env.clock.advance(31 * time.Second)

	g, err := env.mgr.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, macsecgroup.StateFailed, g.Status.State)
	assert.NotEmpty(t, g.Status.Detail)
}

func TestGenerate_failedStartRollsBack(t *testing.T) {
	env := newTestManager(t)
	env.sys.createErr = errors.New("no macsec module")

	_, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.ErrorIs(t, err, macsecgroup.ErrStartFailed)

	rec, getErr := env.mgr.Export()
	require.NoError(t, getErr, "the key is kept")
	assert.False(t, rec.Enabled, "stored disabled, never half-enabled")
	assert.False(t, env.sys.hasLink(blueVLAN), "partial VLAN torn down")
	assert.Equal(t, plainPorts(), env.uci.meshPorts(), "bat0 never left the bridge")
}

func TestSetEnabled_failedStartRollsBack(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, false, false)
	require.NoError(t, err)

	env.sys.createErr = errors.New("no macsec module")
	_, err = env.mgr.SetEnabled(ctx, true)
	require.ErrorIs(t, err, macsecgroup.ErrStartFailed)

	rec, _ := env.mgr.Export()
	assert.False(t, rec.Enabled)
}

func TestDelete_erasesKeyEvenWhenCleanupFails(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)

	env.reload.err = errors.New("init script missing")

	err = env.mgr.Delete(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key erased")

	_, getErr := env.mgr.Export()
	require.ErrorIs(t, getErr, macsecgroup.ErrNotFound)
	assert.False(t, env.sys.hasLink("macsec-grp"), "later steps still ran")
}

func TestApply_rejectsInvalidRecords(t *testing.T) {
	env := newTestManager(t)

	tests := map[string]func(*macsecgroup.Record){
		"short CAK":     func(r *macsecgroup.Record) { r.CAK = r.CAK[:31] },
		"long CKN":      func(r *macsecgroup.Record) { r.CKN = append(r.CKN, 0) },
		"empty name":    func(r *macsecgroup.Record) { r.Name = "" },
		"control chars": func(r *macsecgroup.Record) { r.Name = "a\x00b" },
		"bad cipher":    func(r *macsecgroup.Record) { r.Cipher = 7 },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			rec := makeRecord(t, "Blue")
			mutate(&rec)

			_, err := env.mgr.Apply(context.Background(), rec, false, false)
			assert.ErrorIs(t, err, macsecgroup.ErrInvalid)
		})
	}
}

func TestManager_requestCancelDoesNotAbortWork(t *testing.T) {
	env := newTestManager(t)
	ctx, cancel := context.WithCancel(context.Background())

	var (
		errAfterCancel error
		hasDeadline    bool
		calls          int
	)

	env.mgr.Reloader = reloaderFunc(func(c context.Context, _ string) error {
		calls++

		cancel() // the client goes away mid-operation

		errAfterCancel = errors.Join(errAfterCancel, c.Err())
		_, hasDeadline = c.Deadline()

		return nil
	})

	_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
	require.NoError(t, err)
	require.Positive(t, calls)
	assert.NoError(t, errAfterCancel, "work runs detached from the request")
	assert.True(t, hasDeadline, "but bounded by a timeout")
}

type reloaderFunc func(context.Context, string) error

func (f reloaderFunc) Reload(ctx context.Context, svc string) error  { return f(ctx, svc) }
func (f reloaderFunc) Restart(ctx context.Context, svc string) error { return f(ctx, svc) }

func TestStart_mtuRefusedWarns(t *testing.T) {
	env := newTestManager(t)
	env.sys.setMTUErr = errors.New("invalid argument")

	g, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.NoError(t, err, "a smaller MTU degrades the group, it does not fail it")
	assert.True(t, g.Enabled)

	warnings := env.warnings.list()
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "bat0")
	assert.Contains(t, warnings[0], "1468-byte packets")
}

func TestStart_mtuAlreadyRaised(t *testing.T) {
	env := newTestManager(t)
	env.sys.mtus["bat0"] = 1532

	_, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.NoError(t, err)
	assert.Empty(t, env.sys.callsWith("mtu bat0"), "bat0 already big enough")
	assert.Equal(t, 1500, env.sys.mtu("macsec-grp"))
}

func TestStart_noMeshBridgeRollsBack(t *testing.T) {
	env := newTestManager(t)
	env.mgr.MeshBridge = func() string { return "br-missing" }

	_, err := env.mgr.Generate(context.Background(), "Blue", nil, true, false)
	require.ErrorIs(t, err, macsecgroup.ErrStartFailed)
	require.ErrorIs(t, err, macsecgroup.ErrNoMeshBridge)

	rec, _ := env.mgr.Export()
	assert.False(t, rec.Enabled)
	assert.False(t, env.sys.hasLink("macsec-grp"), "link torn down")
	assert.Equal(t, plainPorts(), env.uci.meshPorts())
}

func TestReconcile_detachesDisabledGroupLeftInBridge(t *testing.T) {
	env := newTestManager(t)
	require.NoError(t, env.mgr.Store.Save(makeRecord(t, "Blue")))

	_, err := macsecgroup.AttachToMeshBridge(env.uci, "br-ahwlan", "bat0")
	require.NoError(t, err)

	require.NoError(t, env.mgr.Reconcile(context.Background()))
	assert.Equal(t, plainPorts(), env.uci.meshPorts(), "a crash mid-disable must not strand the radio off the mesh")
}

// indexOf returns the position of the first call equal to want, or -1.
func indexOf(calls []string, want string) int {
	for i, c := range calls {
		if c == want {
			return i
		}
	}

	return -1
}

// On the radio, a network reload that swapped bat0 out of br-ahwlan
// deleted the VLAN and MACsec link created just before it and took bat0
// down, so the supplicant crash-looped. start must reload first, bring
// bat0 back up, then create the links and start the supplicant.
func TestStart_reloadsNetworkBeforeCreatingLinks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace bool
		vlan    string
		vlanArg string
		linkArg string
	}{
		{name: "first group", vlan: blueVLAN,
			vlanArg: "vlan bat0.2237 on bat0 id 2237", linkArg: "create macsec-grp on bat0.2237 port 43514"},
		{name: "switch groups", replace: true, vlan: ctVLAN,
			vlanArg: "vlan bat0.3566 on bat0 id 3566", linkArg: "create macsec-grp on bat0.3566 port 4594"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestManager(t)
			ctx := context.Background()

			if tc.replace {
				_, err := env.mgr.Generate(ctx, "Blue", nil, true, false)
				require.NoError(t, err)
			}

			env.reload.onReload = func(svc string) { env.sys.note("reload " + svc) }
			env.sys.note("--- start")

			name := "Blue"
			if tc.replace {
				name = "CT"
			}

			_, err := env.mgr.Generate(ctx, name, nil, true, tc.replace)
			require.NoError(t, err)

			calls := env.sys.callLog()
			calls = calls[indexOf(calls, "--- start"):]

			vlanAt := indexOf(calls, tc.vlanArg)
			require.Positive(t, vlanAt, calls)

			// start's own network reload is the last one before the VLAN.
			reloadAt := -1

			for i, c := range calls[:vlanAt] {
				if c == "reload network" {
					reloadAt = i
				}
			}

			upAt := indexOf(calls, "up bat0")
			linkAt := indexOf(calls, tc.linkArg)
			supAt := -1

			for i, c := range calls {
				if c == "reload openmanet-macsec" {
					supAt = i
				}
			}

			assert.Positive(t, reloadAt, "network reloaded before the VLAN exists")
			assert.Less(t, reloadAt, upAt, "bat0 brought up after the network reload")
			assert.Less(t, upAt, vlanAt, "VLAN created after bat0 is up")
			assert.Less(t, vlanAt, linkAt, "link after VLAN")
			assert.Less(t, linkAt, supAt, "supplicant after the link")
			assert.True(t, env.sys.hasLink("macsec-grp"))
			assert.True(t, env.sys.hasLink(tc.vlan))
			assert.Equal(t, groupPorts(), env.uci.meshPorts())
		})
	}
}
