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
	mgr    *macsecgroup.Manager
	sys    *fakeSystem
	uci    *fakeUCI
	reload *fakeReloader
	clock  *fakeClock
}

func newTestManager(t *testing.T) *testEnv {
	t.Helper()

	env := &testEnv{
		sys:    newFakeSystem(),
		uci:    newFakeUCI(),
		reload: &fakeReloader{},
		clock:  &fakeClock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)},
	}
	env.mgr = &macsecgroup.Manager{
		Store:    macsecgroup.NewStore(t.TempDir()),
		Sys:      env.sys,
		UCI:      func() network.ConfigReader { return env.uci },
		Reloader: env.reload,
		Parent:   func() string { return "bat0" },
		MeshIP:   func() (net.IP, error) { return net.ParseIP("10.41.7.9"), nil },
		Now:      env.clock.Now,
	}

	return env
}

func TestGenerate_storesAndStarts(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	g, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
	require.NoError(t, err)

	assert.Equal(t, "Blue", g.Name)
	assert.Len(t, g.CKN, 16)
	assert.Len(t, g.Fingerprint, 8)
	assert.True(t, g.Enabled)
	assert.Equal(t, macsecgroup.StateStarting, g.Status.State, "unreachable supplicant within grace reads as starting")

	rec, err := env.mgr.Export(1)
	require.NoError(t, err)
	assert.Len(t, rec.CAK, 32)
	assert.Equal(t, macsecgroup.CipherGCMAES128, rec.Cipher, "zero DefaultCipher is GCM-AES-128")

	assert.True(t, env.sys.hasLink("macsec-grp1"))
	assert.Contains(t, string(env.sys.config(1)), "macsec_port=1")
	assert.Equal(t, "bat0.3001", env.sys.iface, "the supplicant runs on the group VLAN")

	ip, _ := env.uci.Get("network", "grp1", "ipaddr")
	assert.Equal(t, []string{"10.201.7.9"}, ip)
	assert.Equal(t, []string{"network", "firewall", "openmanet-macsec"}, env.reload.list())

	calls := env.sys.callLog()
	require.GreaterOrEqual(t, len(calls), 3)
	assert.Equal(t, "vlan bat0.3001 on bat0 id 3001", calls[0], "VLAN first: bat0 itself is a bridge port")
	assert.Equal(t, "create macsec-grp1 on bat0.3001 port 1", calls[1], "MACsec link before the supplicant config")
	assert.Equal(t, "write conf 1", calls[2])
}

func TestGenerate_disabledTouchesNothing(t *testing.T) {
	env := newTestManager(t)

	cipher := macsecgroup.CipherGCMAES256
	g, err := env.mgr.Generate(context.Background(), "Red", 2, &cipher, false)
	require.NoError(t, err)

	assert.Equal(t, macsecgroup.StateDisabled, g.Status.State)
	assert.Equal(t, macsecgroup.CipherGCMAES256, g.Cipher)
	assert.Empty(t, env.sys.callLog())
	assert.Empty(t, env.reload.list())
}

func TestGenerate_numberInUse(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 1, nil, false)
	require.NoError(t, err)

	_, err = env.mgr.Generate(ctx, "Other", 1, nil, false)
	assert.ErrorIs(t, err, macsecgroup.ErrGroupInUse)
}

func TestGenerate_freshKeysEachTime(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "A", 1, nil, false)
	require.NoError(t, err)
	_, err = env.mgr.Generate(ctx, "B", 2, nil, false)
	require.NoError(t, err)

	a, _ := env.mgr.Export(1)
	b, _ := env.mgr.Export(2)
	assert.NotEqual(t, a.CAK, b.CAK)
	assert.NotEqual(t, a.CKN, b.CKN)
}

func TestApply_orderedChecks(t *testing.T) {
	ctx := context.Background()

	t.Run("check 1: CKN stored elsewhere wins over replace", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		require.NoError(t, env.mgr.Store.Put(stored))
		other := makeRecord(t, 2)
		require.NoError(t, env.mgr.Store.Put(other))

		payload := stored
		payload.GroupNumber = 2

		_, err := env.mgr.Apply(ctx, payload, false, true)
		assert.ErrorIs(t, err, macsecgroup.ErrCKNElsewhere)
	})

	t.Run("check 2: same CKN different CAK", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		require.NoError(t, env.mgr.Store.Put(stored))

		payload := stored
		payload.CAK = randomBytes(t, 32)

		_, err := env.mgr.Apply(ctx, payload, false, true)
		assert.ErrorIs(t, err, macsecgroup.ErrKeyMismatch)
	})

	t.Run("check 2: same CKN different cipher", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		require.NoError(t, env.mgr.Store.Put(stored))

		payload := stored
		payload.Cipher = macsecgroup.CipherGCMAES256

		_, err := env.mgr.Apply(ctx, payload, false, false)
		assert.ErrorIs(t, err, macsecgroup.ErrKeyMismatch)
	})

	t.Run("check 3: re-scan keeps name, enable starts", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		stored.Name = "Local name"
		require.NoError(t, env.mgr.Store.Put(stored))

		payload := stored
		payload.Name = "Remote name"

		g, err := env.mgr.Apply(ctx, payload, false, false)
		require.NoError(t, err)
		assert.Equal(t, "Local name", g.Name)
		assert.False(t, g.Enabled)
		assert.Empty(t, env.sys.callLog(), "enable=false does nothing")

		g, err = env.mgr.Apply(ctx, payload, true, false)
		require.NoError(t, err)
		assert.True(t, g.Enabled)
		assert.True(t, env.sys.hasLink("macsec-grp1"))
	})

	t.Run("check 3: enable false never stops", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		stored.Enabled = true
		require.NoError(t, env.mgr.Store.Put(stored))

		g, err := env.mgr.Apply(ctx, stored, false, false)
		require.NoError(t, err)
		assert.True(t, g.Enabled)
	})

	t.Run("check 4: conflict names stored group", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		stored.Name = "Blue"
		require.NoError(t, env.mgr.Store.Put(stored))

		_, err := env.mgr.Apply(ctx, makeRecord(t, 1), false, false)

		var conflict *macsecgroup.ConflictError
		require.ErrorAs(t, err, &conflict)
		assert.Equal(t, "Blue", conflict.Name)
		assert.Len(t, conflict.Fingerprint, 8)
		assert.NotContains(t, err.Error(), string(stored.CAK))
	})

	t.Run("check 5: replace stops old and keeps it running", func(t *testing.T) {
		env := newTestManager(t)
		stored := makeRecord(t, 1)
		stored.Enabled = true
		require.NoError(t, env.mgr.Store.Put(stored))

		payload := makeRecord(t, 1)
		payload.Cipher = macsecgroup.CipherGCMAES256

		g, err := env.mgr.Apply(ctx, payload, false, true)
		require.NoError(t, err)
		assert.True(t, g.Enabled, "old group was running, so the new one runs")

		calls := env.sys.callLog()
		assert.Contains(t, calls, "delete macsec-grp1", "old link removed (cipher may change)")

		rec, _ := env.mgr.Export(1)
		assert.Equal(t, payload.CKN, rec.CKN)
		assert.Equal(t, macsecgroup.CipherGCMAES256, env.sys.links["macsec-grp1"])
	})

	t.Run("check 6: new group stored", func(t *testing.T) {
		env := newTestManager(t)

		g, err := env.mgr.Apply(ctx, makeRecord(t, 3), false, false)
		require.NoError(t, err)
		assert.Equal(t, 3, g.GroupNumber)
		assert.False(t, g.Enabled)
	})
}

func TestSetEnabled(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 4, nil, false)
	require.NoError(t, err)

	g, err := env.mgr.SetEnabled(ctx, 4, true)
	require.NoError(t, err)
	assert.True(t, g.Enabled)
	assert.True(t, env.uci.has("network", "grp4"))

	g, err = env.mgr.SetEnabled(ctx, 4, false)
	require.NoError(t, err)
	assert.Equal(t, macsecgroup.StateDisabled, g.Status.State)
	assert.False(t, env.sys.hasLink("macsec-grp4"))
	assert.False(t, env.sys.hasLink("bat0.3004"), "the group VLAN goes too")
	assert.Nil(t, env.sys.config(4))
	assert.False(t, env.uci.has("network", "grp4"))
	assert.False(t, env.uci.has("firewall", "grp4"))

	_, err = env.mgr.SetEnabled(ctx, 7, true)
	assert.ErrorIs(t, err, macsecgroup.ErrNotFound)
}

func TestStop_supplicantGoesBeforeLink(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
	require.NoError(t, err)

	_, err = env.mgr.SetEnabled(ctx, 1, false)
	require.NoError(t, err)

	calls := env.sys.callLog()
	removeAt, deleteAt := -1, -1

	for i, c := range calls {
		switch c {
		case "remove conf 1":
			removeAt = i
		case "delete macsec-grp1":
			deleteAt = i
		}
	}

	require.GreaterOrEqual(t, removeAt, 0)
	assert.Less(t, removeAt, deleteAt)
}

func TestDelete(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
	require.NoError(t, err)

	require.NoError(t, env.mgr.Delete(ctx, 1))
	_, err = env.mgr.Export(1)
	assert.ErrorIs(t, err, macsecgroup.ErrNotFound)
	assert.False(t, env.sys.hasLink("macsec-grp1"))

	assert.ErrorIs(t, env.mgr.Delete(ctx, 1), macsecgroup.ErrNotFound)
}

func TestReconcile(t *testing.T) {
	env := newTestManager(t)

	on := makeRecord(t, 1)
	on.Enabled = true
	off := makeRecord(t, 2)
	require.NoError(t, env.mgr.Store.Put(on))
	require.NoError(t, env.mgr.Store.Put(off))

	require.NoError(t, env.mgr.Reconcile(context.Background()))

	assert.True(t, env.sys.hasLink("macsec-grp1"))
	assert.NotNil(t, env.sys.config(1))
	assert.False(t, env.sys.hasLink("macsec-grp2"))
	assert.Nil(t, env.sys.config(2))
}

func TestReconcile_reportsErrors(t *testing.T) {
	env := newTestManager(t)
	env.sys.createErr = errors.New("no macsec module")

	on := makeRecord(t, 1)
	on.Enabled = true
	require.NoError(t, env.mgr.Store.Put(on))

	assert.ErrorContains(t, env.mgr.Reconcile(context.Background()), "no macsec module")
}

func TestStatus(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name   string
		status string
		want   macsecgroup.State
		peers  int
	}{
		{"secured", statusSample, macsecgroup.StateSecured, 2},
		{"no peers", "PAE KaY status=Active\nlive_peers=0\n", macsecgroup.StateNoPeers, 0},
		{"not active", "PAE KaY status=Not-Active\n", macsecgroup.StateStarting, 0},
		{"failed", "PAE KaY status=Active\nFailed=Yes\nlive_peers=1\n", macsecgroup.StateFailed, 1},
		{"peers not yet secured", "PAE KaY status=Active\nSecured=No\nlive_peers=1\n", macsecgroup.StateStarting, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestManager(t)
			_, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
			require.NoError(t, err)

			env.sys.status[1] = tc.status

			groups, err := env.mgr.List(ctx)
			require.NoError(t, err)
			require.Len(t, groups, 1)
			assert.Equal(t, tc.want, groups[0].Status.State)
			assert.Equal(t, tc.peers, groups[0].Status.PeerCount)
			assert.Equal(t, "macsec-grp1", groups[0].Status.Interface)
			assert.Equal(t, "br-grp1", groups[0].Status.Bridge)
		})
	}
}

func TestStatus_unreachableAfterGraceFails(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
	require.NoError(t, err)

	env.clock.advance(31 * time.Second)

	groups, err := env.mgr.List(ctx)
	require.NoError(t, err)
	assert.Equal(t, macsecgroup.StateFailed, groups[0].Status.State)
	assert.NotEmpty(t, groups[0].Status.Detail)
}

func TestGenerate_failedStartRollsBack(t *testing.T) {
	env := newTestManager(t)
	env.sys.createErr = errors.New("no macsec module")

	_, err := env.mgr.Generate(context.Background(), "Blue", 1, nil, true)
	require.ErrorIs(t, err, macsecgroup.ErrStartFailed)

	rec, getErr := env.mgr.Export(1)
	require.NoError(t, getErr, "the key is kept")
	assert.False(t, rec.Enabled, "stored disabled, never half-enabled")
	assert.False(t, env.sys.hasLink("bat0.3001"), "partial VLAN torn down")
	assert.False(t, env.uci.has("network", "grp1"))
}

func TestSetEnabled_failedStartRollsBack(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 2, nil, false)
	require.NoError(t, err)

	env.sys.createErr = errors.New("no macsec module")
	_, err = env.mgr.SetEnabled(ctx, 2, true)
	require.ErrorIs(t, err, macsecgroup.ErrStartFailed)

	rec, _ := env.mgr.Export(2)
	assert.False(t, rec.Enabled)
}

func TestDelete_erasesKeyEvenWhenCleanupFails(t *testing.T) {
	env := newTestManager(t)
	ctx := context.Background()

	_, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
	require.NoError(t, err)

	env.reload.err = errors.New("init script missing")

	err = env.mgr.Delete(ctx, 1)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key erased")

	_, getErr := env.mgr.Export(1)
	require.ErrorIs(t, getErr, macsecgroup.ErrNotFound)
	assert.False(t, env.sys.hasLink("macsec-grp1"), "later steps still ran")
}

func TestReconcile_skipsAbsentDisabledGroups(t *testing.T) {
	env := newTestManager(t)
	require.NoError(t, env.mgr.Store.Put(makeRecord(t, 3)))

	require.NoError(t, env.mgr.Reconcile(context.Background()))
	assert.Empty(t, env.reload.list(), "nothing to tear down, so no reloads")
	assert.Empty(t, env.sys.callLog())
}

func TestReconcile_keepsEnabledOnFailureForRetry(t *testing.T) {
	env := newTestManager(t)
	env.mgr.MeshIP = func() (net.IP, error) { return nil, errors.New("no IPv4 on br-ahwlan") }

	on := makeRecord(t, 1)
	on.Enabled = true
	require.NoError(t, env.mgr.Store.Put(on))

	require.Error(t, env.mgr.Reconcile(context.Background()))

	rec, _ := env.mgr.Export(1)
	assert.True(t, rec.Enabled, "a boot-time failure must not disable the group")

	env.mgr.MeshIP = func() (net.IP, error) { return net.ParseIP("10.41.7.9"), nil }
	require.NoError(t, env.mgr.Reconcile(context.Background()))
	assert.NotNil(t, env.sys.config(1))
}

func TestApply_rejectsInvalidRecords(t *testing.T) {
	env := newTestManager(t)

	tests := map[string]func(*macsecgroup.Record){
		"short CAK":  func(r *macsecgroup.Record) { r.CAK = r.CAK[:31] },
		"long CKN":   func(r *macsecgroup.Record) { r.CKN = append(r.CKN, 0) },
		"group 0":    func(r *macsecgroup.Record) { r.GroupNumber = 0 },
		"group 9":    func(r *macsecgroup.Record) { r.GroupNumber = 9 },
		"empty name": func(r *macsecgroup.Record) { r.Name = "" },
		"bad cipher": func(r *macsecgroup.Record) { r.Cipher = 7 },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			rec := makeRecord(t, 1)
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

	_, err := env.mgr.Generate(ctx, "Blue", 1, nil, true)
	require.NoError(t, err)
	require.Positive(t, calls)
	assert.NoError(t, errAfterCancel, "work runs detached from the request")
	assert.True(t, hasDeadline, "but bounded by a timeout")
}

type reloaderFunc func(context.Context, string) error

func (f reloaderFunc) Reload(ctx context.Context, svc string) error  { return f(ctx, svc) }
func (f reloaderFunc) Restart(ctx context.Context, svc string) error { return f(ctx, svc) }
