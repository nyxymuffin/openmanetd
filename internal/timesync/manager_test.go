package timesync_test

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

const testNTPGroup = 123

func testPaths(t *testing.T) timesync.Paths {
	t.Helper()

	dir := t.TempDir()

	return timesync.Paths{
		Keys:           filepath.Join(dir, "ntp.keys"),
		Fragment:       filepath.Join(dir, "ntpd.d", "openmanet.conf"),
		Drift:          filepath.Join(dir, "ntp.drift"),
		PersistedDrift: filepath.Join(dir, "persist", "ntp.drift"),
	}
}

func clientFacts(t *testing.T) timesync.Facts {
	t.Helper()

	return timesync.Facts{
		Credentials: timesync.MeshCredentials{Passphrase: "openmanet-test-passphrase", MeshID: "openmanet"}, //nolint:gosec // G101: test credentials
		Subnet:      mustSubnet(t, "10.41.0.0/16"),
	}
}

func newTestManager(t *testing.T, node *fakeNode, files *fakeFileStore, gid int, alwaysBroadcast bool) (*timesync.Manager, timesync.Paths) {
	t.Helper()

	paths := testPaths(t)
	deps := timesync.Deps{
		Paths:        paths,
		Facts:        node.readFacts,
		Files:        files,
		EnsureServer: node.ensure,
		RestartNTPD:  node.restart,
		NTPGroupID:   func() int { return gid },
	}

	return timesync.NewManager(zerolog.Nop(), deps, alwaysBroadcast, 0), paths
}

func TestManagerReconcile_firstRunWritesAndRestarts(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, paths := newTestManager(t, node, files, testNTPGroup, false)

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, timesync.RoleClient, params.Role)
	assert.Equal(t, 1, node.restartCount())

	keys, ok := files.file(paths.Keys)
	require.True(t, ok)
	assert.Equal(t, fs.FileMode(0o640), keys.perm)
	assert.Equal(t, testNTPGroup, keys.gid)
	assert.Contains(t, string(keys.data), "1 AES128CMAC f89c2e6512b9b8278eb54cecadc6a7ad\n")

	frag, ok := files.file(paths.Fragment)
	require.True(t, ok)
	assert.Equal(t, fs.FileMode(0o644), frag.perm)
	assert.Contains(t, string(frag.data), "keys "+paths.Keys+"\n")
	assert.NotContains(t, string(frag.data), "\nbroadcast 10.")

	drift, ok := files.file(paths.Drift)
	require.True(t, ok)
	assert.Equal(t, "0.000\n", string(drift.data))
}

func TestManagerReconcile_noChangeNoRestart(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, _ := newTestManager(t, node, files, testNTPGroup, false)

	_, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)

	assert.Equal(t, 1, node.restartCount())
}

func TestManagerReconcile_changesRestart(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*timesync.Facts)
		check  func(t *testing.T, frag, keys string)
	}{
		{
			name:   "gps receiver appears",
			mutate: func(f *timesync.Facts) { f.GPS = true },
			check: func(t *testing.T, frag, _ string) {
				t.Helper()
				assert.Contains(t, frag, "broadcast 10.41.255.255 key 1 minpoll 6\n")
				assert.Contains(t, frag, "server 127.127.28.0 minpoll 4 maxpoll 4\n")
			},
		},
		{
			name:   "gps with pps",
			mutate: func(f *timesync.Facts) { f.GPS, f.PPS = true, true },
			check: func(t *testing.T, frag, _ string) {
				t.Helper()
				assert.Contains(t, frag, "server 127.127.28.1 minpoll 4 maxpoll 4 prefer\n")
			},
		},
		{
			name:   "passphrase changes",
			mutate: func(f *timesync.Facts) { f.Credentials.Passphrase = "correct horse battery staple" },
			check: func(t *testing.T, _, keys string) {
				t.Helper()
				assert.NotContains(t, keys, "f89c2e6512b9b8278eb54cecadc6a7ad")
			},
		},
		{
			name:   "subnet changes",
			mutate: func(f *timesync.Facts) { f.Subnet = mustSubnet(t, "172.20.0.0/16") },
			check: func(t *testing.T, frag, _ string) {
				t.Helper()
				assert.Contains(t, frag, "restrict 172.20.0.0 mask 255.255.0.0 ")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node := &fakeNode{facts: clientFacts(t)}
			files := newFakeFileStore()
			m, paths := newTestManager(t, node, files, testNTPGroup, false)

			_, err := m.Reconcile(context.Background())
			require.NoError(t, err)

			f := clientFacts(t)
			tc.mutate(&f)
			node.setFacts(f)

			_, err = m.Reconcile(context.Background())
			require.NoError(t, err)
			assert.Equal(t, 2, node.restartCount())

			frag, _ := files.file(paths.Fragment)
			keys, _ := files.file(paths.Keys)
			tc.check(t, string(frag.data), string(keys.data))
		})
	}
}

func TestManagerReconcile_serverSettingsChangeRestarts(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, _ := newTestManager(t, node, files, testNTPGroup, false)

	_, err := m.Reconcile(context.Background())
	require.NoError(t, err)

	node.mu.Lock()
	node.ensureChanged = true
	node.mu.Unlock()

	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, node.restartCount())
}

func TestManagerReconcile_noNTPGroupKeysRootOnly(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, paths := newTestManager(t, node, files, -1, false)

	_, err := m.Reconcile(context.Background())
	require.NoError(t, err)

	keys, ok := files.file(paths.Keys)
	require.True(t, ok)
	assert.Equal(t, fs.FileMode(0o600), keys.perm)
	assert.Equal(t, -1, keys.gid)
}

func TestManagerReconcile_alwaysBroadcast(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, paths := newTestManager(t, node, files, testNTPGroup, true)

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.True(t, params.Broadcasts())

	frag, _ := files.file(paths.Fragment)
	assert.Contains(t, string(frag.data), "broadcast 10.41.255.255 key 1 minpoll 6\n")
	assert.NotContains(t, string(frag.data), "127.127.28")
}

func TestManagerReconcile_errors(t *testing.T) {
	boom := errors.New("boom")

	tests := []struct {
		name    string
		setup   func(*fakeNode, *fakeFileStore)
		wantErr error
		wantMsg string
	}{
		{name: "facts fail", setup: func(n *fakeNode, _ *fakeFileStore) { n.factsErr = boom }, wantErr: boom},
		{
			name:    "mesh not configured",
			setup:   func(n *fakeNode, _ *fakeFileStore) { n.facts.Credentials.Passphrase = "" },
			wantErr: timesync.ErrNoPassphrase,
		},
		{name: "write fails", setup: func(_ *fakeNode, f *fakeFileStore) { f.writeErr = boom }, wantErr: boom},
		{name: "ensure fails", setup: func(n *fakeNode, _ *fakeFileStore) { n.ensureErr = boom }, wantErr: boom},
		{name: "restart fails", setup: func(n *fakeNode, _ *fakeFileStore) { n.restartErr = boom }, wantMsg: "restart ntpd"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node := &fakeNode{facts: clientFacts(t)}
			files := newFakeFileStore()
			tc.setup(node, files)
			m, _ := newTestManager(t, node, files, testNTPGroup, false)

			_, err := m.Reconcile(context.Background())
			require.Error(t, err)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}

			if tc.wantMsg != "" {
				assert.Contains(t, err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestManagerRun_recordsStateAndStops(t *testing.T) {
	f := clientFacts(t)
	f.GPS, f.PPS = true, true
	node := &fakeNode{facts: f}
	files := newFakeFileStore()
	m, _ := newTestManager(t, node, files, testNTPGroup, false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		m.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	require.Eventually(t, func() bool { return !m.State().Applied.IsZero() }, timeoutShort, tick)

	st := m.State()
	assert.Equal(t, timesync.RoleGPS, st.Role)
	assert.True(t, st.PPS)
	assert.True(t, st.Broadcasts)
	assert.Equal(t, 1, st.Restarts)
	assert.Empty(t, st.Err)
}

func TestManagerRun_unconfiguredMeshRecordsError(t *testing.T) {
	f := clientFacts(t)
	f.Credentials = timesync.MeshCredentials{}
	node := &fakeNode{facts: f}
	m, _ := newTestManager(t, node, newFakeFileStore(), testNTPGroup, false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		m.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	require.Eventually(t, func() bool { return m.State().Err != "" }, timeoutShort, tick)
	assert.True(t, strings.Contains(m.State().Err, "setup wizard"))
	assert.True(t, m.State().Applied.IsZero(), "nothing applied yet")
	assert.False(t, m.State().Broadcasts)
	assert.Zero(t, node.restartCount())
}

func TestManagerReconcile_dhcpOption(t *testing.T) {
	boom := errors.New("boom")

	tests := []struct {
		name        string
		changed     bool
		ensureErr   error
		reloadErr   error
		wantReloads int
		wantErr     string
	}{
		{name: "added, dnsmasq reloaded", changed: true, wantReloads: 1},
		{name: "already present, no reload", changed: false},
		{name: "ensure fails", ensureErr: boom, wantErr: "DHCP option 42"},
		{name: "reload fails", changed: true, reloadErr: boom, wantReloads: 1, wantErr: "reload dnsmasq"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node := &fakeNode{facts: clientFacts(t)}
			reloads := 0
			deps := timesync.Deps{
				Paths:        testPaths(t),
				Facts:        node.readFacts,
				Files:        newFakeFileStore(),
				EnsureServer: node.ensure,
				RestartNTPD:  node.restart,
				NTPGroupID:   func() int { return testNTPGroup },
				EnsureDHCP:   func() (bool, error) { return tc.changed, tc.ensureErr },
				ReloadDHCP: func(_ context.Context) error {
					reloads++

					return tc.reloadErr
				},
			}
			m := timesync.NewManager(zerolog.Nop(), deps, false, 0)

			_, err := m.Reconcile(context.Background())
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tc.wantReloads, reloads)
			assert.Equal(t, 1, node.restartCount(), "ntpd is configured even when DHCP fails")
		})
	}
}

// Argon2id runs once per credential set: a second reconcile with the same
// credentials reuses the key, and a credential change derives a new one.
func TestManagerReconcile_keyCachedPerCredentials(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	files := newFakeFileStore()
	m, paths := newTestManager(t, node, files, testNTPGroup, false)

	_, err := m.Reconcile(context.Background())
	require.NoError(t, err)

	first, _ := files.file(paths.Keys)

	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)

	same, _ := files.file(paths.Keys)
	assert.Equal(t, string(first.data), string(same.data))

	f := clientFacts(t)
	f.Credentials.MeshID = "other-mesh"
	node.setFacts(f)

	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)

	changed, _ := files.file(paths.Keys)
	assert.NotEqual(t, string(first.data), string(changed.data))
}

func TestManagerReconcile_failedRestartRetried(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t), restartErr: errors.New("init script failed")}
	m, _ := newTestManager(t, node, newFakeFileStore(), testNTPGroup, false)

	_, err := m.Reconcile(context.Background())
	require.Error(t, err)

	node.mu.Lock()
	node.restartErr = nil
	node.mu.Unlock()

	// Nothing changed on disk, but the restart is still owed.
	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, node.restartCount())

	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, node.restartCount(), "no restart once it succeeded")
}

func TestManagerReconcile_failedDHCPReloadRetried(t *testing.T) {
	node := &fakeNode{facts: clientFacts(t)}
	reloads, failFirst := 0, true
	added := true
	deps := timesync.Deps{
		Paths: testPaths(t), Facts: node.readFacts, Files: newFakeFileStore(),
		EnsureServer: node.ensure, RestartNTPD: node.restart, NTPGroupID: func() int { return testNTPGroup },
		EnsureDHCP: func() (bool, error) {
			changed := added
			added = false

			return changed, nil
		},
		ReloadDHCP: func(_ context.Context) error {
			reloads++

			if failFirst {
				failFirst = false

				return errors.New("dnsmasq reload failed")
			}

			return nil
		},
	}
	m := timesync.NewManager(zerolog.Nop(), deps, false, 0)

	_, err := m.Reconcile(context.Background())
	require.Error(t, err)

	_, err = m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, reloads)
}

func TestManagerReconcile_gpsdSilenceKeepsRole(t *testing.T) {
	f := clientFacts(t)
	f.GPS, f.PPS = true, true
	node := &fakeNode{facts: f}
	m, _ := newTestManager(t, node, newFakeFileStore(), testNTPGroup, false)

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, timesync.RoleGPS, params.Role)

	silent := clientFacts(t)
	silent.GPSUnknown = true
	node.setFacts(silent)

	params, err = m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.Equal(t, timesync.RoleGPS, params.Role)
	assert.True(t, params.PPS)
	assert.Equal(t, 1, node.restartCount(), "no restart for a gpsd blip")
}

func TestManagerReconcile_noDHCPPoolIsNotAnError(t *testing.T) {
	f := clientFacts(t)
	f.GPS = true
	node := &fakeNode{facts: f}
	deps := timesync.Deps{
		Paths: testPaths(t), Facts: node.readFacts, Files: newFakeFileStore(),
		EnsureServer: node.ensure, RestartNTPD: node.restart, NTPGroupID: func() int { return testNTPGroup },
		EnsureDHCP: func() (bool, error) { return false, timesync.ErrNoDHCPPool },
		ReloadDHCP: func(_ context.Context) error { return nil },
	}
	m := timesync.NewManager(zerolog.Nop(), deps, false, 0)

	_, err := m.Reconcile(context.Background())
	require.NoError(t, err)
}

func TestManagerRun_dhcpFailureStillBroadcasts(t *testing.T) {
	f := clientFacts(t)
	f.GPS = true
	node := &fakeNode{facts: f}
	deps := timesync.Deps{
		Paths: testPaths(t), Facts: node.readFacts, Files: newFakeFileStore(),
		EnsureServer: node.ensure, RestartNTPD: node.restart, NTPGroupID: func() int { return testNTPGroup },
		EnsureDHCP: func() (bool, error) { return false, errors.New("uci locked") },
		ReloadDHCP: func(_ context.Context) error { return nil },
	}
	m := runManager(t, timesync.NewManager(zerolog.Nop(), deps, false, 0))

	require.Eventually(t, func() bool { return m.State().Err != "" }, timeoutShort, tick)

	st := m.State()
	assert.True(t, st.Broadcasts, "ntpd is configured; only DHCP failed")
	assert.False(t, st.Applied.IsZero())
	assert.Contains(t, st.Err, "DHCP option 42")
	assert.NotContains(t, st.Err, "timesync:")
}

func TestManagerRun_warningsShown(t *testing.T) {
	f := clientFacts(t)
	f.Warnings = []string{"/etc/ntpd.d/gps.conf also configures the gpsd refclocks"}
	node := &fakeNode{facts: f}
	m, _ := newTestManager(t, node, newFakeFileStore(), testNTPGroup, false)
	runManager(t, m)

	require.Eventually(t, func() bool { return m.State().Err != "" }, timeoutShort, tick)
	assert.Contains(t, m.State().Err, "gps.conf")
	assert.Equal(t, 1, node.restartCount(), "a warning does not stop the configuration")
}

func TestManagerReconcile_deadPPSFallsBackToNMEA(t *testing.T) {
	f := clientFacts(t)
	f.GPS, f.PPS = true, true
	node := &fakeNode{facts: f}
	files := newFakeFileStore()
	paths := testPaths(t)
	deps := timesync.Deps{
		Paths: paths, Facts: node.readFacts, Files: files,
		EnsureServer: node.ensure, RestartNTPD: node.restart, NTPGroupID: func() int { return testNTPGroup },
		PPSReach: func(_ context.Context) (uint8, bool) { return 0, true },
		PPSGrace: time.Nanosecond,
	}
	m := timesync.NewManager(zerolog.Nop(), deps, false, 0)

	params, err := m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.True(t, params.PPS, "PPS configured first")

	params, err = m.Reconcile(context.Background())
	require.NoError(t, err)
	assert.False(t, params.PPS, "unreachable PPS dropped after the grace period")

	frag, _ := files.file(paths.Fragment)
	assert.Contains(t, string(frag.data), "server 127.127.28.0 minpoll 4 maxpoll 4\n")
	assert.NotContains(t, string(frag.data), "127.127.28.1")
}

func runManager(t *testing.T, m *timesync.Manager) *timesync.Manager {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		m.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()

		<-done
	})

	return m
}
