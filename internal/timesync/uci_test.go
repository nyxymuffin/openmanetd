package timesync_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

func TestEnsureNTPServer(t *testing.T) {
	tests := []struct {
		name        string
		seed        func(*fakeConfigReader)
		wantChanged bool
	}{
		{
			name: "stock pool servers are removed and server enabled",
			seed: func(r *fakeConfigReader) {
				r.addSection("system", "timeserver", "ntp", map[string][]string{
					"enabled": {"1"}, "enable_server": {"0"},
					"server": {"0.lede.pool.ntp.org", "1.lede.pool.ntp.org"},
				})
			},
			wantChanged: true,
		},
		{
			name:        "missing section is created",
			seed:        func(_ *fakeConfigReader) {},
			wantChanged: true,
		},
		{
			name: "already configured is left alone",
			seed: func(r *fakeConfigReader) {
				r.addSection("system", "timeserver", "ntp", map[string][]string{"enabled": {"1"}, "enable_server": {"1"}})
			},
		},
		{
			name: "disabled ntp is enabled",
			seed: func(r *fakeConfigReader) {
				r.addSection("system", "timeserver", "ntp", map[string][]string{"enabled": {"0"}, "enable_server": {"1"}})
			},
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeConfigReader()
			tc.seed(r)

			files := newFakeFileStore()
			changed, err := timesync.EnsureNTPServer(r, files, filepath.Join(t.TempDir(), "saved"))
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)

			if tc.wantChanged {
				assert.Equal(t, 1, r.commitCount())
			} else {
				assert.Zero(t, r.commitCount())
			}

			v, _ := r.Get("system", "ntp", "enabled")
			assert.Equal(t, []string{"1"}, v)
			v, _ = r.Get("system", "ntp", "enable_server")
			assert.Equal(t, []string{"1"}, v)

			_, hasServers := r.Get("system", "ntp", "server")
			assert.False(t, hasServers)

			again, err := timesync.EnsureNTPServer(r, files, filepath.Join(t.TempDir(), "saved"))
			require.NoError(t, err)
			assert.False(t, again, "second call is a no-op")
		})
	}
}

func TestEnsureNTPServer_errors(t *testing.T) {
	boom := errors.New("boom")

	r := newFakeConfigReader()
	r.sectionsErr = boom
	_, err := timesync.EnsureNTPServer(r, newFakeFileStore(), filepath.Join(t.TempDir(), "saved"))
	require.ErrorIs(t, err, boom)

	r = newFakeConfigReader()
	r.commitErr = boom
	_, err = timesync.EnsureNTPServer(r, newFakeFileStore(), filepath.Join(t.TempDir(), "saved"))
	require.ErrorIs(t, err, boom)
}

// The operator's server list is saved before removal and put back on disable.
func TestNTPServers_saveAndRestore(t *testing.T) {
	r := newFakeConfigReader()
	r.addSection("system", "timeserver", "ntp", map[string][]string{
		"enabled": {"1"}, "enable_server": {"0"}, "server": {"time.example.net", "10.0.0.1"},
	})

	saved := filepath.Join(t.TempDir(), "ntp-servers.saved")
	files := timesync.DiskFiles{}

	_, err := timesync.EnsureNTPServer(r, files, saved)
	require.NoError(t, err)

	data, err := os.ReadFile(saved) //nolint:gosec // G304: test temp path
	require.NoError(t, err)
	assert.Equal(t, "time.example.net\n10.0.0.1\n", string(data))

	restored, err := timesync.RestoreNTPServers(r, files, saved)
	require.NoError(t, err)
	assert.True(t, restored)

	v, _ := r.Get("system", "ntp", "server")
	assert.Equal(t, []string{"time.example.net", "10.0.0.1"}, v)

	_, err = os.Stat(saved)
	assert.True(t, errors.Is(err, os.ErrNotExist), "saved copy removed")

	again, err := timesync.RestoreNTPServers(r, files, saved)
	require.NoError(t, err)
	assert.False(t, again, "nothing saved, nothing restored")
}

// A later EnsureNTPServer never overwrites the first saved list.
func TestNTPServers_firstSaveKept(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "ntp-servers.saved")
	require.NoError(t, os.WriteFile(saved, []byte("original.example\n"), 0o600))

	r := newFakeConfigReader()
	r.addSection("system", "timeserver", "ntp", map[string][]string{"server": {"later.example"}})

	_, err := timesync.EnsureNTPServer(r, timesync.DiskFiles{}, saved)
	require.NoError(t, err)

	data, err := os.ReadFile(saved) //nolint:gosec // G304: test temp path
	require.NoError(t, err)
	assert.Equal(t, "original.example\n", string(data))
}
