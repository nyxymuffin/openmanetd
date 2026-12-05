package timesync_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

func TestParseDrift(t *testing.T) {
	tests := []struct {
		in     string
		want   float64
		wantOK bool
	}{
		{in: "-12.345\n", want: -12.345, wantOK: true},
		{in: "3.1 0.002\n", want: 3.1, wantOK: true},
		{in: "0.000", want: 0, wantOK: true},
		{in: "", wantOK: false},
		{in: "abc", wantOK: false},
		{in: "NaN", wantOK: false},
		{in: "600", wantOK: false},
		{in: "-500.0", want: -500, wantOK: true},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, ok := timesync.ParseDrift([]byte(tc.in))
			assert.Equal(t, tc.wantOK, ok)
			assert.InDelta(t, tc.want, got, 1e-9)
		})
	}
}

func driftPaths(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()

	return filepath.Join(dir, "var", "ntp.drift"), filepath.Join(dir, "etc", "ntp.drift")
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path) //nolint:gosec // G304: test temp path
	require.NoError(t, err)

	return string(data)
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
}

func TestSeedDrift(t *testing.T) {
	tests := []struct {
		name        string
		existing    string
		persisted   string
		wantChanged bool
		want        string
	}{
		{name: "nothing anywhere seeds zero", wantChanged: true, want: "0.000\n"},
		{name: "persisted copy restored", persisted: "-23.456 0.001\n", wantChanged: true, want: "-23.456\n"},
		{name: "corrupt persisted copy seeds zero", persisted: "garbage", wantChanged: true, want: "0.000\n"},
		{name: "existing drift file untouched", existing: "4.5\n", persisted: "-23.456\n", want: "4.5\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			drift, persisted := driftPaths(t)
			if tc.existing != "" {
				writeFile(t, drift, tc.existing)
			}

			if tc.persisted != "" {
				writeFile(t, persisted, tc.persisted)
			}

			changed, err := timesync.SeedDrift(timesync.DiskFiles{}, drift, persisted, -1)
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)
			assert.Equal(t, tc.want, readFile(t, drift))
		})
	}
}

func TestPersistDrift(t *testing.T) {
	tests := []struct {
		name        string
		current     string
		persisted   string
		wantChanged bool
		want        string
	}{
		{name: "first persist", current: "-23.456\n", wantChanged: true, want: "-23.456\n"},
		{name: "small change skipped", current: "-23.9\n", persisted: "-23.456\n", want: "-23.456\n"},
		{name: "change of 1 ppm or more written", current: "-24.5\n", persisted: "-23.456\n", wantChanged: true, want: "-24.500\n"},
		{name: "no drift file", persisted: "1.0\n", want: "1.0\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			drift, persisted := driftPaths(t)
			if tc.current != "" {
				writeFile(t, drift, tc.current)
			}

			if tc.persisted != "" {
				writeFile(t, persisted, tc.persisted)
			}

			changed, err := timesync.PersistDrift(timesync.DiskFiles{}, drift, persisted)
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)
			assert.Equal(t, tc.want, readFile(t, persisted))
		})
	}
}

func TestDrift_symlinksIgnored(t *testing.T) {
	drift, persisted := driftPaths(t)
	secret := filepath.Join(filepath.Dir(drift), "secret")
	writeFile(t, secret, "12.5\n")
	require.NoError(t, os.MkdirAll(filepath.Dir(persisted), 0o755))
	require.NoError(t, os.Symlink(secret, persisted))

	// A symlinked persisted copy is not trusted: seed falls back to 0 ppm.
	changed, err := timesync.SeedDrift(timesync.DiskFiles{}, drift, persisted, -1)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, "0.000\n", readFile(t, drift))

	// A symlinked live drift file is not copied to flash.
	require.NoError(t, os.Remove(drift))
	require.NoError(t, os.Symlink(secret, drift))

	other := filepath.Join(filepath.Dir(persisted), "other")
	written, err := timesync.PersistDrift(timesync.DiskFiles{}, drift, other)
	require.NoError(t, err)
	assert.False(t, written)
}
