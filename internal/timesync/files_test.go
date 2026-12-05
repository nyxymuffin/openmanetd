package timesync_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

func TestDiskFiles_WriteIfChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "ntp.keys")
	files := timesync.DiskFiles{}
	gid := os.Getgid()

	changed, err := files.WriteIfChanged(path, []byte("one\n"), 0o640, gid)
	require.NoError(t, err)
	assert.True(t, changed, "new file")

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())

	changed, err = files.WriteIfChanged(path, []byte("one\n"), 0o640, gid)
	require.NoError(t, err)
	assert.False(t, changed, "same content and mode")

	changed, err = files.WriteIfChanged(path, []byte("one\n"), 0o600, gid)
	require.NoError(t, err)
	assert.True(t, changed, "mode change")

	changed, err = files.WriteIfChanged(path, []byte("two\n"), 0o600, -1)
	require.NoError(t, err)
	assert.True(t, changed, "content change")

	data, err := os.ReadFile(path) //nolint:gosec // G304: test temp path
	require.NoError(t, err)
	assert.Equal(t, "two\n", string(data))

	leftovers, err := filepath.Glob(filepath.Join(dir, "sub", ".ntp.keys.*"))
	require.NoError(t, err)
	assert.Empty(t, leftovers, "temp files are cleaned up")
}

func TestDiskFiles_Remove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	files := timesync.DiskFiles{}

	removed, err := files.Remove(path)
	require.NoError(t, err)
	assert.False(t, removed)

	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	removed, err = files.Remove(path)
	require.NoError(t, err)
	assert.True(t, removed)
}
