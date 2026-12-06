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

func TestDiskFiles_refusesUnsafeDir(t *testing.T) {
	base := t.TempDir()

	wide := filepath.Join(base, "wide")
	require.NoError(t, os.Mkdir(wide, 0o777))
	require.NoError(t, os.Chmod(wide, 0o777)) // umask may have narrowed it

	target := filepath.Join(base, "target")
	require.NoError(t, os.Mkdir(target, 0o755))

	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(target, link))

	// A trusted service owner does not make a writable directory or a symlink safe.
	for _, files := range []timesync.DiskFiles{{}, {ServiceUIDs: []int{os.Getuid()}}} {
		for _, dir := range []string{wide, link} {
			_, err := files.WriteIfChanged(filepath.Join(dir, "f"), []byte("x"), 0o644, -1)
			require.ErrorIs(t, err, timesync.ErrUnsafeDir, dir)
		}
	}
}

func TestDiskFiles_replacesSymlinkWithSameContent(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(real, []byte("same\n"), 0o644))

	path := filepath.Join(dir, "conf")
	require.NoError(t, os.Symlink(real, path))

	changed, err := timesync.DiskFiles{}.WriteIfChanged(path, []byte("same\n"), 0o644, -1)
	require.NoError(t, err)
	assert.True(t, changed, "a symlink is replaced by a regular file")

	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
}
