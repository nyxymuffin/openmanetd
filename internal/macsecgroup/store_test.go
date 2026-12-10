package macsecgroup_test

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)

	return b
}

func makeRecord(t *testing.T, name string) macsecgroup.Record {
	t.Helper()

	return macsecgroup.Record{
		Name:      name,
		CKN:       randomBytes(t, 16),
		CAK:       randomBytes(t, 32),
		Cipher:    macsecgroup.CipherGCMAES128,
		CreatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
	}
}

// writeLegacy writes a numbered-group file as earlier releases did.
func writeLegacy(t *testing.T, dir string, n int, rec macsecgroup.Record) {
	t.Helper()

	data, err := json.Marshal(struct {
		macsecgroup.Record

		GroupNumber int `json:"group_number"`
	}{Record: rec, GroupNumber: n})
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "grp"+strconv.Itoa(n)+".json"), data, 0o600))
}

func TestStore_saveLoadDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := macsecgroup.NewStore(dir)

	_, err := s.Load()
	require.ErrorIs(t, err, macsecgroup.ErrNotFound, "missing dir reads as no group")

	first, second := makeRecord(t, "CT"), makeRecord(t, "TA")
	require.NoError(t, s.Save(first))
	require.NoError(t, s.Save(second))

	got, err := s.Load()
	require.NoError(t, err)
	assert.Equal(t, second, got, "a node holds one group: Save replaces")

	require.NoError(t, s.Delete())
	require.NoError(t, s.Delete(), "deleting twice is fine")

	_, err = s.Load()
	assert.ErrorIs(t, err, macsecgroup.ErrNotFound)
}

func TestStore_permissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := macsecgroup.NewStore(dir)
	require.NoError(t, s.Save(makeRecord(t, "CT")))

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())

	fi, err := os.Stat(filepath.Join(dir, "group.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temp files left behind")
}

func TestStore_loadRemovesTempFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".tmp-grp123"), []byte("half a key"), 0o600))

	_, err := macsecgroup.NewStore(dir).Load()
	require.ErrorIs(t, err, macsecgroup.ErrNotFound)

	_, err = os.Stat(filepath.Join(dir, ".tmp-grp123"))
	assert.ErrorIs(t, err, os.ErrNotExist, "a crash leftover holds a CAK")
}

func TestStore_corruptRecordHidesContent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "group.json"), []byte(`{"cak":"c2VjcmV0`), 0o600))

	_, err := macsecgroup.NewStore(dir).Load()
	require.Error(t, err)
	assert.NotErrorIs(t, err, macsecgroup.ErrNotFound)
	assert.NotContains(t, err.Error(), "c2VjcmV0")
}

func TestStore_migrateLegacy(t *testing.T) {
	t.Run("nothing to migrate", func(t *testing.T) {
		mig, err := macsecgroup.NewStore(filepath.Join(t.TempDir(), "missing")).MigrateLegacy()
		require.NoError(t, err)
		assert.Equal(t, macsecgroup.Migration{}, mig)
	})

	t.Run("one group is kept", func(t *testing.T) {
		dir := t.TempDir()
		rec := makeRecord(t, "Blue")
		rec.Enabled = true
		writeLegacy(t, dir, 3, rec)

		s := macsecgroup.NewStore(dir)
		mig, err := s.MigrateLegacy()
		require.NoError(t, err)
		assert.Equal(t, "Blue", mig.Kept)
		assert.Empty(t, mig.Erased)

		got, err := s.Load()
		require.NoError(t, err)
		assert.Equal(t, rec, got, "key, name, cipher and enabled carry over")

		_, err = os.Stat(filepath.Join(dir, "grp3.json"))
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("lowest enabled wins, the rest are erased", func(t *testing.T) {
		dir := t.TempDir()
		off, on2, on5 := makeRecord(t, "Off"), makeRecord(t, "Two"), makeRecord(t, "Five")
		on2.Enabled, on5.Enabled = true, true

		writeLegacy(t, dir, 1, off)
		writeLegacy(t, dir, 2, on2)
		writeLegacy(t, dir, 5, on5)

		s := macsecgroup.NewStore(dir)
		mig, err := s.MigrateLegacy()
		require.NoError(t, err)
		assert.Equal(t, "Two", mig.Kept)
		assert.Equal(t, []string{"Off", "Five"}, mig.Erased)

		got, err := s.Load()
		require.NoError(t, err)
		assert.Equal(t, on2.CKN, got.CKN)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1, "only group.json remains")
	})

	t.Run("lowest kept when none enabled", func(t *testing.T) {
		dir := t.TempDir()
		writeLegacy(t, dir, 4, makeRecord(t, "Four"))
		writeLegacy(t, dir, 2, makeRecord(t, "Two"))

		mig, err := macsecgroup.NewStore(dir).MigrateLegacy()
		require.NoError(t, err)
		assert.Equal(t, "Two", mig.Kept)
		assert.Equal(t, []string{"Four"}, mig.Erased)
	})

	t.Run("an existing group wins over numbered files", func(t *testing.T) {
		dir := t.TempDir()
		s := macsecgroup.NewStore(dir)
		current := makeRecord(t, "Current")
		require.NoError(t, s.Save(current))
		writeLegacy(t, dir, 1, makeRecord(t, "Old"))

		mig, err := s.MigrateLegacy()
		require.NoError(t, err)
		assert.Empty(t, mig.Kept)
		assert.Equal(t, []string{"Old"}, mig.Erased)

		got, err := s.Load()
		require.NoError(t, err)
		assert.Equal(t, current, got)
	})

	t.Run("corrupt numbered file is erased by file name", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "grp6.json"), []byte(`{"cak":"c2VjcmV0`), 0o600))

		mig, err := macsecgroup.NewStore(dir).MigrateLegacy()
		require.NoError(t, err)
		assert.Empty(t, mig.Kept)
		assert.Equal(t, []string{"grp6.json"}, mig.Erased)
	})

	t.Run("foreign files are left alone", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "grp9.json"), []byte("{}"), 0o600))

		mig, err := macsecgroup.NewStore(dir).MigrateLegacy()
		require.NoError(t, err)
		assert.Equal(t, macsecgroup.Migration{}, mig)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 2)
	})
}
