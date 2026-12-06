package macsecgroup_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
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

func makeRecord(t *testing.T, n int) macsecgroup.Record {
	t.Helper()

	return macsecgroup.Record{
		Name:        "Team",
		GroupNumber: n,
		CKN:         randomBytes(t, 16),
		CAK:         randomBytes(t, 32),
		Cipher:      macsecgroup.CipherGCMAES128,
		CreatedAt:   time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
	}
}

func TestStore_putGetListDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := macsecgroup.NewStore(dir)

	recs, err := s.List()
	require.NoError(t, err)
	assert.Empty(t, recs, "missing dir lists as empty")

	r3, r1 := makeRecord(t, 3), makeRecord(t, 1)
	require.NoError(t, s.Put(r3))
	require.NoError(t, s.Put(r1))

	got, err := s.Get(3)
	require.NoError(t, err)
	assert.Equal(t, r3, got)

	recs, err = s.List()
	require.NoError(t, err)
	require.Len(t, recs, 2)
	assert.Equal(t, 1, recs[0].GroupNumber, "sorted by group number")

	require.NoError(t, s.Delete(3))
	require.NoError(t, s.Delete(3), "deleting twice is fine")

	_, err = s.Get(3)
	assert.ErrorIs(t, err, macsecgroup.ErrNotFound)
}

func TestStore_permissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := macsecgroup.NewStore(dir)
	require.NoError(t, s.Put(makeRecord(t, 2)))

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())

	fi, err := os.Stat(filepath.Join(dir, "grp2.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temp files left behind")
}

func TestStore_rejectsOutOfRange(t *testing.T) {
	s := macsecgroup.NewStore(t.TempDir())

	for _, n := range []int{0, 9} {
		assert.Error(t, s.Put(makeRecord(t, n)))
	}
}

func TestStore_ignoresForeignFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "grp9.json"), []byte("{}"), 0o600))

	recs, err := macsecgroup.NewStore(dir).List()
	require.NoError(t, err)
	assert.Empty(t, recs)
}

func TestStore_corruptRecordHidesContent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "grp1.json"), []byte(`{"cak":"c2VjcmV0`), 0o600))

	_, err := macsecgroup.NewStore(dir).Get(1)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "c2VjcmV0")
}

func TestStore_mismatchedGroupNumber(t *testing.T) {
	dir := t.TempDir()
	s := macsecgroup.NewStore(dir)
	require.NoError(t, s.Put(makeRecord(t, 4)))
	require.NoError(t, os.Rename(filepath.Join(dir, "grp4.json"), filepath.Join(dir, "grp5.json")))

	_, err := s.Get(5)
	assert.Error(t, err)
}
