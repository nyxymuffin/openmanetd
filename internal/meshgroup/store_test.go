package meshgroup_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testNow = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) //nolint:gochecknoglobals // fixed test clock

func makeRecord(t *testing.T, name string) meshgroup.Record {
	t.Helper()

	rec, err := meshgroup.NewRecord(name, rand.Reader, testNow)
	require.NoError(t, err)

	return rec
}

func TestNewRecord(t *testing.T) {
	src := bytes.Repeat([]byte{0x5a}, meshgroup.CAKLen)
	rec, err := meshgroup.NewRecord("Blue", bytes.NewReader(src), testNow.In(time.FixedZone("x", 3600)))
	require.NoError(t, err)

	assert.Equal(t, "Blue", rec.Name)
	assert.Equal(t, src, rec.CAK.Bytes())
	assert.True(t, rec.Enabled)
	assert.Equal(t, testNow, rec.CreatedAt)
	assert.Equal(t, time.UTC, rec.CreatedAt.Location())
	assert.Empty(t, rec.CKN, "no MACsec CAK name for new groups")

	id, err := rec.ID()
	require.NoError(t, err)
	assert.Equal(t, "8E40", id.String())

	_, err = meshgroup.NewRecord("g56392", rand.Reader, testNow)
	require.ErrorIs(t, err, meshgroup.ErrReservedID)

	_, err = meshgroup.NewRecord("", rand.Reader, testNow)
	require.ErrorIs(t, err, meshgroup.ErrInvalidName)

	_, err = meshgroup.NewRecord("Blue", bytes.NewReader(nil), testNow)
	assert.Error(t, err)
}

func TestStore_saveLoadDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := meshgroup.NewStore(dir)
	assert.Equal(t, dir, s.Dir())

	_, err := s.Load()
	require.ErrorIs(t, err, meshgroup.ErrNotFound, "missing dir reads as no group")

	first, second := makeRecord(t, "CT"), makeRecord(t, "TA")
	require.NoError(t, s.Save(first))
	require.NoError(t, s.Save(second))

	got, err := s.Load()
	require.NoError(t, err)
	assert.Equal(t, second, got, "a node holds one group: Save replaces")

	require.NoError(t, s.Delete())
	require.NoError(t, s.Delete(), "deleting twice is fine")

	_, err = s.Load()
	assert.ErrorIs(t, err, meshgroup.ErrNotFound)
}

func TestStore_previousRecord(t *testing.T) {
	clock := testNow
	s := meshgroup.NewStoreWithClock(filepath.Join(t.TempDir(), "groupkeys"), func() time.Time { return clock })

	const maxAge = 21 * time.Minute

	_, _, err := s.LoadPrevious(testNow, maxAge)
	require.ErrorIs(t, err, meshgroup.ErrNotFound, "nothing replaced yet")

	first, second, third := makeRecord(t, "CT"), makeRecord(t, "TA"), makeRecord(t, "XB")
	require.NoError(t, s.Create(first))

	_, _, err = s.LoadPrevious(testNow, maxAge)
	require.ErrorIs(t, err, meshgroup.ErrNotFound, "Create replaces nothing")

	require.NoError(t, s.Delete())

	prev, at, err := s.LoadPrevious(testNow, maxAge)
	require.NoError(t, err)
	assert.Equal(t, first, prev, "Delete keeps the record it removes")
	assert.True(t, testNow.Equal(at))

	info, err := os.Stat(filepath.Join(s.Dir(), "previous.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the previous record holds a key")

	require.NoError(t, s.Delete(), "deleting with no group keeps the previous record")

	prev, _, err = s.LoadPrevious(testNow, maxAge)
	require.NoError(t, err)
	assert.Equal(t, first, prev)

	clock = testNow.Add(time.Minute)

	require.NoError(t, s.Create(second))
	require.NoError(t, s.Save(second))

	prev, _, err = s.LoadPrevious(clock, maxAge)
	require.NoError(t, err)
	assert.Equal(t, first, prev, "saving the same key replaces nothing")

	require.NoError(t, s.Save(third))

	prev, at, err = s.LoadPrevious(clock, maxAge)
	require.NoError(t, err)
	assert.Equal(t, second, prev, "Save keeps the record it replaces")
	assert.True(t, clock.Equal(at))

	_, _, err = s.LoadPrevious(clock.Add(-time.Hour), maxAge)
	require.NoError(t, err, "a stamp in the future is kept")

	_, _, err = s.LoadPrevious(clock.Add(maxAge), maxAge)
	require.ErrorIs(t, err, meshgroup.ErrNotFound, "expired")

	_, err = os.Stat(filepath.Join(s.Dir(), "previous.json"))
	require.ErrorIs(t, err, os.ErrNotExist, "an expired previous record is removed from disk")

	got, err := s.Load()
	require.NoError(t, err)
	assert.Equal(t, third, got)
}

func TestStore_corruptPreviousRecord(t *testing.T) {
	s := meshgroup.NewStore(t.TempDir())
	require.NoError(t, os.WriteFile(filepath.Join(s.Dir(), "previous.json"), []byte(`{"cak":"not base64`), 0o600))

	_, _, err := s.LoadPrevious(testNow, time.Hour)
	require.ErrorIs(t, err, meshgroup.ErrCorrupt)
	assert.NotContains(t, err.Error(), "not base64")
}

func TestStore_saveRefusesUnusableRecords(t *testing.T) {
	s := meshgroup.NewStore(t.TempDir())

	noKey := meshgroup.Record{Name: "Blue"}
	require.ErrorIs(t, s.Save(noKey), meshgroup.ErrZeroCAK)

	reserved := makeRecord(t, "Blue")
	reserved.Name = "g56392"
	require.ErrorIs(t, s.Save(reserved), meshgroup.ErrReservedID)

	_, err := s.Load()
	assert.ErrorIs(t, err, meshgroup.ErrNotFound, "nothing was written")
}

func TestStore_permissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := meshgroup.NewStore(dir)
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

func TestStore_loadRemovesStaleTempFiles(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, ".tmp-grp123")
	fresh := filepath.Join(dir, ".tmp-grp456")

	require.NoError(t, os.WriteFile(stale, []byte("half a key"), 0o600))
	require.NoError(t, os.WriteFile(fresh, []byte("being written"), 0o600))

	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(stale, old, old))

	_, err := meshgroup.NewStore(dir).Load()
	require.ErrorIs(t, err, meshgroup.ErrNotFound)

	_, err = os.Stat(stale)
	assert.ErrorIs(t, err, os.ErrNotExist, "a crash leftover holds a CAK")

	_, err = os.Stat(fresh)
	assert.NoError(t, err, "a fresh temp file may be another process mid-write")
}

func TestStore_create(t *testing.T) {
	s := meshgroup.NewStore(filepath.Join(t.TempDir(), "groupkeys"))

	first, second := makeRecord(t, "CT"), makeRecord(t, "TA")
	require.NoError(t, s.Create(first))
	require.ErrorIs(t, s.Create(second), meshgroup.ErrExists)

	got, err := s.Load()
	require.NoError(t, err)
	assert.Equal(t, first, got, "Create never replaces a stored group")

	entries, err := os.ReadDir(s.Dir())
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temp files left behind")

	require.ErrorIs(t, s.Create(meshgroup.Record{Name: "Blue"}), meshgroup.ErrZeroCAK)

	require.NoError(t, s.Delete())
	require.NoError(t, s.Create(second))

	got, err = s.Load()
	require.NoError(t, err)
	assert.Equal(t, second, got)
}

func TestStore_tightensPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "groupkeys")
	s := meshgroup.NewStore(dir)
	require.NoError(t, s.Save(makeRecord(t, "CT")))

	path := filepath.Join(dir, "group.json")
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.Chmod(path, 0o644))

	_, err := s.Load()
	require.NoError(t, err)

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())

	fi, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	// Save tightens an existing directory too; MkdirAll does not.
	require.NoError(t, os.Chmod(dir, 0o775))
	require.NoError(t, s.Save(makeRecord(t, "TA")))

	di, err = os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())
}

func TestStore_diskLayoutHoldsKey(t *testing.T) {
	dir := t.TempDir()
	rec := makeRecord(t, "CT")
	require.NoError(t, meshgroup.NewStore(dir).Save(rec))

	data, err := os.ReadFile(filepath.Join(dir, "group.json"))
	require.NoError(t, err)

	var disk struct {
		CAK []byte `json:"cak"`
	}
	require.NoError(t, json.Unmarshal(data, &disk))
	assert.Equal(t, rec.CAK.Bytes(), disk.CAK, "group.json stores the key as base64, as the MACsec build did")
}

func TestStore_corruptRecordHidesContent(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, meshgroup.CAKLen))

	tests := map[string]string{
		"truncated json": `{"cak":"c2VjcmV0`,
		"short key":      `{"name":"Blue","cak":"c2VjcmV0"}`,
		"no key":         `{"name":"Blue"}`,
		"bad name":       `{"name":"","cak":"` + key + `"}`,
		"reserved id":    `{"name":"g56392","cak":"` + key + `"}`,
	}

	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "group.json"), []byte(content), 0o600))

			_, err := meshgroup.NewStore(dir).Load()
			require.ErrorIs(t, err, meshgroup.ErrCorrupt)
			assert.NotContains(t, err.Error(), "c2VjcmV0")
			assert.NotContains(t, err.Error(), key)
		})
	}
}

// TestStore_loadsMACsecFile reads a group.json in the exact layout the
// MACsec build (macsecgroup.Record) wrote, and checks the MACsec-only
// fields survive a save.
func TestStore_loadsMACsecFile(t *testing.T) {
	cak := make([]byte, meshgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(0x80 + i)
	}

	ckn := bytes.Repeat([]byte{0xc0}, 16)
	created := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

	macsec := struct {
		CreatedAt time.Time `json:"created_at"`
		Name      string    `json:"name"`
		CKN       []byte    `json:"ckn"`
		CAK       []byte    `json:"cak"`
		Cipher    int       `json:"cipher"`
		Enabled   bool      `json:"enabled"`
	}{CreatedAt: created, Name: "Blue", CKN: ckn, CAK: cak, Cipher: 1, Enabled: true}

	data, err := json.Marshal(macsec)
	require.NoError(t, err)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "group.json"), data, 0o600))

	s := meshgroup.NewStore(dir)
	rec, err := s.Load()
	require.NoError(t, err)

	assert.Equal(t, "Blue", rec.Name)
	assert.Equal(t, cak, rec.CAK.Bytes())
	assert.Equal(t, ckn, rec.CKN)
	assert.Equal(t, 1, rec.Cipher)
	assert.True(t, rec.Enabled)
	assert.Equal(t, created, rec.CreatedAt)

	require.NoError(t, s.Save(rec))

	written, err := os.ReadFile(filepath.Join(dir, "group.json"))
	require.NoError(t, err)
	assert.JSONEq(t, string(data), string(written), "a load-save cycle writes the MACsec layout back")
}
