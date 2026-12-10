package meshgroup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultStoreDir holds the group file. /etc/openmanetd is in the
	// openmanetd package's conffiles, so the key survives sysupgrade.
	// It is the MACsec build's directory, so a group stored there still
	// loads.
	DefaultStoreDir = "/etc/openmanetd/groupkeys"

	storeDirMode  os.FileMode = 0o700
	storeFileMode os.FileMode = 0o600

	recordFile = "group.json"

	// previousFile holds the last group record Delete or Save replaced,
	// with the time it was replaced, so a consumer that keeps the previous
	// key for a while after a change (MIND) still has it after a restart.
	previousFile = "previous.json"

	// tempPrefix names in-progress writes; Load removes stale leftovers.
	tempPrefix = ".tmp-grp"

	// tempMaxAge is how old a temp file must be before Load treats it
	// as a crash leftover. A write takes milliseconds; a minute leaves
	// a wide margin for a slow flash write by another process.
	tempMaxAge = time.Minute
)

var (
	// ErrNotFound is returned when no group is stored.
	ErrNotFound = errors.New("meshgroup: no group stored")

	// ErrCorrupt is returned when group.json cannot be parsed or holds an
	// unusable group. It never wraps the parse error, whose text could
	// quote the file (and so the key).
	ErrCorrupt = errors.New("meshgroup: stored group is corrupt")

	// ErrExists is returned by Create when a group is already stored.
	ErrExists = errors.New("meshgroup: a group is already stored")
)

// Record is the stored group. CAK is secret; it prints redacted.
//
// On disk it is written through diskRecord, in the MACsec build's layout
// (macsecgroup.Record), so a group.json written by that build loads here
// and the other way round. The JSON tags here only shape log output:
// json.Marshal(Record) writes the CAK redacted.
// CKN and Cipher were MACsec-only: they are kept so they survive a
// load-save cycle, but nothing in ESP or MIND reads them.
type Record struct {
	CreatedAt time.Time `json:"created_at"`
	Name      string    `json:"name"`
	// CKN is the MACsec CAK name. Not secret, unused since MACsec was
	// dropped; parsed and written back unchanged.
	CKN []byte `json:"ckn"`
	CAK CAK    `json:"cak"`
	// Cipher is the MACsec cipher suite (wpa_supplicant macsec_csindex).
	// Unused since MACsec was dropped; parsed and written back unchanged.
	Cipher int `json:"cipher"`
	// Enabled is carried over from the MACsec build, where it switched
	// the group's link on. Groups created or imported here are enabled.
	Enabled bool `json:"enabled"`
}

// ID derives the record's group ID from its name (see DeriveID).
func (r Record) ID() (GroupID, error) { return DeriveID(r.Name) }

// NewRecord builds an enabled group named name with a fresh key from r
// (normally crypto/rand.Reader), created at now. It refuses a name
// DeriveID refuses.
func NewRecord(name string, r io.Reader, now time.Time) (Record, error) {
	if _, err := DeriveID(name); err != nil {
		return Record{}, err
	}

	cak, err := NewCAK(r)
	if err != nil {
		return Record{}, err
	}

	return Record{CreatedAt: now.UTC(), Name: name, CAK: cak, Enabled: true}, nil
}

// validate rejects a record no consumer can use: a bad name, a name
// deriving ID 0, or no key.
func (r Record) validate() error {
	if _, err := r.ID(); err != nil {
		return err
	}

	if r.CAK.IsZero() {
		return ErrZeroCAK
	}

	return nil
}

// Store keeps the group record as a root-only file.
//
// mu orders calls within one process only. Across processes (the daemon
// and the `openmanetd group` CLI) the store relies on the filesystem:
// every write is a temp file renamed or linked into place, Create links
// so that it cannot replace a record another process stored, and Load
// only removes temp files old enough that no live writer still owns
// them.
type Store struct {
	// now stamps a replaced record's retired_at.
	now func() time.Time
	dir string

	mu sync.Mutex // serializes file writes and directory scans
}

// NewStore returns a store rooted at dir. The directory is created on
// first write.
func NewStore(dir string) *Store {
	return NewStoreWithClock(dir, time.Now)
}

// NewStoreWithClock is NewStore with the clock that stamps a replaced
// record's retirement time.
func NewStoreWithClock(dir string, now func() time.Time) *Store {
	return &Store{dir: dir, now: now}
}

// Dir returns the store's directory.
func (s *Store) Dir() string { return s.dir }

// Load returns the stored record, ErrNotFound, or ErrCorrupt. A store
// directory or group.json that is group- or world-accessible (left by
// hand, a restore, or an older build) is tightened to 0700/0600 first;
// if that fails Load returns the error rather than use a key others can
// read.
func (s *Store) Load() (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.removeStaleTempLocked()

	path := filepath.Join(s.dir, recordFile)

	if err := tightenMode(s.dir, storeDirMode); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, ErrNotFound
		}

		return Record{}, err
	}

	if err := tightenMode(path, storeFileMode); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, ErrNotFound
		}

		return Record{}, err
	}

	return readRecord(path)
}

// readRecord reads and checks the record at path: ErrNotFound if it is
// missing, ErrCorrupt if it is unusable.
func readRecord(path string) (Record, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, ErrNotFound
	}

	if err != nil {
		return Record{}, fmt.Errorf("meshgroup: read record: %w", err)
	}

	defer clear(data)

	var disk diskRecord
	if jsonErr := json.Unmarshal(data, &disk); jsonErr != nil {
		// json errors can quote input; report only that the file is bad.
		return Record{}, ErrCorrupt
	}

	defer clear(disk.CAK)

	rec, err := disk.record()
	if err != nil {
		return Record{}, ErrCorrupt
	}

	if rec.validate() != nil {
		return Record{}, ErrCorrupt
	}

	return rec, nil
}

// LoadPrevious returns the last record Delete or Save replaced and when
// it was replaced, or ErrNotFound. A record replaced maxAge or more
// before now (wall clock) is removed and reported as ErrNotFound, so a
// retired key does not stay on disk past its use. A record stamped in
// the future (the clock went back) is kept. ErrCorrupt means the file is
// unusable; it is left for the next Delete or Save to replace.
func (s *Store) LoadPrevious(now time.Time, maxAge time.Duration) (Record, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := filepath.Join(s.dir, previousFile)

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, time.Time{}, ErrNotFound
	}

	if err != nil {
		return Record{}, time.Time{}, fmt.Errorf("meshgroup: read previous record: %w", err)
	}

	defer clear(data)

	var disk diskPrevious
	if jsonErr := json.Unmarshal(data, &disk); jsonErr != nil {
		return Record{}, time.Time{}, ErrCorrupt
	}

	defer clear(disk.CAK)

	if now.Sub(disk.RetiredAt) >= maxAge {
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return Record{}, time.Time{}, fmt.Errorf("meshgroup: remove expired previous record: %w", rmErr)
		}

		return Record{}, time.Time{}, ErrNotFound
	}

	rec, err := disk.record()
	if err != nil || rec.validate() != nil {
		return Record{}, time.Time{}, ErrCorrupt
	}

	return rec, disk.RetiredAt, nil
}

// Save writes rec atomically (temp file + rename), replacing the stored
// record. It refuses a record that Load would reject. A replaced record
// with a different key is kept as the previous record (LoadPrevious).
func (s *Store) Save(rec Record) error {
	return s.write(rec, false)
}

// Create stores rec only if no record is stored, and returns ErrExists
// otherwise. The check and the write are one atomic link(2), so two
// processes creating at once cannot both succeed. It refuses a record
// that Load would reject.
func (s *Store) Create(rec Record) error {
	return s.write(rec, true)
}

// Delete removes the stored record, keeping it as the previous record
// (LoadPrevious). A missing record is not an error; a corrupt one is
// removed without being kept.
func (s *Store) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.retireLocked(nil); err != nil {
		return err
	}

	err := os.Remove(filepath.Join(s.dir, recordFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("meshgroup: delete record: %w", err)
	}

	return nil
}

func (s *Store) write(rec Record, exclusive bool) error {
	if err := rec.validate(); err != nil {
		return err
	}

	disk := newDiskRecord(rec)
	defer clear(disk.CAK)

	data, err := json.Marshal(disk)
	if err != nil {
		return fmt.Errorf("meshgroup: encode record: %w", err)
	}

	defer clear(data)

	s.mu.Lock()
	defer s.mu.Unlock()

	if !exclusive {
		if err := s.retireLocked(&rec.CAK); err != nil {
			return err
		}
	}

	return s.writeLocked(recordFile, data, exclusive)
}

// retireLocked copies the stored record to previousFile, stamped with
// the store's clock, unless it holds the key next (the record being
// saved). A missing or corrupt record retires nothing.
func (s *Store) retireLocked(next *CAK) error {
	rec, err := readRecord(filepath.Join(s.dir, recordFile))
	if err != nil {
		return nil //nolint:nilerr // nothing usable to keep; the caller replaces or removes it
	}

	defer func() { rec.CAK = CAK{} }()

	if next != nil && rec.CAK.Equal(*next) {
		return nil
	}

	disk := diskPrevious{diskRecord: newDiskRecord(rec), RetiredAt: s.now().UTC()}
	defer clear(disk.CAK)

	data, err := json.Marshal(disk)
	if err != nil {
		return fmt.Errorf("meshgroup: encode previous record: %w", err)
	}

	defer clear(data)

	return s.writeLocked(previousFile, data, false)
}

// writeLocked writes data to a synced temp file and moves it into place:
// rename(2) to replace, or link(2) when exclusive, which fails if the
// record already exists.
func (s *Store) writeLocked(name string, data []byte, exclusive bool) error {
	if err := os.MkdirAll(s.dir, storeDirMode); err != nil {
		return fmt.Errorf("meshgroup: create store dir: %w", err)
	}

	// MkdirAll leaves an existing directory's mode alone.
	if err := tightenMode(s.dir, storeDirMode); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(s.dir, tempPrefix+"*")
	if err != nil {
		return fmt.Errorf("meshgroup: create temp record: %w", err)
	}

	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a rename; drops the temp name after a link

	if err := tmp.Chmod(storeFileMode); err != nil {
		_ = tmp.Close() // the chmod error is the one worth reporting

		return fmt.Errorf("meshgroup: chmod temp record: %w", err)
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // the write error is the one worth reporting

		return fmt.Errorf("meshgroup: write temp record: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // the sync error is the one worth reporting

		return fmt.Errorf("meshgroup: sync temp record: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("meshgroup: close temp record: %w", err)
	}

	path := filepath.Join(s.dir, name)

	if exclusive {
		if err := os.Link(tmpName, path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return ErrExists
			}

			return fmt.Errorf("meshgroup: link record: %w", err)
		}
	} else if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("meshgroup: rename record: %w", err)
	}

	// Sync the directory so the new name survives a power cut.
	if dir, err := os.Open(s.dir); err == nil {
		_ = dir.Sync()  // best effort: the record itself is already synced
		_ = dir.Close() // read-only handle; nothing to flush
	}

	return nil
}

// removeStaleTempLocked drops temp files left by a crash mid-write: they
// hold a CAK. A temp file younger than tempMaxAge may belong to another
// process writing right now (the CLI while the daemon loads), so it is
// left for a later Load.
func (s *Store) removeStaleTempLocked() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}

	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), tempPrefix) {
			continue
		}

		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < tempMaxAge {
			continue
		}

		_ = os.Remove(filepath.Join(s.dir, e.Name())) // best effort; retried on the next Load
	}
}

// tightenMode clears group and other permission bits on path, so the
// result is no wider than want. It returns an error wrapping
// os.ErrNotExist if path is missing.
func tightenMode(path string, want os.FileMode) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("meshgroup: stat %s: %w", filepath.Base(path), err)
	}

	if info.Mode().Perm()&^want == 0 {
		return nil
	}

	if err := os.Chmod(path, info.Mode().Perm()&want); err != nil {
		return fmt.Errorf("meshgroup: restrict %s permissions: %w", filepath.Base(path), err)
	}

	return nil
}

// diskRecord is group.json's layout: macsecgroup.Record's, with the CAK
// as []byte, which encoding/json writes as standard base64. It is the
// only type that marshals the key; CAK itself marshals redacted.
type diskRecord struct {
	CreatedAt time.Time `json:"created_at"`
	Name      string    `json:"name"`
	CKN       []byte    `json:"ckn"`
	CAK       []byte    `json:"cak"`
	Cipher    int       `json:"cipher"`
	Enabled   bool      `json:"enabled"`
}

// diskPrevious is previous.json's layout: a diskRecord and when it was
// replaced.
type diskPrevious struct {
	RetiredAt time.Time `json:"retired_at"`
	diskRecord
}

func newDiskRecord(rec Record) diskRecord {
	return diskRecord{
		CreatedAt: rec.CreatedAt,
		Name:      rec.Name,
		CKN:       rec.CKN,
		CAK:       rec.CAK.Bytes(),
		Cipher:    rec.Cipher,
		Enabled:   rec.Enabled,
	}
}

// record converts d, copying the CAK; a missing key stays zero for
// validate to refuse.
func (d diskRecord) record() (Record, error) {
	rec := Record{CreatedAt: d.CreatedAt, Name: d.Name, CKN: d.CKN, Cipher: d.Cipher, Enabled: d.Enabled}

	if len(d.CAK) == 0 {
		return rec, nil
	}

	key, err := CAKFromBytes(d.CAK)
	if err != nil {
		return Record{}, err
	}

	rec.CAK = key

	return rec, nil
}
