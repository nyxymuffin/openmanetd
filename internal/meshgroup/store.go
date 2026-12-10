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

	// tempPrefix names in-progress writes; Load removes leftovers.
	tempPrefix = ".tmp-grp"
)

var (
	// ErrNotFound is returned when no group is stored.
	ErrNotFound = errors.New("meshgroup: no group stored")

	// ErrCorrupt is returned when group.json cannot be parsed or holds an
	// unusable group. It never wraps the parse error, whose text could
	// quote the file (and so the key).
	ErrCorrupt = errors.New("meshgroup: stored group is corrupt")
)

// Record is the stored group. CAK is secret; it prints redacted.
//
// The JSON field names are the MACsec build's (macsecgroup.Record), so a
// group.json written by that build loads here and the other way round.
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
		return ErrCAKLength
	}

	return nil
}

// Store keeps the group record as a root-only file.
type Store struct {
	dir string

	mu sync.Mutex // serializes file writes and directory scans
}

// NewStore returns a store rooted at dir. The directory is created on
// first write.
func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

// Dir returns the store's directory.
func (s *Store) Dir() string { return s.dir }

// Load returns the stored record, ErrNotFound, or ErrCorrupt.
func (s *Store) Load() (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.removeTempLocked()

	data, err := os.ReadFile(filepath.Join(s.dir, recordFile))
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, ErrNotFound
	}

	if err != nil {
		return Record{}, fmt.Errorf("meshgroup: read record: %w", err)
	}

	defer clear(data)

	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		// json errors can quote input; report only that the file is bad.
		return Record{}, ErrCorrupt
	}

	if err := rec.validate(); err != nil {
		return Record{}, ErrCorrupt
	}

	return rec, nil
}

// Save writes rec atomically (temp file + rename), replacing the stored
// record. It refuses a record that Load would reject.
func (s *Store) Save(rec Record) error {
	if err := rec.validate(); err != nil {
		return err
	}

	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("meshgroup: encode record: %w", err)
	}

	defer clear(data)

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.writeLocked(data)
}

// Delete removes the stored record. A missing record is not an error.
func (s *Store) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	err := os.Remove(filepath.Join(s.dir, recordFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("meshgroup: delete record: %w", err)
	}

	return nil
}

func (s *Store) writeLocked(data []byte) error {
	if err := os.MkdirAll(s.dir, storeDirMode); err != nil {
		return fmt.Errorf("meshgroup: create store dir: %w", err)
	}

	tmp, err := os.CreateTemp(s.dir, tempPrefix+"*")
	if err != nil {
		return fmt.Errorf("meshgroup: create temp record: %w", err)
	}

	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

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

	if err := os.Rename(tmpName, filepath.Join(s.dir, recordFile)); err != nil {
		return fmt.Errorf("meshgroup: rename record: %w", err)
	}

	// Sync the directory so the rename survives a power cut.
	if dir, err := os.Open(s.dir); err == nil {
		_ = dir.Sync()  // best effort: the record itself is already synced
		_ = dir.Close() // read-only handle; nothing to flush
	}

	return nil
}

// removeTempLocked drops temp files left by a crash mid-write: they hold
// a CAK.
func (s *Store) removeTempLocked() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}

	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			_ = os.Remove(filepath.Join(s.dir, e.Name())) // best effort; retried on the next Load
		}
	}
}
