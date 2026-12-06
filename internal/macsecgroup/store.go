// Package macsecgroup runs MACsec group keying on a node: it stores the
// node's group key, writes the wpa_supplicant_macsec configuration, and
// gives the group its MACsec link, bridge, address and firewall zone.
//
// A node holds at most one group. The group is keyed by MKA in
// pre-shared-key mode (CAK + CKN), and its VLAN, MACsec port and subnet
// derive from its name (see DeriveIdentity). Members elect a key leader
// (MKA's key server) among themselves; there is no central key server.
// CAK bytes never leave this package except through Manager.Export, and
// nothing here logs them.
package macsecgroup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultStoreDir holds the group file. /etc/openmanetd is in the
	// openmanetd package's conffiles, so the key survives sysupgrade.
	DefaultStoreDir = "/etc/openmanetd/groupkeys"

	storeDirMode  os.FileMode = 0o700
	storeFileMode os.FileMode = 0o600

	recordFile = "group.json"

	// tempPrefix names in-progress writes; Load removes leftovers.
	tempPrefix = ".tmp-grp"

	// legacyPrefix and legacySuffix name the per-number files
	// ("grp1.json" to "grp8.json") of the numbered-group releases.
	legacyPrefix = "grp"
	legacySuffix = ".json"

	// LegacyMaxGroup is the highest group number those releases used.
	LegacyMaxGroup = 8
)

// ErrNotFound is returned when no group is stored.
var ErrNotFound = errors.New("macsecgroup: no group stored")

// Cipher is the MACsec cipher suite; values are wpa_supplicant's
// macsec_csindex.
type Cipher int

const (
	// CipherGCMAES128 is macsec_csindex=0.
	CipherGCMAES128 Cipher = 0
	// CipherGCMAES256 is macsec_csindex=1.
	CipherGCMAES256 Cipher = 1
)

// Record is the stored group. CAK is secret.
type Record struct {
	CreatedAt time.Time `json:"created_at"`
	Name      string    `json:"name"`
	CKN       []byte    `json:"ckn"`
	CAK       []byte    `json:"cak"`
	Cipher    Cipher    `json:"cipher"`
	Enabled   bool      `json:"enabled"`
}

// Identity derives the group's VLAN, port and subnet from its name.
func (r Record) Identity() Identity { return DeriveIdentity(r.Name) }

// legacyRecord is a numbered-group file.
type legacyRecord struct {
	Record

	GroupNumber int `json:"group_number"`
}

// Migration reports what MigrateLegacy did, by group name only.
type Migration struct {
	// Kept is the name of the group moved to the new file; empty when
	// there was nothing to move or a group was already stored.
	Kept string
	// Erased names the other numbered groups, whose keys were erased.
	Erased []string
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

// Load returns the stored record, or ErrNotFound.
func (s *Store) Load() (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.removeTempLocked()

	return s.loadLocked()
}

// Save writes rec atomically (temp file + rename), replacing the stored
// record.
func (s *Store) Save(rec Record) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode record: %w", err)
	}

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
		return fmt.Errorf("delete record: %w", err)
	}

	return nil
}

// MigrateLegacy converts the numbered-group files of earlier releases.
// When no group is stored yet it keeps one: the lowest-numbered enabled
// group, or the lowest-numbered one when none is enabled. Every other
// numbered file is erased, since a node now holds one group. A corrupt
// numbered file is erased too: it cannot be used either way.
func (s *Store) MigrateLegacy() (Migration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var mig Migration

	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return mig, nil
	}

	if err != nil {
		return mig, fmt.Errorf("read store dir: %w", err)
	}

	type found struct {
		path string
		rec  legacyRecord
		ok   bool
	}

	var legacy []found

	for _, e := range entries {
		n, ok := legacyNumber(e.Name())
		if !ok {
			continue
		}

		f := found{path: filepath.Join(s.dir, e.Name())}

		if data, readErr := os.ReadFile(f.path); readErr == nil {
			f.ok = json.Unmarshal(data, &f.rec) == nil && f.rec.GroupNumber == n
		}

		legacy = append(legacy, f)
	}

	if len(legacy) == 0 {
		return mig, nil
	}

	slices.SortFunc(legacy, func(a, b found) int { return a.rec.GroupNumber - b.rec.GroupNumber })

	keep := -1

	if _, loadErr := s.loadLocked(); errors.Is(loadErr, ErrNotFound) {
		for i, f := range legacy {
			if f.ok && (keep < 0 || (f.rec.Enabled && !legacy[keep].rec.Enabled)) {
				keep = i
			}
		}
	}

	if keep >= 0 {
		data, encErr := json.Marshal(legacy[keep].rec.Record)
		if encErr != nil {
			return mig, fmt.Errorf("encode record: %w", encErr)
		}

		if writeErr := s.writeLocked(data); writeErr != nil {
			return mig, writeErr
		}

		mig.Kept = legacy[keep].rec.Name
	}

	var errs []error

	for i, f := range legacy {
		if i != keep {
			mig.Erased = append(mig.Erased, legacyLabel(f.rec, f.ok, f.path))
		}

		if rmErr := os.Remove(f.path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove numbered group file: %w", rmErr))
		}
	}

	return mig, errors.Join(errs...)
}

func (s *Store) loadLocked() (Record, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, recordFile))
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, ErrNotFound
	}

	if err != nil {
		return Record{}, fmt.Errorf("read record: %w", err)
	}

	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		// json errors can quote input; report only that the file is bad.
		return Record{}, errors.New("macsecgroup: stored group is corrupt")
	}

	return rec, nil
}

func (s *Store) writeLocked(data []byte) error {
	if err := os.MkdirAll(s.dir, storeDirMode); err != nil {
		return fmt.Errorf("create store dir: %w", err)
	}

	tmp, err := os.CreateTemp(s.dir, tempPrefix+"*")
	if err != nil {
		return fmt.Errorf("create temp record: %w", err)
	}

	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

	if err := tmp.Chmod(storeFileMode); err != nil {
		_ = tmp.Close() // the chmod error is the one worth reporting

		return fmt.Errorf("chmod temp record: %w", err)
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // the write error is the one worth reporting

		return fmt.Errorf("write temp record: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // the sync error is the one worth reporting

		return fmt.Errorf("sync temp record: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp record: %w", err)
	}

	if err := os.Rename(tmpName, filepath.Join(s.dir, recordFile)); err != nil {
		return fmt.Errorf("rename record: %w", err)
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

// legacyNumber parses "grpN.json" for N in 1-8.
func legacyNumber(name string) (int, bool) {
	body, ok := strings.CutPrefix(name, legacyPrefix)
	if !ok {
		return 0, false
	}

	body, ok = strings.CutSuffix(body, legacySuffix)
	if !ok {
		return 0, false
	}

	n, err := strconv.Atoi(body)
	if err != nil || n < 1 || n > LegacyMaxGroup {
		return 0, false
	}

	return n, true
}

// legacyLabel names an erased numbered group for the log: its name, or
// its file name when the file was unreadable.
func legacyLabel(rec legacyRecord, ok bool, path string) string {
	if ok && rec.Name != "" {
		return rec.Name
	}

	return filepath.Base(path)
}
