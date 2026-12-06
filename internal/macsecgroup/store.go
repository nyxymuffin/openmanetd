// Package macsecgroup runs MACsec group keying on a node: it stores
// group keys, writes one wpa_supplicant_macsec configuration per enabled
// group, and gives each group its own MACsec link, bridge, address and
// firewall zone.
//
// Each group is keyed by MKA in pre-shared-key mode (CAK + CKN). Members
// elect a key server among themselves; there is no central key server.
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
	// DefaultStoreDir holds one file per group. /etc/openmanetd is in
	// the openmanetd package's conffiles, so keys survive sysupgrade.
	DefaultStoreDir = "/etc/openmanetd/groupkeys"

	storeDirMode  os.FileMode = 0o700
	storeFileMode os.FileMode = 0o600

	recordPrefix = "grp"
	recordSuffix = ".json"

	// tempPrefix names in-progress writes; List removes leftovers.
	tempPrefix = ".tmp-" + recordPrefix

	// MinGroup and MaxGroup bound group numbers; they mirror the proto
	// validation on group_number.
	MinGroup = 1
	MaxGroup = 8
)

// ErrNotFound is returned when no group is stored under a number.
var ErrNotFound = errors.New("macsecgroup: group not found")

// Cipher is the MACsec cipher suite; values are wpa_supplicant's
// macsec_csindex.
type Cipher int

const (
	// CipherGCMAES128 is macsec_csindex=0.
	CipherGCMAES128 Cipher = 0
	// CipherGCMAES256 is macsec_csindex=1.
	CipherGCMAES256 Cipher = 1
)

// Record is one stored group. CAK is secret.
type Record struct {
	CreatedAt   time.Time `json:"created_at"`
	Name        string    `json:"name"`
	CKN         []byte    `json:"ckn"`
	CAK         []byte    `json:"cak"`
	GroupNumber int       `json:"group_number"`
	Cipher      Cipher    `json:"cipher"`
	Enabled     bool      `json:"enabled"`
}

// Store keeps group records as root-only files, one per group.
type Store struct {
	dir string

	mu sync.Mutex // serializes file writes and directory scans
}

// NewStore returns a store rooted at dir. The directory is created on
// first write.
func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

// List returns every stored record sorted by group number.
func (s *Store) List() ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read store dir: %w", err)
	}

	records := make([]Record, 0, len(entries))

	for _, e := range entries {
		// A temp file left by a crash mid-Put holds a CAK; drop it.
		if strings.HasPrefix(e.Name(), tempPrefix) {
			_ = os.Remove(filepath.Join(s.dir, e.Name())) // best effort; retried on the next List

			continue
		}

		n, ok := groupFromFileName(e.Name())
		if !ok {
			continue
		}

		rec, err := s.readLocked(n)
		if err != nil {
			return nil, err
		}

		records = append(records, rec)
	}

	slices.SortFunc(records, func(a, b Record) int { return a.GroupNumber - b.GroupNumber })

	return records, nil
}

// Get returns the record for group n, or ErrNotFound.
func (s *Store) Get(n int) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.readLocked(n)
}

// Put writes rec atomically (temp file + rename), replacing any record
// with the same group number.
func (s *Store) Put(rec Record) error {
	if rec.GroupNumber < MinGroup || rec.GroupNumber > MaxGroup {
		return fmt.Errorf("macsecgroup: group number %d out of range", rec.GroupNumber)
	}

	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode record: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err = os.MkdirAll(s.dir, storeDirMode); err != nil {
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

	if err := os.Rename(tmpName, s.path(rec.GroupNumber)); err != nil {
		return fmt.Errorf("rename record: %w", err)
	}

	// Sync the directory so the rename survives a power cut.
	if dir, err := os.Open(s.dir); err == nil {
		_ = dir.Sync()  // best effort: the record itself is already synced
		_ = dir.Close() // read-only handle; nothing to flush
	}

	return nil
}

// Delete removes group n's record. Missing records are not an error.
func (s *Store) Delete(n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	err := os.Remove(s.path(n))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete record: %w", err)
	}

	return nil
}

func (s *Store) readLocked(n int) (Record, error) {
	data, err := os.ReadFile(s.path(n))
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, ErrNotFound
	}

	if err != nil {
		return Record{}, fmt.Errorf("read record %d: %w", n, err)
	}

	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		// json errors can quote input; report only which file is bad.
		return Record{}, fmt.Errorf("macsecgroup: record %d is corrupt", n)
	}

	if rec.GroupNumber != n {
		return Record{}, fmt.Errorf("macsecgroup: record %d names group %d", n, rec.GroupNumber)
	}

	return rec, nil
}

func (s *Store) path(n int) string {
	return filepath.Join(s.dir, recordPrefix+strconv.Itoa(n)+recordSuffix)
}

// groupFromFileName parses "grpN.json".
func groupFromFileName(name string) (int, bool) {
	body, ok := strings.CutPrefix(name, recordPrefix)
	if !ok {
		return 0, false
	}

	body, ok = strings.CutSuffix(body, recordSuffix)
	if !ok {
		return 0, false
	}

	n, err := strconv.Atoi(body)
	if err != nil || n < MinGroup || n > MaxGroup {
		return 0, false
	}

	return n, true
}
