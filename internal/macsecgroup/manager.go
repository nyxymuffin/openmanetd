package macsecgroup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
)

const (
	cknLen = 16
	cakLen = 32

	// startGrace is how long an unreachable supplicant reads as
	// STARTING rather than FAILED after the group was started.
	startGrace = 30 * time.Second
)

var (
	// ErrGroupInUse: Generate on a group number already stored.
	ErrGroupInUse = errors.New("macsecgroup: group number already in use")
	// ErrCKNElsewhere: Apply check 1, the CKN is stored under another number.
	ErrCKNElsewhere = errors.New("macsecgroup: key already stored under another group number")
	// ErrKeyMismatch: Apply check 2, same CKN but different CAK or cipher.
	ErrKeyMismatch = errors.New("macsecgroup: payload reuses a stored key name with different key material")
)

// ConflictError is Apply check 4: another key is stored at the group
// number and replace was not requested. It names the stored group by
// name and fingerprint, never by key bytes.
type ConflictError struct {
	Name        string
	Fingerprint string
	GroupNumber int
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("macsecgroup: group %d already holds %q (fingerprint %s)", e.GroupNumber, e.Name, e.Fingerprint)
}

// State is the coarse runtime state of one group.
type State int

const (
	StateDisabled State = iota + 1
	StateStarting
	StateNoPeers
	StateSecured
	StateFailed
)

// Status is the live view of one group.
type Status struct {
	KeyServerMAC string
	Interface    string
	Bridge       string
	Detail       string
	State        State
	PeerCount    int
	IsKeyServer  bool
}

// Group is a stored record without its CAK, plus fingerprint and status.
type Group struct {
	CreatedAt   time.Time
	Name        string
	Fingerprint string
	CKN         []byte
	Status      Status
	GroupNumber int
	Cipher      Cipher
	Enabled     bool
}

// Manager owns every group on the node. Its exported methods are safe
// for concurrent use; mutations run one at a time.
type Manager struct {
	// Rand defaults to crypto/rand.Reader.
	Rand     io.Reader
	UCI      network.ConfigReader
	Reloader system.ServiceReloader
	Sys      System
	// Now defaults to time.Now.
	Now func() time.Time
	// Parent returns the batman-adv interface (bat0); each group runs on
	// a VLAN of it (see VLANName).
	Parent func() string
	// MeshIP returns the node's mesh IPv4, used for group addresses.
	MeshIP func() (net.IP, error)
	Store  *Store
	// sem serializes whole operations, which span UCI writes, exec
	// calls and reloads; a channel lets waiters honor ctx.
	sem     chan struct{}
	started startTimes
	// Priority defaults to DefaultMKAPriority.
	Priority int
	// DefaultCipher is used when Generate is not given one.
	DefaultCipher Cipher
	initOnce      sync.Once
}

// startTimes records when each group was last started, for the STARTING
// grace period.
type startTimes struct { //nolint:govet // fieldalignment: mu must sit directly above the map it guards (.claude/rules/concurrency.md).
	mu sync.Mutex // protects the field below
	at map[int]time.Time
}

func (s *startTimes) set(n int, t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.at == nil {
		s.at = make(map[int]time.Time, MaxGroup)
	}

	s.at[n] = t
}

func (s *startTimes) clear(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.at, n)
}

func (s *startTimes) get(n int) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	t, ok := s.at[n]

	return t, ok
}

func (m *Manager) init() {
	m.initOnce.Do(func() {
		m.sem = make(chan struct{}, 1) // one operation at a time
	})
}

func (m *Manager) lock(ctx context.Context) error {
	m.init()

	select {
	case m.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait for group operation: %w", ctx.Err())
	}
}

func (m *Manager) unlock() { <-m.sem }

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}

	return time.Now()
}

func (m *Manager) priority() int {
	if m.Priority > 0 {
		return m.Priority
	}

	return DefaultMKAPriority
}

func (m *Manager) random(n int) ([]byte, error) {
	r := m.Rand
	if r == nil {
		r = rand.Reader
	}

	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}

	return b, nil
}

// Generate creates group n with fresh key material and stores it.
func (m *Manager) Generate(ctx context.Context, name string, n int, cipher *Cipher, enable bool) (Group, error) {
	if err := m.lock(ctx); err != nil {
		return Group{}, err
	}
	defer m.unlock()

	if _, err := m.Store.Get(n); err == nil {
		return Group{}, ErrGroupInUse
	} else if !errors.Is(err, ErrNotFound) {
		return Group{}, err
	}

	ckn, err := m.random(cknLen)
	if err != nil {
		return Group{}, err
	}

	cak, err := m.random(cakLen)
	if err != nil {
		return Group{}, err
	}

	rec := Record{
		Name:        name,
		GroupNumber: n,
		CKN:         ckn,
		CAK:         cak,
		Cipher:      m.DefaultCipher,
		CreatedAt:   m.now().UTC(),
		Enabled:     enable,
	}
	if cipher != nil {
		rec.Cipher = *cipher
	}

	if err := m.Store.Put(rec); err != nil {
		return Group{}, err
	}

	if enable {
		if err := m.start(ctx, rec); err != nil {
			return Group{}, err
		}
	}

	return m.describe(ctx, rec), nil
}

// List returns every group with live status, sorted by group number.
func (m *Manager) List(ctx context.Context) ([]Group, error) {
	recs, err := m.Store.List()
	if err != nil {
		return nil, err
	}

	groups := make([]Group, 0, len(recs))
	for _, rec := range recs {
		groups = append(groups, m.describe(ctx, rec))
	}

	return groups, nil
}

// Export returns group n's full record, CAK included. It is the only
// method that hands out key material.
func (m *Manager) Export(n int) (Record, error) {
	return m.Store.Get(n)
}

// Apply stores rec from a scanned payload. Checks run in order and the
// first match wins (see GroupKeyService.ApplyGroupKey).
func (m *Manager) Apply(ctx context.Context, rec Record, enable, replace bool) (Group, error) {
	if err := m.lock(ctx); err != nil {
		return Group{}, err
	}
	defer m.unlock()

	recs, err := m.Store.List()
	if err != nil {
		return Group{}, err
	}

	var stored *Record

	for i := range recs {
		r := &recs[i]
		// Check 1: the CKN lives under another group number.
		if bytes.Equal(r.CKN, rec.CKN) && r.GroupNumber != rec.GroupNumber {
			return Group{}, ErrCKNElsewhere
		}

		if r.GroupNumber == rec.GroupNumber {
			stored = r
		}
	}

	if stored == nil {
		// Check 6: nothing at this number.
		return m.storeAndMaybeStart(ctx, rec, enable)
	}

	if bytes.Equal(stored.CKN, rec.CKN) {
		// Check 2: same name, different material.
		if !bytes.Equal(stored.CAK, rec.CAK) || stored.Cipher != rec.Cipher {
			return Group{}, ErrKeyMismatch
		}

		// Check 3: idempotent re-scan. enable can start, never stop.
		if enable && !stored.Enabled {
			stored.Enabled = true
			if err := m.Store.Put(*stored); err != nil {
				return Group{}, err
			}

			if err := m.start(ctx, *stored); err != nil {
				return Group{}, err
			}
		}

		return m.describe(ctx, *stored), nil
	}

	// Check 4: another key at this number, no replace.
	if !replace {
		fp, _ := groupkey.Fingerprint(stored.CAK) // stored CAKs are never empty

		return Group{}, &ConflictError{GroupNumber: stored.GroupNumber, Name: stored.Name, Fingerprint: fp}
	}

	// Check 5: rotation. Stop the old group fully (its link may use a
	// different cipher), then store and start the new one.
	if stored.Enabled {
		if err := m.stop(ctx, stored.GroupNumber); err != nil {
			return Group{}, err
		}
	}

	return m.storeAndMaybeStart(ctx, rec, enable || stored.Enabled)
}

func (m *Manager) storeAndMaybeStart(ctx context.Context, rec Record, enable bool) (Group, error) {
	rec.Enabled = enable
	if err := m.Store.Put(rec); err != nil {
		return Group{}, err
	}

	if enable {
		if err := m.start(ctx, rec); err != nil {
			return Group{}, err
		}
	}

	return m.describe(ctx, rec), nil
}

// SetEnabled starts or stops group n.
func (m *Manager) SetEnabled(ctx context.Context, n int, enabled bool) (Group, error) {
	if err := m.lock(ctx); err != nil {
		return Group{}, err
	}
	defer m.unlock()

	rec, err := m.Store.Get(n)
	if err != nil {
		return Group{}, err
	}

	rec.Enabled = enabled
	if err = m.Store.Put(rec); err != nil {
		return Group{}, err
	}

	if enabled {
		err = m.start(ctx, rec)
	} else {
		err = m.stop(ctx, n)
	}

	if err != nil {
		return Group{}, err
	}

	return m.describe(ctx, rec), nil
}

// Delete stops group n and erases its key.
func (m *Manager) Delete(ctx context.Context, n int) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()

	rec, err := m.Store.Get(n)
	if err != nil {
		return err
	}

	if rec.Enabled {
		if err := m.stop(ctx, n); err != nil {
			return err
		}
	}

	return m.Store.Delete(n)
}

// Reconcile brings the node in line with the store: called once at
// daemon start, since supplicant configs live on tmpfs.
func (m *Manager) Reconcile(ctx context.Context) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()

	recs, err := m.Store.List()
	if err != nil {
		return err
	}

	var errs []error

	for _, rec := range recs {
		if rec.Enabled {
			errs = append(errs, m.start(ctx, rec))
		} else {
			errs = append(errs, m.stop(ctx, rec.GroupNumber))
		}
	}

	return errors.Join(errs...)
}

// start creates the VLAN, the MACsec link, bridge, address and zone,
// then the supplicant. The link must exist before the supplicant so
// hostap adopts it.
func (m *Manager) start(ctx context.Context, rec Record) error {
	n := rec.GroupNumber
	vlan := VLANName(m.Parent(), n)

	if err := m.Sys.CreateVLAN(ctx, m.Parent(), vlan, VLANID(n)); err != nil {
		return fmt.Errorf("create vlan for group %d: %w", n, err)
	}

	if err := m.Sys.CreateLink(ctx, vlan, LinkName(n), n, rec.Cipher); err != nil {
		return fmt.Errorf("create link for group %d: %w", n, err)
	}

	meshIP, err := m.MeshIP()
	if err != nil {
		return fmt.Errorf("mesh address: %w", err)
	}

	addr, err := GroupAddress(meshIP, n)
	if err != nil {
		return err
	}

	if err := ApplyGroupNetwork(m.UCI, n, addr); err != nil {
		return fmt.Errorf("group %d network: %w", n, err)
	}

	if err := m.Sys.WriteSupplicantConfig(n, vlan, RenderConfig(rec, m.priority())); err != nil {
		return fmt.Errorf("group %d supplicant config: %w", n, err)
	}

	if err := m.reload(ctx); err != nil {
		return err
	}

	m.started.set(n, m.now())

	return nil
}

// stop removes the supplicant first (so it cannot recreate the link),
// then the link, bridge, address and zone.
func (m *Manager) stop(ctx context.Context, n int) error {
	if err := m.Sys.RemoveSupplicantConfig(n); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("reload %s: %w", SupplicantService, err)
	}

	if err := m.Sys.DeleteLink(ctx, LinkName(n)); err != nil {
		return fmt.Errorf("delete link for group %d: %w", n, err)
	}

	if err := m.Sys.DeleteLink(ctx, VLANName(m.Parent(), n)); err != nil {
		return fmt.Errorf("delete vlan for group %d: %w", n, err)
	}

	if err := RemoveGroupNetwork(m.UCI, n); err != nil {
		return fmt.Errorf("group %d network: %w", n, err)
	}

	m.started.clear(n)

	return m.reloadNetwork(ctx)
}

func (m *Manager) reload(ctx context.Context) error {
	if err := m.reloadNetwork(ctx); err != nil {
		return err
	}

	if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
		return fmt.Errorf("reload %s: %w", SupplicantService, err)
	}

	return nil
}

func (m *Manager) reloadNetwork(ctx context.Context) error {
	for _, svc := range []string{"network", "firewall"} {
		if err := m.Reloader.Reload(ctx, svc); err != nil {
			return fmt.Errorf("reload %s: %w", svc, err)
		}
	}

	return nil
}

// describe builds the public view of rec with its live status.
func (m *Manager) describe(ctx context.Context, rec Record) Group {
	fp, _ := groupkey.Fingerprint(rec.CAK) // an empty CAK gives "", shown as unknown

	return Group{
		Name:        rec.Name,
		GroupNumber: rec.GroupNumber,
		CKN:         rec.CKN,
		Fingerprint: fp,
		Cipher:      rec.Cipher,
		CreatedAt:   rec.CreatedAt,
		Enabled:     rec.Enabled,
		Status:      m.status(ctx, rec),
	}
}

func (m *Manager) status(ctx context.Context, rec Record) Status {
	n := rec.GroupNumber
	st := Status{Interface: LinkName(n), Bridge: BridgeName(n)}

	if !rec.Enabled {
		st.State = StateDisabled

		return st
	}

	out, err := m.Sys.SupplicantStatus(ctx, n, VLANName(m.Parent(), n))
	if err != nil {
		at, ok := m.started.get(n)

		if ok && m.now().Sub(at) < startGrace {
			st.State = StateStarting

			return st
		}

		st.State = StateFailed
		st.Detail = "supplicant is not responding"

		return st
	}

	kay := ParseStatus(out)
	st.PeerCount = kay.LivePeers
	st.IsKeyServer = kay.IsKeyServer
	st.KeyServerMAC = kay.KeyServerMAC

	switch {
	case kay.Failed:
		st.State = StateFailed
		st.Detail = "MKA reported a failure"
	case !kay.Active:
		st.State = StateStarting
	case kay.LivePeers == 0:
		st.State = StateNoPeers
	case kay.Secured:
		st.State = StateSecured
	default:
		st.State = StateStarting
	}

	return st
}
