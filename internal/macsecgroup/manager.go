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

	// maxNameLen mirrors the proto's name max_len.
	maxNameLen = 32

	// startGrace is how long an unreachable supplicant reads as
	// STARTING rather than FAILED after the group was started.
	startGrace = 30 * time.Second

	// opTimeout bounds one operation's commands and reloads, so a hung
	// init script cannot hold the operation slot forever.
	opTimeout = 2 * time.Minute
)

var (
	// ErrInvalid: a record fails the same checks the proto rules apply.
	ErrInvalid = errors.New("macsecgroup: invalid group")
	// ErrStartFailed: the group is stored but could not start, so it was
	// torn down and stored disabled.
	ErrStartFailed = errors.New("macsecgroup: group stored but could not start; it is disabled")
	// ErrKeyMismatch: Apply check 1, same CKN but a different name, CAK
	// or cipher.
	ErrKeyMismatch = errors.New("macsecgroup: payload reuses the stored key name with different key material")
)

// ConflictError is returned when the node already holds another group
// and replace was not requested (Generate, or Apply check 3). It names
// the stored group by name and fingerprint, never by key bytes.
type ConflictError struct {
	Name        string
	Fingerprint string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("macsecgroup: this node is already in group %q (fingerprint %s)", e.Name, e.Fingerprint)
}

// State is the coarse runtime state of the group.
type State int

const (
	StateDisabled State = iota + 1
	StateStarting
	StateNoPeers
	StateSecured
	StateFailed
)

// Status is the live view of the group.
type Status struct {
	KeyServerMAC string
	Interface    string
	Bridge       string
	Detail       string
	State        State
	PeerCount    int
	IsKeyServer  bool
}

// Group is the stored record without its CAK, plus its identity,
// fingerprint and status.
type Group struct {
	CreatedAt   time.Time
	Name        string
	Fingerprint string
	Subnet      string
	ID          string
	CKN         []byte
	Status      Status
	VLAN        int
	Cipher      Cipher
	Enabled     bool
}

// Manager owns the node's group. Its exported methods are safe for
// concurrent use; mutations run one at a time.
type Manager struct {
	// Rand defaults to crypto/rand.Reader.
	Rand io.Reader
	// UCI returns a fresh network/firewall reader for one operation.
	UCI      func() network.ConfigReader
	Reloader system.ServiceReloader
	Sys      System
	// Now defaults to time.Now.
	Now func() time.Time
	// Parent returns the batman-adv interface (bat0); the group runs on a
	// VLAN of it (see VLANName).
	Parent func() string
	// MeshBridge returns the mesh bridge (br-ahwlan). While the group
	// runs, its link replaces Parent among the bridge's ports.
	MeshBridge func() string
	// MeshNet returns the mesh bridge's IPv4 network, reported as the
	// group's subnet. Nil, or an error, reports none.
	MeshNet func() (*net.IPNet, error)
	// Warn receives degraded-but-working conditions (a group MTU below
	// 1500). Nil drops them.
	Warn  func(msg string)
	Store *Store
	// ESP, when set, carries the group with ESP between mesh nodes instead
	// of MACsec (see ESPRunner). MACsec leftovers are removed on start.
	ESP *ESPSettings
	// sem serializes whole operations, which span UCI writes, exec
	// calls and reloads; a channel lets waiters honor ctx.
	sem     chan struct{}
	started startTime
	// Priority defaults to DefaultMKAPriority.
	Priority int
	// DefaultCipher is used when Generate is not given one.
	DefaultCipher Cipher
	initOnce      sync.Once
}

// startTime records when the group was last started, for the STARTING
// grace period.
type startTime struct {
	at time.Time

	mu sync.Mutex // protects at
}

func (s *startTime) set(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.at = t
}

func (s *startTime) clear() { s.set(time.Time{}) }

func (s *startTime) get() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.at, !s.at.IsZero()
}

func (m *Manager) init() {
	m.initOnce.Do(func() {
		m.sem = make(chan struct{}, 1) // one operation at a time
	})
}

// begin waits for the operation slot (honoring ctx while waiting), then
// returns a context for the work that a client disconnect cannot cancel:
// an exec killed halfway would leave a VLAN without its link or UCI
// committed but never reloaded. opTimeout still bounds a hung command.
func (m *Manager) begin(ctx context.Context) (context.Context, func(), error) {
	m.init()

	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("wait for group operation: %w", ctx.Err())
	}

	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)

	return opCtx, func() { cancel(); <-m.sem }, nil
}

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

// validate re-checks what the proto rules already enforce at the API, so
// a record from any caller is safe to store and render into a config.
func validate(rec Record) error {
	switch {
	case rec.Name == "" || len(rec.Name) > maxNameLen || !printableASCII(rec.Name):
		return fmt.Errorf("%w: name must be 1-%d printable ASCII characters", ErrInvalid, maxNameLen)
	case len(rec.CKN) != cknLen:
		return fmt.Errorf("%w: key name must be %d bytes", ErrInvalid, cknLen)
	case len(rec.CAK) != cakLen:
		return fmt.Errorf("%w: key must be %d bytes", ErrInvalid, cakLen)
	case rec.Cipher != CipherGCMAES128 && rec.Cipher != CipherGCMAES256:
		return fmt.Errorf("%w: unknown cipher %d", ErrInvalid, rec.Cipher)
	}

	return nil
}

func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}

	return true
}

// load returns the stored record; ok is false when none is stored.
func (m *Manager) load() (Record, bool, error) {
	rec, err := m.Store.Load()
	if errors.Is(err, ErrNotFound) {
		return Record{}, false, nil
	}

	if err != nil {
		return Record{}, false, err
	}

	return rec, true, nil
}

func conflict(stored Record) *ConflictError {
	fp, _ := groupkey.Fingerprint(stored.CAK) // stored CAKs are never empty

	return &ConflictError{Name: stored.Name, Fingerprint: fp}
}

// Generate creates a group with fresh key material and stores it. When
// the node already holds a group it returns a ConflictError unless
// replace is set; the old group is then stopped and erased.
func (m *Manager) Generate(ctx context.Context, name string, cipher *Cipher, enable, replace bool) (Group, error) {
	ctx, done, err := m.begin(ctx)
	if err != nil {
		return Group{}, err
	}
	defer done()

	stored, ok, err := m.load()
	if err != nil {
		return Group{}, err
	}

	if ok && !replace {
		return Group{}, conflict(stored)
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
		Name:      name,
		CKN:       ckn,
		CAK:       cak,
		Cipher:    m.DefaultCipher,
		CreatedAt: m.now().UTC(),
	}
	if cipher != nil {
		rec.Cipher = *cipher
	}

	if err := validate(rec); err != nil {
		return Group{}, err
	}

	return m.replaceWith(ctx, stored, ok, rec, enable)
}

// Get returns the stored group with live status, or ErrNotFound.
func (m *Manager) Get(ctx context.Context) (Group, error) {
	rec, err := m.Store.Load()
	if err != nil {
		return Group{}, err
	}

	return m.describe(ctx, rec), nil
}

// Export returns the full record, CAK included. It is the only method
// that hands out key material.
func (m *Manager) Export() (Record, error) {
	return m.Store.Load()
}

// Apply stores rec from a scanned payload. Checks run in order and the
// first match wins (see GroupKeyService.ApplyGroupKey).
func (m *Manager) Apply(ctx context.Context, rec Record, enable, replace bool) (Group, error) {
	if err := validate(rec); err != nil {
		return Group{}, err
	}

	ctx, done, err := m.begin(ctx)
	if err != nil {
		return Group{}, err
	}
	defer done()

	stored, ok, err := m.load()
	if err != nil {
		return Group{}, err
	}

	if !ok {
		// Check 5: nothing stored.
		return m.storeAndMaybeStart(ctx, rec, enable)
	}

	if bytes.Equal(stored.CKN, rec.CKN) {
		// Check 1: same key name, different material or name.
		if stored.Name != rec.Name || !bytes.Equal(stored.CAK, rec.CAK) || stored.Cipher != rec.Cipher {
			return Group{}, ErrKeyMismatch
		}

		// Check 2: idempotent re-scan. enable can start, never stop.
		if enable && !stored.Enabled {
			return m.storeAndMaybeStart(ctx, stored, true)
		}

		return m.describe(ctx, stored), nil
	}

	// Check 3: another group stored, no replace.
	if !replace {
		return Group{}, conflict(stored)
	}

	// Check 4: switch groups. The new one runs if asked to or if the old
	// one was running.
	return m.replaceWith(ctx, stored, true, rec, enable || stored.Enabled)
}

// replaceWith stops the stored group (when there is one), then stores and
// maybe starts rec. The old group is torn down fully because its VLAN,
// port and cipher may all differ from the new one's. Teardown is best
// effort: start rebuilds everything it needs. A running ESP group that
// only changes its key is rekeyed in place instead (rekeyESP).
func (m *Manager) replaceWith(ctx context.Context, stored Record, haveStored bool, rec Record, enable bool) (Group, error) {
	if haveStored && enable && m.rekeyESP(stored, rec) {
		rec.Enabled = true
		if err := m.Store.Save(rec); err != nil {
			return Group{}, err
		}

		return m.describe(ctx, rec), nil
	}

	var stopErr error
	if haveStored && (stored.Enabled || m.present(stored)) {
		stopErr = m.stop(ctx, stored)
	}

	g, err := m.storeAndMaybeStart(ctx, rec, enable)
	if err != nil {
		return Group{}, errors.Join(err, stopErr)
	}

	return g, nil
}

// storeAndMaybeStart stores rec and, when enable is set, starts it. A
// failed start is rolled back: the group is torn down and stored
// disabled, so it is never "enabled" with half its pieces in place.
func (m *Manager) storeAndMaybeStart(ctx context.Context, rec Record, enable bool) (Group, error) {
	if err := validate(rec); err != nil {
		return Group{}, err
	}

	rec.Enabled = enable
	if err := m.Store.Save(rec); err != nil {
		return Group{}, err
	}

	if enable {
		if err := m.startOrDisable(ctx, &rec); err != nil {
			return Group{}, err
		}
	}

	return m.describe(ctx, rec), nil
}

func (m *Manager) startOrDisable(ctx context.Context, rec *Record) error {
	startErr := m.start(ctx, *rec)
	if startErr == nil {
		return nil
	}

	stopErr := m.stop(ctx, *rec)

	rec.Enabled = false
	saveErr := m.Store.Save(*rec)

	return errors.Join(fmt.Errorf("%w: %w", ErrStartFailed, startErr), stopErr, saveErr)
}

// SetEnabled starts or stops the group.
func (m *Manager) SetEnabled(ctx context.Context, enabled bool) (Group, error) {
	ctx, done, err := m.begin(ctx)
	if err != nil {
		return Group{}, err
	}
	defer done()

	rec, err := m.Store.Load()
	if err != nil {
		return Group{}, err
	}

	if enabled {
		return m.storeAndMaybeStart(ctx, rec, true)
	}

	rec.Enabled = false
	if err := m.Store.Save(rec); err != nil {
		return Group{}, err
	}

	if err := m.stop(ctx, rec); err != nil {
		return Group{}, err
	}

	return m.describe(ctx, rec), nil
}

// Delete stops the group and erases its key. The key is erased even when
// teardown fails; the error then reports what was left behind.
func (m *Manager) Delete(ctx context.Context) error {
	ctx, done, err := m.begin(ctx)
	if err != nil {
		return err
	}
	defer done()

	rec, err := m.Store.Load()
	if err != nil {
		return err
	}

	stopErr := m.stop(ctx, rec)

	if err := m.Store.Delete(); err != nil {
		return errors.Join(err, stopErr)
	}

	if stopErr != nil {
		return fmt.Errorf("group key erased, cleanup incomplete: %w", stopErr)
	}

	return nil
}

// Reconcile brings the node in line with the store after a daemon start
// (supplicant configs live on tmpfs). An enabled group is started and
// stays enabled on failure, so a retry can bring it up once the mesh has
// its address. A disabled group is only torn down if something of it is
// actually present. Leftovers of numbered groups are removed first.
func (m *Manager) Reconcile(ctx context.Context) error {
	ctx, done, err := m.begin(ctx)
	if err != nil {
		return err
	}
	defer done()

	legacyErr := m.removeLegacy(ctx)

	rec, ok, err := m.load()
	if err != nil {
		return errors.Join(err, legacyErr)
	}

	switch {
	case !ok:
	case rec.Enabled:
		err = m.start(ctx, rec)
	case m.present(rec):
		err = m.stop(ctx, rec)
	}

	return errors.Join(legacyErr, err)
}

// removeLegacy tears down what earlier group layouts left on the node:
// numbered groups 1-8 (supplicant configs, links, VLANs, UCI sections) and
// the separate group bridge's UCI sections (grp, br_grp). It does nothing, and
// reloads nothing, when none of it is present.
func (m *Manager) removeLegacy(ctx context.Context) error {
	var (
		errs        []error
		legacyLinks bool
	)

	for n := 1; n <= LegacyMaxGroup; n++ {
		name := LegacyNetworkName(n)
		if m.Sys.LinkExists(LegacyLinkName(n)) || m.Sys.LinkExists(LegacyVLANName(m.Parent(), n)) {
			legacyLinks = true
		}

		if err := m.Sys.RemoveSupplicantConfig(name); err != nil {
			errs = append(errs, err)
		}
	}

	if legacyLinks {
		if err := m.Reloader.Reload(ctx, SupplicantService); err != nil {
			errs = append(errs, fmt.Errorf("reload %s: %w", SupplicantService, err))
		}

		for n := 1; n <= LegacyMaxGroup; n++ {
			errs = append(errs,
				m.Sys.DeleteLink(ctx, LegacyLinkName(n)),
				m.Sys.DeleteLink(ctx, LegacyVLANName(m.Parent(), n)))
		}
	}

	removed, err := RemoveLegacyGroupNetworks(m.UCI())
	errs = append(errs, err)

	if removed || legacyLinks {
		errs = append(errs, m.reloadNetwork(ctx))
	}

	return errors.Join(errs...)
}

// present reports whether any piece of rec's group exists on the node.
func (m *Manager) present(rec Record) bool {
	if m.ESP != nil && m.ESP.Runner.Stats().Running {
		return true
	}

	return m.macsecPresent(rec)
}

// macsecPresent reports whether any piece of rec's MACsec group exists.
func (m *Manager) macsecPresent(rec Record) bool {
	return m.Sys.LinkExists(LinkName) ||
		m.Sys.LinkExists(VLANName(m.Parent(), rec.Identity())) ||
		MeshBridgeHasGroup(m.UCI(), m.MeshBridge())
}

const (
	// groupMTU is what the group link should carry: a full Ethernet
	// payload, so devices behind the radio need no MTU change.
	groupMTU = 1500

	// macsecOverhead is the SecTAG with SCI (16 bytes) plus the ICV (16).
	// The VLAN tag adds nothing: bat0 carries it outside its MTU.
	macsecOverhead = 32
)

// raiseMTU tries to give the group link a 1500-byte MTU by raising the
// batman-adv interface and the VLAN to 1532 (batman-adv fragments over
// the radio links as needed). A kernel that refuses leaves the group on
// a smaller MTU; that is reported through Warn, not as a failure, since
// the group still works for traffic that fits.
func (m *Manager) raiseMTU(ctx context.Context, parent, vlan string) {
	want := groupMTU + macsecOverhead

	for _, dev := range []string{parent, vlan} {
		cur, err := m.Sys.LinkMTU(dev)
		if err != nil || cur >= want {
			continue
		}

		if err := m.Sys.SetMTU(ctx, dev, want); err != nil {
			m.warn(fmt.Sprintf("could not raise %s MTU to %d (%v); the group carries %d-byte packets",
				dev, want, err, cur-macsecOverhead))

			return
		}
	}

	if cur, err := m.Sys.LinkMTU(LinkName); err == nil && cur < groupMTU {
		if err := m.Sys.SetMTU(ctx, LinkName, groupMTU); err != nil {
			m.warn(fmt.Sprintf("could not raise %s MTU to %d (%v); the group carries %d-byte packets",
				LinkName, groupMTU, err, cur))
		}
	}
}

func (m *Manager) warn(msg string) {
	if m.Warn != nil {
		m.Warn(msg)
	}
}

// start creates the VLAN and the MACsec link, writes the supplicant
// config, then swaps the link into the mesh bridge in place of bat0. The
// link must exist before the supplicant so hostap adopts it.
func (m *Manager) start(ctx context.Context, rec Record) error {
	if m.ESP != nil {
		return m.startESP(ctx, rec)
	}

	return m.startMACsec(ctx, rec)
}

func (m *Manager) startMACsec(ctx context.Context, rec Record) error {
	id := rec.Identity()
	parent := m.Parent()
	vlan := VLANName(parent, id)

	if err := m.Sys.CreateVLAN(ctx, parent, vlan, id.VLAN); err != nil {
		return fmt.Errorf("create group vlan: %w", err)
	}

	if err := m.Sys.CreateLink(ctx, vlan, LinkName, id.Port, rec.Cipher); err != nil {
		return fmt.Errorf("create group link: %w", err)
	}

	m.raiseMTU(ctx, parent, vlan)

	if err := m.Sys.WriteSupplicantConfig(NetworkName, vlan, RenderConfig(rec, m.priority())); err != nil {
		return fmt.Errorf("group supplicant config: %w", err)
	}

	// A fresh reader per operation: the UCI library caches whole
	// configs, and a long-lived copy would write back stale state over
	// changes made since by the wizard, other handlers or LuCI.
	if _, err := AttachToMeshBridge(m.UCI(), m.MeshBridge(), parent); err != nil {
		return fmt.Errorf("attach group to mesh bridge: %w", err)
	}

	if err := m.reload(ctx); err != nil {
		return err
	}

	m.started.set(m.now())

	return nil
}

// stop removes the supplicant first (so it cannot keep using the link),
// puts bat0 back in the mesh bridge, then deletes the link and VLAN.
// Every step runs even if an earlier one fails; the errors are joined.
func (m *Manager) stop(ctx context.Context, rec Record) error {
	if m.ESP != nil {
		return m.stopESP(ctx, rec)
	}

	return m.stopMACsec(ctx, rec)
}

func (m *Manager) stopMACsec(ctx context.Context, rec Record) error {
	var errs []error

	add := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}

	parent := m.Parent()

	add("remove supplicant config", m.Sys.RemoveSupplicantConfig(NetworkName))
	add("reload "+SupplicantService, m.Reloader.Reload(ctx, SupplicantService))

	_, detachErr := DetachFromMeshBridge(m.UCI(), m.MeshBridge(), parent)
	add("return bat0 to mesh bridge", detachErr)
	add("reload network", m.reloadNetwork(ctx))
	add("delete link", m.Sys.DeleteLink(ctx, LinkName))
	add("delete vlan", m.Sys.DeleteLink(ctx, VLANName(parent, rec.Identity())))

	m.started.clear()

	return errors.Join(errs...)
}

// meshSubnet is the mesh bridge's IPv4 network in CIDR form, or "".
func (m *Manager) meshSubnet() string {
	if m.MeshNet == nil {
		return ""
	}

	n, err := m.MeshNet()
	if err != nil || n == nil {
		return ""
	}

	return n.String()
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
	id := rec.Identity()

	return Group{
		Name:        rec.Name,
		ID:          id.ID,
		VLAN:        id.VLAN,
		Subnet:      m.meshSubnet(),
		CKN:         rec.CKN,
		Fingerprint: fp,
		Cipher:      rec.Cipher,
		CreatedAt:   rec.CreatedAt,
		Enabled:     rec.Enabled,
		Status:      m.status(ctx, rec),
	}
}

func (m *Manager) status(ctx context.Context, rec Record) Status {
	st := Status{Interface: LinkName, Bridge: BridgeName}

	if !rec.Enabled {
		st.State = StateDisabled

		return st
	}

	if m.ESP != nil {
		return m.espStatus(st)
	}

	out, err := m.Sys.SupplicantStatus(ctx, NetworkName, VLANName(m.Parent(), rec.Identity()))
	if err != nil {
		at, ok := m.started.get()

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
