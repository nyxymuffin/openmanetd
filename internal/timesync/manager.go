package timesync

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

const (
	// FragmentPath is the ntpd configuration fragment the OpenWrt init script
	// includes (it includes every /tmp/ntpd.d/*.conf).
	FragmentPath = "/tmp/ntpd.d/openmanet.conf"

	// DefaultInterval is how often the manager re-reads its inputs. It picks
	// up a passphrase change, a GPS receiver plugged in, or a new subnet.
	DefaultInterval = 30 * time.Second

	// keysPerm lets ntpd read the key after it drops to the ntp group;
	// keysPermRootOnly applies when the node has no ntp group.
	keysPerm         fs.FileMode = 0o640
	keysPermRootOnly fs.FileMode = 0o600
	fragmentPerm     fs.FileMode = 0o644
)

// Facts are the node inputs that decide what ntpd runs with.
type Facts struct {
	Subnet      *net.IPNet
	Credentials MeshCredentials
	GPS         bool
	PPS         bool
}

// Paths are where the manager reads and writes on the node.
type Paths struct {
	Keys           string
	Fragment       string
	Drift          string
	PersistedDrift string
}

// DefaultPaths are the OpenWrt locations.
func DefaultPaths() Paths {
	return Paths{Keys: KeysPath, Fragment: FragmentPath, Drift: DriftPath, PersistedDrift: PersistedDriftPath}
}

// Deps are the manager's side effects, injected so tests run without a node.
type Deps struct {
	// Files writes the keys file, fragment and drift file.
	Files FileStore
	// Facts reads the current node inputs.
	Facts func(ctx context.Context) (Facts, error)
	// EnsureServer makes the ntpd init script run ntpd as a server with no
	// internet servers; it reports whether it changed anything.
	EnsureServer func() (bool, error)
	// RestartNTPD restarts the ntpd service.
	RestartNTPD func(ctx context.Context) error
	// NTPGroupID returns the ntp group's ID for the keys file, or -1 to
	// leave the group alone (the file is then readable by root only).
	NTPGroupID func() int
	// EnsureDHCP adds DHCP option 42 to the mesh pool and reports whether it
	// changed anything; nil skips DHCP.
	EnsureDHCP func() (bool, error)
	// ReloadDHCP reloads dnsmasq after EnsureDHCP changed the pool.
	ReloadDHCP func(ctx context.Context) error
	// Paths are the file locations; the zero value means DefaultPaths.
	Paths Paths
}

// State is the manager's last outcome, for the status API.
type State struct {
	Applied    time.Time
	Err        string
	Role       Role
	Restarts   int
	PPS        bool
	Broadcasts bool
}

// Manager keeps the ntpd key, fragment and service settings in step with
// the node.
type Manager struct {
	log             zerolog.Logger
	status          *managerStatus
	keys            *keyCache
	deps            Deps
	interval        time.Duration
	alwaysBroadcast bool
}

// keyCache keeps the last derived key: Argon2id costs tens of megabytes and
// up to seconds on small boards, so it runs only when the credentials change.
//
//nolint:govet // fieldalignment: mu stays directly above the fields it guards (concurrency rule).
type keyCache struct {
	mu    sync.Mutex // protects the fields below
	creds MeshCredentials
	key   Key
	ok    bool
}

func (c *keyCache) derive(creds MeshCredentials) (Key, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.ok && c.creds == creds {
		return c.key, nil
	}

	key, err := DeriveKey(creds.Passphrase, creds.MeshID)
	if err != nil {
		c.ok = false

		return key, err
	}

	c.creds, c.key, c.ok = creds, key, true

	return key, nil
}

// managerStatus is the part of the manager the status API reads while Run
// writes it.
//
//nolint:govet // fieldalignment: mu stays directly above the fields it guards (concurrency rule).
type managerStatus struct {
	mu       sync.Mutex // protects the fields below
	state    State
	restarts int
}

// NewManager returns a manager. alwaysBroadcast makes a node without GPS
// broadcast too (see Params.AlwaysBroadcast). interval <= 0 means
// DefaultInterval.
func NewManager(log zerolog.Logger, deps Deps, alwaysBroadcast bool, interval time.Duration) *Manager {
	if interval <= 0 {
		interval = DefaultInterval
	}

	if deps.Paths == (Paths{}) {
		deps.Paths = DefaultPaths()
	}

	return &Manager{log: log, deps: deps, status: &managerStatus{}, keys: &keyCache{}, interval: interval, alwaysBroadcast: alwaysBroadcast}
}

// Run reconciles at once and then every interval until ctx is canceled,
// and copies ntpd's frequency to flash every DriftPersistInterval.
func (m *Manager) Run(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	lastPersist := time.Now()

	for {
		m.reconcileAndRecord(ctx)

		if time.Since(lastPersist) >= DriftPersistInterval {
			m.persistDrift()

			lastPersist = time.Now()
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) persistDrift() {
	if _, err := PersistDrift(m.deps.Files, m.deps.Paths.Drift, m.deps.Paths.PersistedDrift); err != nil {
		m.log.Warn().Err(err).Msg("timesync: persist drift failed")
	}
}

// State returns the last reconcile outcome.
func (m *Manager) State() State {
	m.status.mu.Lock()
	defer m.status.mu.Unlock()

	return m.status.state
}

func (m *Manager) reconcileAndRecord(ctx context.Context) {
	params, err := m.Reconcile(ctx)

	st := State{
		Applied: time.Now(), Role: params.Role, PPS: params.PPS && params.Role == RoleGPS,
		Broadcasts: err == nil && params.Broadcasts(),
	}

	switch {
	case err == nil:
	case errors.Is(err, ErrNoMeshIface), errors.Is(err, ErrNoPassphrase), errors.Is(err, ErrNoMeshID):
		// Expected before the setup wizard has run; nothing to do yet.
		st.Err = err.Error()
		m.log.Debug().Err(err).Msg("timesync: mesh not configured yet")
	default:
		st.Err = err.Error()
		m.log.Warn().Err(err).Msg("timesync: reconcile failed")
	}

	m.status.mu.Lock()
	defer m.status.mu.Unlock()

	st.Restarts = m.status.restarts
	m.status.state = st
}

// Reconcile brings the keys file, fragment and system.ntp in line with the
// node and restarts ntpd if any of them changed. It returns the params it
// applied. The key and passphrase are never logged.
func (m *Manager) Reconcile(ctx context.Context) (Params, error) {
	facts, err := m.deps.Facts(ctx)
	if err != nil {
		return Params{}, fmt.Errorf("timesync: read node facts: %w", err)
	}

	params := Params{
		Subnet: facts.Subnet, Role: RoleClient, PPS: facts.PPS,
		AlwaysBroadcast: m.alwaysBroadcast, KeysPath: m.deps.Paths.Keys,
	}
	if facts.GPS {
		params.Role = RoleGPS
	}

	key, err := m.keys.derive(facts.Credentials)
	if err != nil {
		return params, err
	}

	fragment, err := RenderFragment(params)
	if err != nil {
		return params, err
	}

	changed, err := m.apply(key, fragment)
	if err != nil {
		return params, err
	}

	if changed {
		if err := m.restartNTPD(ctx, params); err != nil {
			return params, err
		}
	}

	return params, m.ensureDHCP(ctx)
}

func (m *Manager) restartNTPD(ctx context.Context, params Params) error {
	if err := m.deps.RestartNTPD(ctx); err != nil {
		return fmt.Errorf("timesync: restart ntpd: %w", err)
	}

	m.status.mu.Lock()
	m.status.restarts++
	m.status.mu.Unlock()

	m.log.Info().Str("role", params.Role.String()).Bool("pps", params.PPS && params.Role == RoleGPS).
		Bool("broadcast", params.Broadcasts()).Msg("timesync: ntpd configuration updated")

	return nil
}

// ensureDHCP points EUDs at their node's ntpd with DHCP option 42 and
// reloads dnsmasq when the option was added.
func (m *Manager) ensureDHCP(ctx context.Context) error {
	if m.deps.EnsureDHCP == nil {
		return nil
	}

	changed, err := m.deps.EnsureDHCP()
	if err != nil {
		return fmt.Errorf("timesync: dhcp option 42: %w", err)
	}

	if !changed {
		return nil
	}

	if err := m.deps.ReloadDHCP(ctx); err != nil {
		return fmt.Errorf("timesync: reload dnsmasq: %w", err)
	}

	m.log.Info().Msg("timesync: DHCP option 42 added to the mesh pool")

	return nil
}

// apply writes the keys file before the fragment that names it, seeds the
// drift file, then the service settings, and reports whether any changed.
func (m *Manager) apply(key Key, fragment []byte) (bool, error) {
	gid := m.deps.NTPGroupID()

	perm := keysPerm
	if gid < 0 {
		perm = keysPermRootOnly
	}

	keysChanged, err := m.deps.Files.WriteIfChanged(m.deps.Paths.Keys, KeysFile(key), perm, gid)
	if err != nil {
		return false, fmt.Errorf("timesync: write keys: %w", err)
	}

	fragChanged, err := m.deps.Files.WriteIfChanged(m.deps.Paths.Fragment, fragment, fragmentPerm, -1)
	if err != nil {
		return false, fmt.Errorf("timesync: write fragment: %w", err)
	}

	driftSeeded, err := SeedDrift(m.deps.Files, m.deps.Paths.Drift, m.deps.Paths.PersistedDrift, gid)
	if err != nil {
		return false, err
	}

	serverChanged, err := m.deps.EnsureServer()
	if err != nil {
		return false, fmt.Errorf("timesync: ensure ntp server: %w", err)
	}

	return keysChanged || fragChanged || driftSeeded || serverChanged, nil
}
