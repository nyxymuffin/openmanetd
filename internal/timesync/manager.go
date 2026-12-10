package timesync

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net"
	"strings"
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

	// firstDriftPersist is how long after start the drift is first copied to
	// flash: long enough for ntpd to have measured the frequency, short enough
	// that a node power-cycled daily still keeps one.
	firstDriftPersist = time.Hour

	// ppsGrace is how long the PPS refclock may stay unreachable before the
	// manager stops relying on it (see Manager.ppsUsable).
	ppsGrace = 5 * time.Minute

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
	// Warnings are problems that do not stop the configuration, such as a
	// board ntpd fragment that also configures the gpsd refclocks.
	Warnings []string
	// Upstream are the internet NTP servers a gateway uses for the gateway
	// fallback; only read on a gateway.
	Upstream []string
	GPS      bool
	PPS      bool
	// GPSUnknown means gpsd did not answer this round; the manager keeps
	// the previous GPS and PPS values instead of flipping the role.
	GPSUnknown bool
	// Gateway is true on a batman-adv gateway (gw_mode server), which has
	// the mesh's internet uplink.
	Gateway bool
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
	// PPSReach returns the reach register of ntpd's PPS refclock, and false
	// when ntpd does not answer or has no PPS refclock; nil skips the check.
	PPSReach func(ctx context.Context) (uint8, bool)
	// NTPDStatus reads ntpd's associations for the anchor election (see
	// anchorElection); nil turns the election off.
	NTPDStatus func(ctx context.Context) (ControlStatus, error)
	// Now is the clock for the anchor election; nil means time.Now.
	Now func() time.Time
	// Paths are the file locations; the zero value means DefaultPaths.
	Paths Paths
	// PPSGrace overrides how long the PPS refclock may stay unreachable;
	// zero means ppsGrace.
	PPSGrace time.Duration
	// AnchorDelay overrides how long a client hears no source before it
	// becomes the anchor; zero means anchorStartDelay plus a random jitter.
	AnchorDelay time.Duration
}

// State is the manager's last outcome, for the status API.
type State struct {
	// Applied is when the ntpd configuration was last confirmed in place;
	// zero until the first successful reconcile.
	Applied time.Time
	// Err is a short operator-facing message, empty when all is well.
	Err        string
	Role       Role
	Restarts   int
	PPS        bool
	Broadcasts bool
	// Anchor: this node broadcasts as the mesh time anchor without GPS,
	// elected or pinned with alwaysBroadcast.
	Anchor bool
	// Gateway: this node is a gateway following internet time (see
	// gatewayFallback); GatewayBroadcast says whether it broadcasts it.
	Gateway          bool
	GatewayBroadcast bool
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

// managerStatus is the manager's mutable state: what the status API reads,
// and what one reconcile hands to the next.
//
//nolint:govet // fieldalignment: mu stays directly above the fields it guards (concurrency rule).
type managerStatus struct {
	mu    sync.Mutex // protects the fields below
	state State
	// restartPending: the configuration changed but ntpd has not restarted
	// on it yet (a failed restart is retried every tick).
	restartPending bool
	// reloadPending: the DHCP pool changed but dnsmasq has not reloaded.
	reloadPending bool
	restarts      int
	// lastGPS and lastPPS are kept when gpsd does not answer.
	lastGPS bool
	lastPPS bool
	// ppsSince is when the PPS refclock went into the running config.
	ppsSince time.Time
	// ppsDead: the PPS refclock stayed unreachable past ppsGrace.
	ppsDead bool
	// noPoolLogged keeps "no DHCP pool" to one debug line.
	noPoolLogged bool
	// anchor is the anchor election's state.
	anchor anchorElection
	// gateway is the gateway fallback's state.
	gateway gatewayFallback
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

	if deps.PPSGrace <= 0 {
		deps.PPSGrace = ppsGrace
	}

	if deps.Now == nil {
		deps.Now = time.Now
	}

	delay := deps.AnchorDelay
	if delay <= 0 {
		delay = anchorStartDelay + rand.N(anchorJitter) //nolint:gosec // G404: start jitter, not a secret
	}

	return &Manager{
		log: log, deps: deps, status: &managerStatus{anchor: anchorElection{delay: delay}}, keys: &keyCache{},
		interval: interval, alwaysBroadcast: alwaysBroadcast,
	}
}

// Run reconciles at once and then every interval until ctx is canceled. It
// copies ntpd's frequency to flash an hour after start, every
// DriftPersistInterval after that, and once more on the way out.
func (m *Manager) Run(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	nextPersist := time.Now().Add(firstDriftPersist)

	for {
		m.reconcileAndRecord(ctx)

		if !time.Now().Before(nextPersist) {
			m.persistDrift()

			nextPersist = time.Now().Add(DriftPersistInterval)
		}

		select {
		case <-ctx.Done():
			m.persistDrift()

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

// dhcpError marks a failure of the DHCP step alone: ntpd is configured.
type dhcpError struct{ err error }

func (e dhcpError) Error() string { return e.err.Error() }
func (e dhcpError) Unwrap() error { return e.err }

func (m *Manager) reconcileAndRecord(ctx context.Context) {
	params, warnings, err := m.reconcile(ctx)

	var dhcpErr dhcpError

	ntpdOK := err == nil || errors.As(err, &dhcpErr)

	m.status.mu.Lock()
	defer m.status.mu.Unlock()

	st := State{Role: params.Role, PPS: params.PPS && params.Role == RoleGPS, Restarts: m.status.restarts}
	if ntpdOK {
		st.Applied = time.Now()
		st.Broadcasts = params.Broadcasts()
		st.Anchor = params.Role == RoleClient && (params.AlwaysBroadcast || params.Anchor)
		st.Gateway = len(params.Upstream) > 0
		st.GatewayBroadcast = params.Gateway
	} else {
		st.Applied = m.status.state.Applied
	}

	st.Err = operatorMessage(err, warnings)
	m.status.state = st

	switch {
	case err == nil:
	case isUnconfigured(err):
		m.log.Debug().Err(err).Msg("timesync: mesh not configured yet")
	default:
		m.log.Warn().Err(err).Msg("timesync: reconcile failed")
	}
}

func isUnconfigured(err error) bool {
	return errors.Is(err, ErrNoMeshIface) || errors.Is(err, ErrNoPassphrase) || errors.Is(err, ErrNoMeshID)
}

// operatorMessage turns the reconcile outcome into the short text the status
// page shows.
func operatorMessage(err error, warnings []string) string {
	msgs := make([]string, 0, 1+len(warnings))

	switch {
	case err == nil:
	case isUnconfigured(err):
		msgs = append(msgs, "Mesh not configured yet: run the setup wizard.")
	default:
		msgs = append(msgs, strings.ReplaceAll(err.Error(), "timesync: ", ""))
	}

	msgs = append(msgs, warnings...)

	return strings.Join(msgs, " ")
}

// Reconcile brings the keys file, fragment and system.ntp in line with the
// node and restarts ntpd if any of them changed (or a previous restart
// failed). It returns the params it applied. The key and passphrase are
// never logged.
func (m *Manager) Reconcile(ctx context.Context) (Params, error) {
	params, _, err := m.reconcile(ctx)

	return params, err
}

func (m *Manager) reconcile(ctx context.Context) (Params, []string, error) {
	facts, err := m.deps.Facts(ctx)
	if err != nil {
		return Params{}, nil, fmt.Errorf("read node facts: %w", err)
	}

	m.settleGPS(&facts)

	gateway := facts.Gateway && !facts.GPS
	mesh := m.meshStatus(ctx, facts.GPS, gateway)

	params := Params{
		Subnet: facts.Subnet, Role: RoleClient, PPS: facts.PPS && m.ppsUsable(ctx, facts),
		AlwaysBroadcast: m.alwaysBroadcast, Anchor: m.electAnchor(mesh, facts.GPS), KeysPath: m.deps.Paths.Keys,
		Gateway: m.gatewayBroadcast(mesh, gateway),
	}
	if facts.GPS {
		params.Role = RoleGPS
	}

	if gateway {
		params.Upstream = ValidUpstream(facts.Upstream)
	}

	key, err := m.keys.derive(facts.Credentials)
	if err != nil {
		return params, facts.Warnings, err
	}

	fragment, err := RenderFragment(params)
	if err != nil {
		return params, facts.Warnings, err
	}

	changed, err := m.apply(key, fragment)
	if err != nil {
		return params, facts.Warnings, err
	}

	if err := m.restartIfNeeded(ctx, changed, params); err != nil {
		return params, facts.Warnings, err
	}

	if err := m.ensureDHCP(ctx); err != nil {
		return params, facts.Warnings, dhcpError{err: err}
	}

	return params, facts.Warnings, nil
}

// settleGPS keeps the previous GPS role when gpsd did not answer, so one slow
// query does not restart ntpd twice.
func (m *Manager) settleGPS(facts *Facts) {
	m.status.mu.Lock()
	defer m.status.mu.Unlock()

	if facts.GPSUnknown {
		facts.GPS, facts.PPS = m.status.lastGPS, m.status.lastPPS

		return
	}

	m.status.lastGPS, m.status.lastPPS = facts.GPS, facts.PPS

	if !facts.GPS || !facts.PPS {
		m.status.ppsSince, m.status.ppsDead = time.Time{}, false
	}
}

// electAnchor runs the anchor election (see anchorElection) for a client
// without GPS and reports whether this node is the anchor. A node with
// alwaysBroadcast set is an anchor anyway; while ntpd does not answer the
// last decision stands.
// meshView is one ntpd snapshot for the anchor election and the gateway
// fallback; ok is false when ntpd did not answer.
type meshView struct {
	st ControlStatus
	ok bool
}

// meshStatus queries ntpd once per reconcile when the anchor election or the
// gateway fallback needs it.
func (m *Manager) meshStatus(ctx context.Context, gps, gateway bool) meshView {
	needAnchor := !gps && !m.alwaysBroadcast
	if m.deps.NTPDStatus == nil || (!needAnchor && !gateway) {
		return meshView{}
	}

	st, err := m.deps.NTPDStatus(ctx)

	return meshView{st: st, ok: err == nil}
}

func (m *Manager) electAnchor(mesh meshView, gps bool) bool {
	if m.alwaysBroadcast || m.deps.NTPDStatus == nil {
		return false
	}

	if gps {
		m.status.mu.Lock()
		m.status.anchor.reset()
		m.status.mu.Unlock()

		return false
	}

	m.status.mu.Lock()
	was := m.status.anchor.active

	now := was
	if mesh.ok {
		now = m.status.anchor.update(mesh.st, m.deps.Now())
	} else {
		m.status.anchor.restartLonely()
	}
	m.status.mu.Unlock()

	switch {
	case now && !was:
		m.log.Info().Msg("timesync: no GPS or anchor heard on the mesh; this node is now the time anchor")
	case was && !now:
		m.log.Info().Msg("timesync: a better time source is on the mesh; this node stops anchoring")
	}

	return now
}

// gatewayBroadcast runs the gateway fallback for a gateway without GPS. With
// no ntpd status (no NTPDStatus dependency) a gateway always broadcasts; when
// ntpd does not answer, the last decision stands and the quiet period starts
// again.
func (m *Manager) gatewayBroadcast(mesh meshView, gateway bool) bool {
	if !gateway || m.deps.NTPDStatus == nil {
		m.status.mu.Lock()
		m.status.gateway.reset()
		m.status.mu.Unlock()

		return gateway
	}

	m.status.mu.Lock()
	was := !m.status.gateway.standDown

	now := was
	if mesh.ok {
		now = m.status.gateway.update(mesh.st, m.deps.Now())
	} else {
		m.status.gateway.restartQuiet()
	}
	m.status.mu.Unlock()

	switch {
	case now && !was:
		m.log.Info().Msg("timesync: no GPS node heard; this gateway broadcasts internet time again")
	case was && !now:
		m.log.Info().Msg("timesync: a GPS node is on the mesh; this gateway stops broadcasting internet time")
	}

	return now
}

// ppsUsable reports whether to configure the PPS refclock. A kernel PPS
// source that gpsd does not feed leaves SHM(1) empty; with NMEA noselect the
// node would then have no selectable source and never sync. So once the PPS
// refclock has been configured for ppsGrace and ntpd still reports it
// unreachable, the manager falls back to NMEA alone until the GPS or PPS
// source goes away and comes back.
func (m *Manager) ppsUsable(ctx context.Context, facts Facts) bool {
	if !facts.GPS || !facts.PPS || m.deps.PPSReach == nil {
		return facts.GPS && facts.PPS
	}

	m.status.mu.Lock()
	dead, since := m.status.ppsDead, m.status.ppsSince
	m.status.mu.Unlock()

	if dead {
		return false
	}

	if since.IsZero() || time.Since(since) < m.deps.PPSGrace {
		return true
	}

	reach, found := m.deps.PPSReach(ctx)
	if !found || reach != 0 {
		return true
	}

	m.status.mu.Lock()
	m.status.ppsDead = true
	m.status.mu.Unlock()

	m.log.Warn().Msg("timesync: PPS refclock unreachable; using NMEA alone (does gpsd use the PPS device?)")

	return false
}

func (m *Manager) restartIfNeeded(ctx context.Context, changed bool, params Params) error {
	m.status.mu.Lock()
	if changed {
		m.status.restartPending = true
	}

	pending := m.status.restartPending
	m.status.mu.Unlock()

	if !pending {
		return nil
	}

	if err := m.deps.RestartNTPD(ctx); err != nil {
		return fmt.Errorf("restart ntpd: %w", err)
	}

	m.status.mu.Lock()
	m.status.restartPending = false
	m.status.restarts++
	m.status.anchor.restartLonely()
	m.status.gateway.restartQuiet()

	if params.Role == RoleGPS && params.PPS && m.status.ppsSince.IsZero() {
		m.status.ppsSince = time.Now()
	}
	m.status.mu.Unlock()

	m.log.Info().Str("role", params.Role.String()).Bool("pps", params.PPS && params.Role == RoleGPS).
		Bool("broadcast", params.Broadcasts()).Msg("timesync: ntpd configuration updated")

	return nil
}

// ensureDHCP points EUDs at their node's ntpd with DHCP option 42 and
// reloads dnsmasq when the option was added (or a previous reload failed).
// A node with no DHCP pool on the mesh interface is not an error.
func (m *Manager) ensureDHCP(ctx context.Context) error {
	if m.deps.EnsureDHCP == nil {
		return nil
	}

	changed, err := m.deps.EnsureDHCP()

	switch {
	case errors.Is(err, ErrNoDHCPPool):
		m.logNoPoolOnce(err)

		return nil
	case err != nil:
		return fmt.Errorf("DHCP option 42: %w", err)
	}

	m.status.mu.Lock()
	if changed {
		m.status.reloadPending = true
	}

	pending := m.status.reloadPending
	m.status.mu.Unlock()

	if !pending {
		return nil
	}

	if err := m.deps.ReloadDHCP(ctx); err != nil {
		return fmt.Errorf("reload dnsmasq: %w", err)
	}

	m.status.mu.Lock()
	m.status.reloadPending = false
	m.status.mu.Unlock()

	m.log.Info().Msg("timesync: DHCP option 42 added to the mesh pool")

	return nil
}

func (m *Manager) logNoPoolOnce(err error) {
	m.status.mu.Lock()
	logged := m.status.noPoolLogged
	m.status.noPoolLogged = true
	m.status.mu.Unlock()

	if !logged {
		m.log.Debug().Err(err).Msg("timesync: no DHCP pool on the mesh interface; option 42 skipped")
	}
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
		return false, fmt.Errorf("write keys: %w", err)
	}

	fragChanged, err := m.deps.Files.WriteIfChanged(m.deps.Paths.Fragment, fragment, fragmentPerm, -1)
	if err != nil {
		return false, fmt.Errorf("write fragment: %w", err)
	}

	driftSeeded, err := SeedDrift(m.deps.Files, m.deps.Paths.Drift, m.deps.Paths.PersistedDrift, gid)
	if err != nil {
		return false, err
	}

	serverChanged, err := m.deps.EnsureServer()
	if err != nil {
		return false, fmt.Errorf("ensure ntp server: %w", err)
	}

	return keysChanged || fragChanged || driftSeeded || serverChanged, nil
}
