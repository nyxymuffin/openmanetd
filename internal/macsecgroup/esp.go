package macsecgroup

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

// ESPRunner runs ESP group keying (espgroup.Daemon). When the Manager has
// one, a group is carried by ESP between mesh nodes on the plain mesh
// bridge instead of a MACsec link on a VLAN.
type ESPRunner interface {
	Start(ctx context.Context, cfg espgroup.Config) error
	// Rekey changes the running group's key in place (espgroup.Daemon.Rekey).
	Rekey(cfg espgroup.Config) error
	Stop() error
	Stats() espgroup.Stats
}

// ESPSettings are what the Manager needs to start ESP for a group.
type ESPSettings struct {
	// Local returns this node's mesh address.
	Local func() (netip.Addr, error)
	// Peers returns the mesh nodes' addresses.
	Peers  func(ctx context.Context) ([]netip.Addr, error)
	Runner ESPRunner
	// Configure fills the rest of the daemon's config (its logger).
	Configure func(cfg *espgroup.Config)
	// Cover lists prefixes that hold mesh node addresses only
	// (espgroup.Config.Cover); empty when the address plan sets none apart.
	Cover []netip.Prefix
}

// GroupID returns the 2-byte group ID ESP frames carry: the identity's ID
// (the first two bytes of the name hash) as bytes.
func (id Identity) GroupID() (espgroup.GroupID, error) {
	var gid espgroup.GroupID

	b, err := hex.DecodeString(id.ID)
	if err != nil || len(b) != len(gid) {
		return gid, fmt.Errorf("group id %q is not 4 hex characters", id.ID)
	}

	copy(gid[:], b)

	return gid, nil
}

// startESP removes anything a MACsec group left on the node, then starts
// ESP for rec. A run that is already going is left alone: groups change
// only through stop.
func (m *Manager) startESP(ctx context.Context, rec Record) error {
	if m.macsecPresent(rec) {
		if err := m.stopMACsec(ctx, rec); err != nil {
			return fmt.Errorf("remove the MACsec group: %w", err)
		}
	}

	if m.ESP.Runner.Stats().Running {
		return nil
	}

	cfg, err := m.espConfig(rec)
	if err != nil {
		return err
	}

	if err := m.ESP.Runner.Start(ctx, cfg); err != nil {
		return fmt.Errorf("start ESP: %w", err)
	}

	m.started.set(m.now())

	return nil
}

// espConfig is the daemon config for rec.
func (m *Manager) espConfig(rec Record) (espgroup.Config, error) {
	gid, err := rec.Identity().GroupID()
	if err != nil {
		return espgroup.Config{}, err
	}

	local, err := m.ESP.Local()
	if err != nil {
		return espgroup.Config{}, fmt.Errorf("mesh address: %w", err)
	}

	cfg := espgroup.Config{
		Peers:        m.ESP.Peers,
		Cover:        slices.Clone(m.ESP.Cover),
		Local:        local,
		CaptureIface: m.MeshBridge(),
		CAK:          rec.CAK,
		Group:        gid,
	}

	if m.ESP.Configure != nil {
		m.ESP.Configure(&cfg)
	}

	return cfg, nil
}

// rekeyESP moves a running ESP group to rec's key in place, when rec is
// the same group (same group ID) under a new key: policies and SAs stay,
// so nothing is sent in clear, and the old key is kept for the daemon's
// overlap. It reports false, changing nothing, when that does not apply
// (no ESP, not running, another group) or the daemon refuses; the caller
// then stops and starts.
func (m *Manager) rekeyESP(stored, rec Record) bool {
	if m.ESP == nil || !m.ESP.Runner.Stats().Running {
		return false
	}

	oldID, oldErr := stored.Identity().GroupID()
	newID, newErr := rec.Identity().GroupID()

	if oldErr != nil || newErr != nil || oldID != newID {
		return false
	}

	cfg, err := m.espConfig(rec)
	if err != nil {
		return false
	}

	if err := m.ESP.Runner.Rekey(cfg); err != nil {
		m.warn("rekey in place failed, restarting the group: " + err.Error())

		return false
	}

	return true
}

func (m *Manager) stopESP(ctx context.Context, rec Record) error {
	err := m.ESP.Runner.Stop()

	if m.macsecPresent(rec) {
		err = errors.Join(err, m.stopMACsec(ctx, rec))
	}

	m.started.clear()

	return err
}

// espStatus maps the daemon's counters onto the group status: secured once
// at least one peer's SA is installed and every known node is covered by a
// policy (the cover's, which a running daemon always has installed, or its
// own).
func (m *Manager) espStatus(st Status) Status {
	s := m.ESP.Runner.Stats()

	st.Interface = "esp"
	st.Bridge = m.MeshBridge()
	st.PeerCount = s.InboundSenders
	st.Detail = s.LastError

	switch {
	case !s.Running:
		st.State = StateFailed
		if st.Detail == "" {
			st.Detail = "ESP is not running"
		}
		// Fail-closed: the boot guard or a failed start's policies keep
		// mesh IP blocked until ESP runs or the group is turned off.
		st.Detail = joinDetail(st.Detail, "mesh IP traffic is blocked until it starts")
	case s.Unprotected > 0:
		// Not secured while a known node has no policy: its traffic may
		// still leave in clear. The next peer sync retries the install.
		st.State = StateStarting
		st.Detail = joinDetail(st.Detail, strconv.Itoa(s.Unprotected)+" mesh nodes not yet covered by ESP")
	case s.InboundSenders > 0:
		st.State = StateSecured
	case s.Peers == 0 && s.Cover > 0:
		st.State = StateNoPeers
		st.Detail = joinDetail(st.Detail, "no group member has sent yet")
	case s.Peers == 0:
		st.State = StateNoPeers
		st.Detail = joinDetail(st.Detail, "no mesh nodes known yet")
	default:
		st.State = StateNoPeers
		st.Detail = joinDetail(st.Detail, strconv.Itoa(s.Peers)+" mesh nodes known, no group member has sent yet")
	}

	return st
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}

	return a + "; " + b
}
