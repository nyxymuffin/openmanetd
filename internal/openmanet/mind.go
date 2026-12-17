package openmanet

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/rs/zerolog"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/database/models"
	"github.com/openmanet/openmanetd/internal/gpsd"
	"github.com/openmanet/openmanetd/internal/mind"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
)

// mindBootRetry is how long MIND's start waits before asking batman-adv
// for its primary hard interface again (bat0 may not exist yet at boot).
const mindBootRetry = 10 * time.Second

// mindGroupPoll is how often a running MIND re-reads the group key store,
// so a group added, changed, disabled or deleted while openmanetd runs
// moves MIND to the new scope without a restart. A read is one small file.
const mindGroupPoll = 5 * time.Second

// alfredWorkerEnabled reports whether an ALFRED worker that MIND replaces
// runs: the gateway workers (type 100 send and receive), replaced by
// MIND's gateway lookup; the address reservation worker (type 102),
// replaced by MIND's address claims; and the node and neighbours workers
// (types 102 and 103), replaced by MIND's node info. They never run
// beside MIND: a node runs exactly one of the two. mindRunning is whether
// MIND starts (planMind returned a plan), not mind.enable: a node whose
// MIND cannot start keeps the ALFRED workers rather than running neither.
func alfredWorkerEnabled(dataType, mindRunning bool) bool {
	return dataType && !mindRunning
}

// mindPlan is what MIND's start reads from the config and the group key
// store. planMind builds it before the daemon decides on the ALFRED
// workers and the topology providers, so all three follow one answer to
// "does MIND run".
type mindPlan struct {
	keys   *mind.Keyring
	groups mind.GroupLoader
	subnet mind.Subnet
}

// planMind reads what MIND needs to start when mind.enable is set: the
// mesh subnet and the keyring from the group key store (groups, a
// meshgroup.Store). A node with no group speaks mesh scope; one whose
// stored group cannot be keyed does not start MIND (mind.LoadKeyring). It
// returns nil when MIND is off or cannot start, and logs why at error
// level, naming what runs instead: the ALFRED workers when alfred.enable
// is set, otherwise nothing, which leaves the node without gateway
// selection or address claims.
func planMind(cfg *config.Config, groups mind.GroupLoader, now time.Time, log zerolog.Logger) *mindPlan {
	if !cfg.GetMindEnable() {
		return nil
	}

	plan, err := readMindPlan(cfg, groups, now)
	if err != nil {
		ev := log.Error().Err(err)
		if cfg.GetAlfredEnable() {
			ev.Msg("MIND not started; the ALFRED gateway, address reservation, node and neighbours workers run in its place")
		} else {
			ev.Msg("MIND not started and alfred.enable is off; this node has no gateway selection, address claims or node info")
		}

		return nil
	}

	if gid := plan.keys.Group(); !gid.IsZero() {
		log.Info().Str("group", gid.String()).Msg("mind: group scope")
	} else {
		log.Info().Msg("mind: no group; mesh scope")
	}

	return plan
}

func readMindPlan(cfg *config.Config, groups mind.GroupLoader, now time.Time) (*mindPlan, error) {
	prefix, err := netip.ParsePrefix(cfg.GetBLOSAdvertisedMeshSubnet())
	if err != nil {
		return nil, fmt.Errorf("mind: mesh subnet: %w", err)
	}

	subnet, err := mind.NewSubnet(prefix)
	if err != nil {
		return nil, fmt.Errorf("mind: mesh subnet %s: %w", prefix, err)
	}

	keys, err := mind.LoadKeyring(groups, now)
	if err != nil {
		return nil, fmt.Errorf("mind: group key store: %w", err)
	}

	return &mindPlan{keys: keys, groups: groups, subnet: subnet}, nil
}

// startMind starts the MIND manager from plan on its own goroutine, and
// reports whether it did (false for a nil plan); the manager runs until
// ctx ends. snap is the cached batctl reader the claims and node info
// roles read; info carries the node info role's shared pieces.
func startMind(
	ctx context.Context,
	cfg *config.Config,
	plan *mindPlan,
	snap mindBatman,
	info mindNodeInfo,
	log zerolog.Logger,
) bool {
	if plan == nil {
		return false
	}

	batIface := cfg.GetBatmanInterface()

	boot := mindBoot{
		log:        log,
		meshConfig: func() (*batmanadv.MeshConfig, error) { return batmanadv.GetMeshConfig(batIface) },
		links:      mind.SystemLinks{},
		wait:       waitOrDone,
		batIface:   batIface,
		deps: mind.Deps{
			Log:       log,
			Subnet:    plan.subnet,
			Interface: cfg.GetMindInterface(),
			Keys:      plan.keys,
			Gateways: func(context.Context) ([]mind.BatmanGateway, error) {
				gws, gwErr := batmanadv.GetMeshGateways(batIface)
				if gwErr != nil {
					return nil, fmt.Errorf("mind: batctl gwj: %w", gwErr)
				}

				// Without oj the gateways' last-seen times are unknown
				// and none is treated as stale; gwj alone still works.
				origs, _ := snap.GetOriginators()

				return mindGateways(gws, origs), nil
			},
			Originators: func(context.Context) ([]mind.MAC, error) {
				list, oErr := snap.GetOriginators()
				if oErr != nil {
					return nil, fmt.Errorf("mind: batctl oj: %w", oErr)
				}

				return mindOriginators(list), nil
			},
			GatewayMode: func(context.Context) (bool, error) {
				mc, mcErr := batmanadv.GetMeshConfig(batIface)
				if mcErr != nil {
					return false, fmt.Errorf("mind: batctl mj: %w", mcErr)
				}

				return mc.IsGatewayMode(), nil
			},
			Links:         func(context.Context) (mind.LocalLinks, error) { return mindLinks(snap) },
			Position:      info.Position,
			Topology:      info.Topology,
			Watch:         info.Watch,
			Nodes:         info.Nodes,
			WriteBatHosts: mind.FileWriter(batmanadv.BatHostsFilePath),
			BatInterface:  batIface,
			NodeExpiry:    cfg.GetMindNodeExpiry(),
		},
	}

	go boot.run(ctx)
	go watchGroup(ctx, plan.groups, plan.keys, mindGroupPoll, log)

	return true
}

// watchGroup re-reads the group key store into keys every poll until ctx
// ends, and logs the new scope when the group changes. MIND's roles read
// the keyring live, so the next frame goes out in the new scope. A store
// that cannot be read, or a group that cannot be keyed, is logged once per
// distinct error and leaves keys as they were.
func watchGroup(ctx context.Context, groups mind.GroupLoader, keys *mind.Keyring, poll time.Duration, log zerolog.Logger) {
	t := time.NewTicker(poll)
	defer t.Stop()

	var lastErr string

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		lastErr = reloadGroup(groups, keys, time.Now(), lastErr, log)
	}
}

// reloadGroup is one watchGroup read. lastErr is the previous read's error
// text, so a lasting failure is logged once; it returns this read's.
func reloadGroup(groups mind.GroupLoader, keys *mind.Keyring, now time.Time, lastErr string, log zerolog.Logger) string {
	changed, err := keys.Reload(groups, now)
	if err != nil {
		if msg := err.Error(); msg != lastErr {
			log.Error().Err(err).Msg("mind: group key store unreadable; keeping the current scope")

			return msg
		}

		return lastErr
	}

	if changed {
		if gid := keys.Group(); !gid.IsZero() {
			log.Info().Str("group", gid.String()).Msg("mind: group changed; group scope")
		} else {
			log.Info().Msg("mind: group removed; mesh scope")
		}
	}

	return ""
}

// mindGateways converts batctl gwj rows to the follower's copy of them,
// with each gateway's last-seen time from the batctl oj rows (the shortest
// over its rows; unknown, 0, when it has none).
func mindGateways(gws *batmanadv.Gateways, origs []batmanadv.Originator) []mind.BatmanGateway {
	if gws == nil {
		return nil
	}

	seen := make(map[string]int, len(origs))

	for _, o := range origs {
		if ms, ok := seen[o.OrigAddress]; !ok || o.LastSeenMs < ms {
			seen[o.OrigAddress] = o.LastSeenMs
		}
	}

	out := make([]mind.BatmanGateway, 0, len(*gws))
	for _, g := range *gws {
		out = append(out, mind.BatmanGateway{
			OrigAddress: g.OrigAddress,
			Throughput:  g.Throughput,
			TQ:          g.TQ,
			Best:        g.Best,
			LastSeen:    time.Duration(max(seen[g.OrigAddress], 0)) * time.Millisecond,
		})
	}

	return out
}

// mindBoot pins bat0's MAC and then runs the manager with it as Self.
type mindBoot struct {
	log zerolog.Logger
	// meshConfig reads batctl mj.
	meshConfig func() (*batmanadv.MeshConfig, error)
	links      mind.LinkHandle
	// wait waits d and reports false if ctx ended first.
	wait     func(ctx context.Context, d time.Duration) bool
	batIface string
	// deps are the manager's dependencies, all but Self.
	deps mind.Deps
}

// run pins bat0, retrying every mindBootRetry until batman-adv reports a
// hard interface, then runs the manager until ctx ends.
func (b mindBoot) run(ctx context.Context) {
	self, ok := b.self(ctx)
	if !ok {
		return
	}

	b.deps.Self = self

	m, err := mind.New(true, b.deps)
	if err != nil {
		b.log.Error().Err(err).Msg("mind: MIND not started")

		return
	}

	b.log.Info().Str("self", self.String()).Str("interface", b.deps.Interface).Msg("mind: started")
	m.Run(ctx)
}

// self returns the pinned bat0 MAC, or false if ctx ended first.
func (b mindBoot) self(ctx context.Context) (mind.MAC, bool) {
	for {
		mac, err := b.pin()
		if err == nil {
			return mac, true
		}

		b.log.Warn().Err(err).Dur("retry", mindBootRetry).Msg("mind: waiting for batman-adv")

		if !b.wait(ctx, mindBootRetry) {
			return mind.MAC{}, false
		}
	}
}

// pin sets bat0's MAC to the primary hard interface's address (spec,
// Addressing) and returns that address, MIND's identity for this node.
func (b mindBoot) pin() (mind.MAC, error) {
	mc, err := b.meshConfig()
	if err != nil {
		return mind.MAC{}, fmt.Errorf("mind: batctl mj: %w", err)
	}

	hard, err := mind.ParseMAC(mc.HardAddress)
	if err != nil {
		return mind.MAC{}, fmt.Errorf("mind: hard address: %w", err)
	}

	changed, err := mind.PinBatMAC(b.links, b.batIface, hard)
	if err != nil {
		return mind.MAC{}, err //nolint:wrapcheck // PinBatMAC's errors already name bat0 and the MAC
	}

	if changed {
		b.log.Info().Str("interface", b.batIface).Str("mac", hard.String()).Msg("mind: pinned bat0 MAC to the hard interface")
	}

	return hard, nil
}

// waitOrDone waits d on the wall clock and reports false if ctx ended.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// mindOriginators lists the distinct originator MACs in batctl oj rows,
// which carry one row per (originator, neighbour) pair. Rows whose
// originator is not a valid unicast MAC are skipped.
func mindOriginators(rows []batmanadv.Originator) []mind.MAC {
	out := make([]mind.MAC, 0, len(rows))
	seen := make(map[mind.MAC]struct{}, len(rows))

	for i := range rows {
		mac, err := mind.ParseMAC(rows[i].OrigAddress)
		if err != nil || mac.IsZero() || mac.IsMulticast() {
			continue
		}

		if _, dup := seen[mac]; dup {
			continue
		}

		seen[mac] = struct{}{}
		out = append(out, mac)
	}

	return out
}

// mindBatman is the cached batctl oj, nj and mj reader MIND reads
// (handlers.BatctlSnapshotter).
type mindBatman interface {
	GetOriginators() ([]batmanadv.Originator, error)
	GetMeshNeighbors() (*batmanadv.Neighbors, error)
	GetMeshConfig(iface string) (*batmanadv.MeshConfig, error)
}

// mindNodeInfo is what MIND's node info role shares with the rest of the
// daemon: the topology the handlers' providers read, the watch tracker the
// mesh handlers call, mesh_nodes, and the GNSS fix.
type mindNodeInfo struct {
	Topology *mind.Topology
	Watch    *mind.WatchTracker
	Nodes    mind.NodeStore
	// Position returns the GNSS fix; nil when gnss is off or unsupported.
	Position func() (mind.Position, bool)
}

// newMindNodeInfo builds the shared pieces for mind.enable around topo,
// which the batctl snapshotter already serves vis from; db and gps may be
// nil. A nil topo (MIND off) gives the zero value.
func newMindNodeInfo(topo *mind.Topology, db *models.Queries, gps *gpsd.GPSService) mindNodeInfo {
	if topo == nil {
		return mindNodeInfo{}
	}

	info := mindNodeInfo{Topology: topo, Watch: mind.NewWatchTracker(nil)}

	if db != nil {
		info.Nodes = mind.SQLNodeStore{Q: db}
	}

	if gps != nil {
		info.Position = func() (mind.Position, bool) {
			p := gps.GetPosition()
			if p.Mode < 2 { // 0 and 1 are no fix
				return mind.Position{}, false
			}

			return mind.Position{Latitude: p.Latitude, Longitude: p.Longitude, Altitude: p.Altitude}, true
		}
	}

	return info
}

// mindLinks converts the cached batctl tables to MIND's. Every valid oj
// row is kept, best or not: the neighbour pull finds direct neighbours
// from all of them. Neighbors come from nj; under BATMAN_IV their TQ is
// the best TQ of the oj rows whose next hop is the neighbour MAC (nj
// carries none). That MAC is the neighbour's hard interface, which is its
// originator address only on its primary interface, so the TQ is keyed by
// next hop, not by originator; the neighbour's own route through the
// interface has the best TQ, since TQ falls with each hop. A failed nj or
// oj read fails it; a failed mj read leaves the algorithm unspecified.
func mindLinks(snap mindBatman) (mind.LocalLinks, error) {
	neighbors, err := snap.GetMeshNeighbors()
	if err != nil {
		return mind.LocalLinks{}, fmt.Errorf("mind: batctl nj: %w", err)
	}

	origs, err := snap.GetOriginators()
	if err != nil {
		return mind.LocalLinks{}, fmt.Errorf("mind: batctl oj: %w", err)
	}

	var out mind.LocalLinks

	if mc, mcErr := snap.GetMeshConfig(""); mcErr == nil && mc != nil {
		switch mc.AlgoName {
		case batmanadv.AlgorithmBATMANIV:
			out.Algorithm = mindv1.Algorithm_ALGORITHM_BATMAN_IV
		case batmanadv.AlgorithmBATMANV:
			out.Algorithm = mindv1.Algorithm_ALGORITHM_BATMAN_V
		}
	}

	tq := make(map[mind.MAC]uint32, len(origs))
	out.Originators = make([]mind.LocalOriginator, 0, len(origs))

	for i := range origs {
		o := &origs[i]

		orig, oErr := mind.ParseMAC(o.OrigAddress)
		next, nErr := mind.ParseMAC(o.BestNeigh)

		if oErr != nil || nErr != nil {
			continue
		}

		rowTQ := uint32(min(max(o.TQ, 0), 255)) //nolint:gosec // clamped to 0-255

		metric := rowTQ
		if out.Algorithm != mindv1.Algorithm_ALGORITHM_BATMAN_IV && o.Throughput > 0 {
			metric = uint32(min(o.Throughput, math.MaxUint32))
		}

		out.Originators = append(out.Originators, mind.LocalOriginator{
			Originator: orig,
			NextHop:    next,
			Interface:  o.HardIfname,
			Metric:     metric,
			Best:       o.Best,
		})

		if rowTQ > tq[next] {
			tq[next] = rowTQ
		}
	}

	if neighbors != nil {
		out.Neighbors = make([]mind.LocalNeighbor, 0, len(*neighbors))

		for _, n := range *neighbors {
			mac, mErr := mind.ParseMAC(n.NeighAddress)
			if mErr != nil {
				continue
			}

			out.Neighbors = append(out.Neighbors, mind.LocalNeighbor{
				MAC:            mac,
				Interface:      n.HardIfname,
				ThroughputKbps: uint32(max(n.Throughput, 0)),    //nolint:gosec // clamped below at 0
				LastSeenMs:     uint32(max(n.LastSeenMsecs, 0)), //nolint:gosec // clamped below at 0
				TQ:             tq[mac],
			})
		}
	}

	return out, nil
}

// watcher returns the watch tracker as the handlers' MeshWatcher, or a nil
// interface when MIND is off: a typed nil would make the handlers call
// Watch on nil.
func (i mindNodeInfo) watcher() handlers.MeshWatcher {
	if i.Watch == nil {
		return nil
	}

	return i.Watch
}

// newMindProviders builds the MIND topology and its providers when MIND
// runs (planMind returned a plan), and points the batctl snapshotter's vis at it, so batadv-vis is
// no longer forked every refresh. It returns nils when MIND does not run,
// leaving vis and the neighbours to batadv-vis and ALFRED.
func newMindProviders(enabled bool, snap *handlers.BatctlSnapshotter) (*mind.Topology, *mindTopology) {
	if !enabled {
		return nil, nil
	}

	topo := mind.NewTopology(nil)
	provider := newMindTopology(topo)
	snap.FetchVis = provider.GetMeshVis

	return topo, provider
}

// meshProviders picks the topology handler's providers: MIND's when it
// runs, the ALFRED snapshotter and the batctl snapshotter's vis otherwise.
func meshProviders(
	alfredNeighbors batmanadv.MeshNeighborsProvider,
	batctlVis batmanadv.VisProvider,
	mindProvider *mindTopology,
) (batmanadv.MeshNeighborsProvider, batmanadv.VisProvider) {
	if mindProvider != nil {
		return mindProvider, mindProvider
	}

	return alfredNeighbors, batctlVis
}
