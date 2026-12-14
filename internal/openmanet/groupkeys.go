package openmanet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/database/models"
	"github.com/openmanet/openmanetd/internal/espgroup"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
	"github.com/rs/zerolog"
)

// newGroupKeyManager builds the group key manager. The group is carried
// by ESP between mesh nodes (see espgroup); MACsec links a previous
// release left are removed when the group starts.
// esp is the ESP daemon, shared with MIND, whose gateway role it
// tunnels by (mindPlan.onGateway); plan is nil without MIND.
func newGroupKeyManager(cfg *config.Config, db *models.Queries, esp *espgroup.Daemon, plan *mindPlan, log zerolog.Logger) *macsecgroup.Manager {
	mesh := espMesh(plan)

	return &macsecgroup.Manager{
		ESP: &macsecgroup.ESPSettings{
			Runner: esp,
			Local:  func() (netip.Addr, error) { return interfaceIPv4(cfg.GetMeshNetInterface()) },
			Peers:  func(ctx context.Context) ([]netip.Addr, error) { return meshNodeAddrs(ctx, db) },
			Cover:  espCover(plan),
			Configure: func(c *espgroup.Config) {
				c.Log = log
				c.Mesh = mesh
			},
		},
		Store: macsecgroup.NewStore(macsecgroup.DefaultStoreDir),
		Sys:   &macsecgroup.OSSystem{},
		// A fresh reader per operation: go-uci caches whole configs, and a
		// long-lived copy would commit stale network/firewall state.
		UCI:        func() network.ConfigReader { return network.NewUCINetworkConfigReader() },
		Reloader:   &system.InitDReloader{},
		Parent:     cfg.GetBatmanInterface,
		MeshBridge: cfg.GetMeshNetInterface,
		MeshNet:    func() (*net.IPNet, error) { return interfaceIPv4Net(cfg.GetMeshNetInterface()) },
		Warn:       func(msg string) { log.Warn().Msg("Group: " + msg) },
	}
}

const (
	// reconcileRetry spaces restore attempts while the node is still
	// coming up (no mesh address yet, netifd mid-reload).
	reconcileRetry = 15 * time.Second
	// reconcileAttempts bounds the retries: 20 x 15 s is 5 minutes.
	reconcileAttempts = 20
)

// reconcileGroupKeys restores the stored group after a daemon start:
// supplicant configs live on tmpfs and are gone after a reboot. Early at
// boot the mesh interface may have no address yet, so failures retry.
// Reconcile is idempotent, so a retry only redoes what is missing.
// Numbered groups from earlier releases are converted first.
func reconcileGroupKeys(ctx context.Context, mgr *macsecgroup.Manager, log zerolog.Logger) {
	migrateGroupKeys(mgr.Store, log)

	ticker := time.NewTicker(reconcileRetry)
	defer ticker.Stop()

	for attempt := 1; ; attempt++ {
		err := mgr.Reconcile(ctx)
		if err == nil {
			log.Info().Int("attempt", attempt).Msg("MACsec group restored")

			return
		}

		if attempt >= reconcileAttempts {
			log.Error().Err(err).Int("attempts", attempt).Msg("Failed to restore the MACsec group; toggle it in Settings > Groups")

			return
		}

		log.Warn().Err(err).Int("attempt", attempt).Msg("MACsec group not restored yet; retrying")

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// migrateGroupKeys converts the numbered-group files of earlier releases
// (see Store.MigrateLegacy) and logs, by name only, what it kept and
// erased. A node now holds one group.
func migrateGroupKeys(store *macsecgroup.Store, log zerolog.Logger) {
	mig, err := store.MigrateLegacy()
	if err != nil {
		log.Error().Err(err).Msg("Failed to convert numbered MACsec groups")
	}

	if mig.Kept != "" {
		log.Info().Str("name", mig.Kept).Msg("MACsec groups: kept numbered group as this node's group")
	}

	for _, name := range mig.Erased {
		log.Warn().Str("name", name).Msg("MACsec groups: erased numbered group; a node now holds one group")
	}
}

// espCover is what ESP covers by block: MIND's node block when MIND runs,
// whose address plan keeps every node address in it and every client
// outside. Without MIND (ALFRED numbering mixes node and client addresses)
// there is none, and ESP covers the nodes in mesh_nodes only.
func espCover(plan *mindPlan) []netip.Prefix {
	if plan == nil {
		return nil
	}

	return []netip.Prefix{plan.subnet.NodeBlock()}
}

// espMesh is the mesh subnet for the ESP gateway tunnel: MIND's, or none
// without MIND (no node block, so no tunnel).
func espMesh(plan *mindPlan) netip.Prefix {
	if plan == nil {
		return netip.Prefix{}
	}

	return plan.subnet.Prefix()
}

// espGatewayRole hands MIND's gateway role to the ESP daemon.
func espGatewayRole(esp *espgroup.Daemon) func(self bool, via netip.Addr) {
	return func(self bool, via netip.Addr) {
		esp.SetGateway(espgroup.GatewayRole{Self: self, Via: via})
	}
}

// meshNodeLister is the query meshNodeAddrs needs.
type meshNodeLister interface {
	ListMeshNodes(ctx context.Context) ([]models.MeshNode, error)
}

// meshNodeAddrs returns the IPv4 addresses of the mesh nodes alfred has
// reported. Unparsable rows are skipped.
func meshNodeAddrs(ctx context.Context, db meshNodeLister) ([]netip.Addr, error) {
	nodes, err := db.ListMeshNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("list mesh nodes: %w", err)
	}

	out := make([]netip.Addr, 0, len(nodes))

	for _, n := range nodes {
		if a, parseErr := netip.ParseAddr(n.IpAddr); parseErr == nil && a.Is4() {
			out = append(out, a)
		}
	}

	return out, nil
}

// interfaceIPv4 returns the first IPv4 address on the named interface.
func interfaceIPv4(name string) (netip.Addr, error) {
	n, err := interfaceIPv4Addr(name)
	if err != nil {
		return netip.Addr{}, err
	}

	a, ok := netip.AddrFromSlice(n.IP.To4())
	if !ok {
		return netip.Addr{}, errors.New("no IPv4 address on " + name)
	}

	return a, nil
}

// interfaceIPv4Net returns the network of the first IPv4 address on the
// named interface.
func interfaceIPv4Net(name string) (*net.IPNet, error) {
	n, err := interfaceIPv4Addr(name)
	if err != nil {
		return nil, err
	}

	return &net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}, nil
}

// interfaceIPv4Addr returns the first IPv4 address on the named interface,
// with its mask.
func interfaceIPv4Addr(name string) (*net.IPNet, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", name, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("addresses of %s: %w", name, err)
	}

	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			return ipnet, nil
		}
	}

	return nil, errors.New("no IPv4 address on " + name)
}
