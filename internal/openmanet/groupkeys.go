package openmanet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
	"github.com/rs/zerolog"
)

// newGroupKeyManager builds the MACsec group key manager. The group runs
// on a VLAN of the batman-adv interface, and its link takes bat0's place
// in the mesh bridge.
func newGroupKeyManager(cfg *config.Config, log zerolog.Logger) *macsecgroup.Manager {
	return &macsecgroup.Manager{
		Store: macsecgroup.NewStore(macsecgroup.DefaultStoreDir),
		Sys:   &macsecgroup.OSSystem{},
		// A fresh reader per operation: go-uci caches whole configs, and a
		// long-lived copy would commit stale network/firewall state.
		UCI:        func() network.ConfigReader { return network.NewUCINetworkConfigReader() },
		Reloader:   &system.InitDReloader{},
		Parent:     cfg.GetAlfredBatInterface,
		MeshBridge: cfg.GetMeshNetInterface,
		MeshNet:    func() (*net.IPNet, error) { return interfaceIPv4Net(cfg.GetMeshNetInterface()) },
		Warn:       func(msg string) { log.Warn().Msg("MACsec group: " + msg) },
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

// watchGroupKeys runs the MKA merge watchdog (see macsecgroup.Watch) for
// the daemon's lifetime and logs every supplicant restart and group
// rebuild it makes.
func watchGroupKeys(ctx context.Context, mgr *macsecgroup.Manager, log zerolog.Logger) {
	mgr.Watch(ctx, func(err error) {
		if err != nil {
			log.Error().Err(err).Msg("MACsec group watchdog could not restart the supplicant")

			return
		}

		log.Warn().Msg("MACsec groups: key leader missed a member's key after a merge; restarted its supplicant")
	}, func(err error) {
		if err != nil {
			log.Error().Err(err).Msg("MACsec group watchdog could not rebuild the group's missing links")

			return
		}

		log.Warn().Msg("MACsec groups: the group's links had disappeared; rebuilt them")
	})
}

// interfaceIPv4Net returns the network of the first IPv4 address on the
// named interface.
func interfaceIPv4Net(name string) (*net.IPNet, error) {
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
			return &net.IPNet{IP: ipnet.IP.Mask(ipnet.Mask), Mask: ipnet.Mask}, nil
		}
	}

	return nil, errors.New("no IPv4 address on " + name)
}
