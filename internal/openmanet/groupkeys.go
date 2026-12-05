package openmanet

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
	"github.com/rs/zerolog"
)

// newGroupKeyManager builds the MACsec group key manager. Groups run on
// the batman-adv interface; addresses derive from the mesh interface.
func newGroupKeyManager(cfg *config.Config) *macsecgroup.Manager {
	return &macsecgroup.Manager{
		Store:    macsecgroup.NewStore(macsecgroup.DefaultStoreDir),
		Sys:      &macsecgroup.OSSystem{},
		UCI:      network.NewUCINetworkConfigReader(),
		Reloader: &system.InitDReloader{},
		Parent:   cfg.GetAlfredBatInterface,
		MeshIP:   func() (net.IP, error) { return interfaceIPv4(cfg.GetMeshNetInterface()) },
	}
}

// reconcileGroupKeys restores every stored group after a daemon start:
// supplicant configs live on tmpfs and are gone after a reboot.
func reconcileGroupKeys(ctx context.Context, mgr *macsecgroup.Manager, log zerolog.Logger) {
	if err := mgr.Reconcile(ctx); err != nil {
		log.Error().Err(err).Msg("Failed to restore MACsec groups")

		return
	}

	log.Info().Msg("MACsec groups restored")
}

// interfaceIPv4 returns the first IPv4 address on the named interface.
func interfaceIPv4(name string) (net.IP, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", name, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("addresses of %s: %w", name, err)
	}

	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return ip4, nil
			}
		}
	}

	return nil, errors.New("no IPv4 address on " + name)
}
