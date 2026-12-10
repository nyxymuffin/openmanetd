package mind

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"

	"github.com/rs/zerolog"

	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/util"
)

// DefaultRenumberMarkPath is where FileMark keeps the renumber mark. It is
// on flash, so it survives the renumber's reboot, and is written at most
// once per renumber.
const DefaultRenumberMarkPath = "/etc/openmanetd/mind-renumbered"

// UCIRenumber applies a slot the way the ALFRED reservation worker's
// applyReservationWithDeps does (internal/mgmt/address_reservation.go),
// with the address and DHCP start taken from the slot instead of from
// mesh_nodes: it writes network.<section> (static, the slot address,
// 255.255.0.0, the IPv6 defaults, the bridge device) and dhcp.<section>
// (the slot's 16-lease window), sets openmanetd.config.dhcpconfigured,
// removes the wizard's lan sections on a non-gateway, and reboots so every
// service comes back on the new address.
type UCIRenumber struct {
	Network   network.ConfigReader
	DHCP      network.DHCPConfigReader
	OpenMANET network.OpenMANETConfigReader
	// ReloadNetwork runs /etc/init.d/network reload after the lan cleanup.
	ReloadNetwork func(ctx context.Context) error
	// Reboot reboots the node (system.Reboot).
	Reboot func() error
	Log    zerolog.Logger
	// Interface is the mesh bridge (br-ahwlan); its UCI sections are named
	// without the br- prefix.
	Interface string
	Subnet    Subnet
}

// Renumber writes the slot to UCI and reboots. The readers are reloaded
// from disk first: go-uci commits its whole cached tree, so a stale cache
// would revert what the wizard or the DNS writer changed since.
func (u UCIRenumber) Renumber(ctx context.Context, space Space, slot uint32) error {
	addr, err := u.Subnet.Address(space, slot)
	if err != nil {
		return err
	}

	dhcpStart, err := u.Subnet.DHCPStart(space, slot)
	if err != nil {
		return err
	}

	for _, r := range []interface{ ReloadConfig() error }{u.Network, u.DHCP, u.OpenMANET} {
		if reloadErr := r.ReloadConfig(); reloadErr != nil {
			return fmt.Errorf("mind: renumber: reload UCI: %w", reloadErr)
		}
	}

	section, err := util.InterfaceWithoutBridge(u.Interface)
	if err != nil {
		section = u.Interface // not a bridge: the section has the interface's own name
	}

	err = network.SetNetworkConfigWithReader(section, &network.UCINetwork{
		Proto:          network.DefaultNetworkProto,
		IPAddr:         addr.String(),
		NetMask:        network.DefaultNetworkMask,
		IPV6Class:      network.DefaultIPv6Class,
		IPV6IfaceID:    network.DefaultIPv6IfaceID,
		IPV6Assignment: network.DefaultIPv6Assign,
		Device:         u.Interface,
	}, u.Network)
	if err != nil {
		return fmt.Errorf("mind: renumber: set network config: %w", err)
	}

	err = network.SetDHCPConfigWithReader(section, &network.UCIDHCP{
		Interface: section,
		Start:     strconv.Itoa(dhcpStart),
		Limit:     strconv.Itoa(DHCPLeases),
		LeaseTime: network.DefaultDHCPLeaseTime,
		Force:     "1",
	}, u.DHCP)
	if err != nil {
		return fmt.Errorf("mind: renumber: set DHCP config: %w", err)
	}

	if err = network.SetDHCPConfiguredWithReader(u.OpenMANET); err != nil {
		return fmt.Errorf("mind: renumber: mark DHCP configured: %w", err)
	}

	if space != SpaceGateway {
		if err = u.cleanUp(ctx); err != nil {
			return err
		}
	}

	u.Log.Info().Str("address", addr.String()).Int("dhcpStart", dhcpStart).Msg("mind: rebooting to apply the slot")

	if err = u.Reboot(); err != nil {
		return fmt.Errorf("mind: renumber: reboot: %w", err)
	}

	return nil
}

// cleanUp removes the wizard's bootstrap lan network and DHCP sections and
// reloads the network, as cleanUpInterfacesWithDeps does for a non-gateway.
func (u UCIRenumber) cleanUp(ctx context.Context) error {
	if network.NetworkSectionExistsWithReader("lan", u.Network) {
		if err := network.DeleteNetworkConfigWithReader("lan", u.Network); err != nil {
			return fmt.Errorf("mind: renumber: delete lan network section: %w", err)
		}
	}

	if err := u.Network.Commit(); err != nil {
		return fmt.Errorf("mind: renumber: commit network config: %w", err)
	}

	if network.DHCPSectionExistsWithReader("lan", u.DHCP) {
		if err := network.DeleteDHCPConfigWithReader("lan", u.DHCP); err != nil {
			return fmt.Errorf("mind: renumber: delete lan DHCP section: %w", err)
		}
	}

	if err := u.DHCP.Commit(); err != nil {
		return fmt.Errorf("mind: renumber: commit DHCP config: %w", err)
	}

	if err := u.ReloadNetwork(ctx); err != nil {
		return fmt.Errorf("mind: renumber: reload network: %w", err)
	}

	return nil
}

// FileMark is a RenumberMark kept as the presence of a file.
type FileMark struct{ Path string }

// Renumbered reports whether the mark file exists.
func (f FileMark) Renumbered() (bool, error) {
	_, err := os.Stat(f.Path)

	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("mind: renumber mark: %w", err)
	}
}

// SetRenumbered creates the mark file.
func (f FileMark) SetRenumbered() error {
	if err := os.WriteFile(f.Path, nil, 0o600); err != nil {
		return fmt.Errorf("mind: renumber mark: %w", err)
	}

	return nil
}

// ClearRenumbered removes the mark file; a missing one is not an error.
func (f FileMark) ClearRenumbered() error {
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("mind: renumber mark: %w", err)
	}

	return nil
}
