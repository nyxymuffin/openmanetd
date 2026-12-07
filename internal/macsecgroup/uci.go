package macsecgroup

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/digineo/go-uci/v2"
	"github.com/openmanet/openmanetd/internal/network"
)

const (
	uciNetwork  = "network"
	uciFirewall = "firewall"

	uciDevice    = "device"
	uciInterface = "interface"
	uciZone      = "zone"

	// bridgeSection was the UCI section of the separate group bridge
	// (br-grp) before the group link moved into the mesh bridge. Only
	// legacy cleanup uses it.
	bridgeSection = "br_grp"
)

// ErrNoMeshBridge is returned when the mesh bridge (br-ahwlan) has no UCI
// device section, so the group link has nowhere to go.
var ErrNoMeshBridge = errors.New("macsecgroup: mesh bridge not found in network config")

// legacyBridgeSection is numbered group n's bridge section.
func legacyBridgeSection(n int) string { return bridgeSection + strconv.Itoa(n) }

// AttachToMeshBridge makes the group link the mesh bridge's way onto the
// mesh: LinkName replaces parent (bat0) in the bridge's ports, so every
// frame the radio and its local devices send to the mesh goes through
// MACsec, and plain mesh frames no longer reach the bridge. It commits
// when it changes anything and reports whether it did. The caller reloads
// network.
func AttachToMeshBridge(reader network.ConfigReader, bridge, parent string) (bool, error) {
	return setMeshBridgeUplink(reader, bridge, LinkName, parent)
}

// DetachFromMeshBridge puts parent (bat0) back in the mesh bridge's ports
// in place of the group link, returning the radio to the plain mesh. It
// commits when it changes anything and reports whether it did.
func DetachFromMeshBridge(reader network.ConfigReader, bridge, parent string) (bool, error) {
	return setMeshBridgeUplink(reader, bridge, parent, LinkName)
}

// MeshBridgeHasGroup reports whether the group link is one of the mesh
// bridge's ports.
func MeshBridgeHasGroup(reader network.ConfigReader, bridge string) bool {
	section, err := network.FindBridgeBySectionName(reader, bridge)
	if err != nil || section == "" {
		return false
	}

	ports, _ := reader.Get(uciNetwork, section, "ports")

	return slices.Contains(ports, LinkName)
}

// setMeshBridgeUplink rewrites the bridge's ports so that add is present
// in place of remove, keeping the other ports and their order.
func setMeshBridgeUplink(reader network.ConfigReader, bridge, add, remove string) (bool, error) {
	section, err := network.FindBridgeBySectionName(reader, bridge)
	if err != nil {
		return false, fmt.Errorf("find mesh bridge %s: %w", bridge, err)
	}

	if section == "" {
		return false, fmt.Errorf("%w: %s", ErrNoMeshBridge, bridge)
	}

	ports, _ := reader.Get(uciNetwork, section, "ports")

	updated := make([]string, 0, len(ports)+1)
	for _, p := range ports {
		if p != remove && p != add {
			updated = append(updated, p)
		}
	}

	updated = append(updated, add)

	if slices.Equal(ports, updated) {
		return false, nil
	}

	// Delete then set: a list write appends on some readers.
	if err := reader.Del(uciNetwork, section, "ports"); err != nil {
		return false, fmt.Errorf("clear %s ports: %w", bridge, err)
	}

	if err := reader.SetType(uciNetwork, section, "ports", uci.TypeList, updated...); err != nil {
		return false, fmt.Errorf("set %s ports: %w", bridge, err)
	}

	if err := reader.Commit(); err != nil {
		return false, fmt.Errorf("commit mesh bridge ports: %w", err)
	}

	return true, nil
}

// RemoveLegacyGroupNetworks deletes the sections earlier group layouts
// left behind: numbered groups 1-8 (grpN, br_grpN and their zones) and
// the separate group bridge (grp, br_grp and its zone). It commits when
// anything was removed and reports whether it removed anything.
func RemoveLegacyGroupNetworks(reader network.ConfigReader) (bool, error) {
	type names struct{ netName, br string }

	legacy := make([]names, 0, LegacyMaxGroup+1)
	legacy = append(legacy, names{NetworkName, bridgeSection})

	for n := 1; n <= LegacyMaxGroup; n++ {
		legacy = append(legacy, names{LegacyNetworkName(n), legacyBridgeSection(n)})
	}

	removed := false

	for _, l := range legacy {
		if !networkPresent(reader, l.netName, l.br) {
			continue
		}

		if err := removeSections(reader, l.netName, l.br); err != nil {
			return removed, err
		}

		removed = true
	}

	if !removed {
		return false, nil
	}

	if err := reader.Commit(); err != nil {
		return true, fmt.Errorf("commit legacy group removal: %w", err)
	}

	return true, nil
}

func removeSections(reader network.ConfigReader, netName, br string) error {
	if err := delIfPresent(reader, uciNetwork, uciDevice, br); err != nil {
		return err
	}

	if err := delIfPresent(reader, uciNetwork, uciInterface, netName); err != nil {
		return err
	}

	zones, err := zonesFor(reader, netName)
	if err != nil {
		return err
	}

	for _, z := range zones {
		if err := reader.DelSection(uciFirewall, z); err != nil {
			return fmt.Errorf("delete firewall zone %s: %w", z, err)
		}
	}

	return nil
}

// zonesFor lists the firewall zones that belong to network netName:
// named netName, or covering only that network (GetOrCreateZone appended
// a counter to the name when netName was already taken).
func zonesFor(reader network.ConfigReader, netName string) ([]string, error) {
	zones, err := reader.GetSections(uciFirewall, uciZone)
	if err != nil {
		return nil, fmt.Errorf("list firewall zones: %w", err)
	}

	var out []string

	for _, z := range zones {
		name, _ := reader.Get(uciFirewall, z, "name")
		nets, _ := reader.Get(uciFirewall, z, "network")

		if (len(name) == 1 && name[0] == netName) || (len(nets) == 1 && nets[0] == netName) {
			out = append(out, z)
		}
	}

	return out, nil
}

func networkPresent(reader network.ConfigReader, netName, br string) bool {
	for _, c := range []struct{ typ, section string }{
		{uciDevice, br},
		{uciInterface, netName},
	} {
		if sections, err := reader.GetSections(uciNetwork, c.typ); err == nil && slices.Contains(sections, c.section) {
			return true
		}
	}

	zones, err := zonesFor(reader, netName)

	return err == nil && len(zones) > 0
}

func delIfPresent(reader network.ConfigReader, config, typ, section string) error {
	sections, err := reader.GetSections(config, typ)
	if err != nil {
		return fmt.Errorf("list %s %s sections: %w", config, typ, err)
	}

	if !slices.Contains(sections, section) {
		return nil
	}

	if err := reader.DelSection(config, section); err != nil {
		return fmt.Errorf("delete %s.%s: %w", config, section, err)
	}

	return nil
}
