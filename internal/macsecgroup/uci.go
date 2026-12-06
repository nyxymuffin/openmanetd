package macsecgroup

import (
	"fmt"
	"net"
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

	groupNetmask = "255.255.0.0"

	// bridgeSection is the UCI section name of the group's bridge device
	// (section names cannot contain hyphens).
	bridgeSection = "br_grp"
)

// uciOpt is one option write in the network config.
type uciOpt struct {
	name  string
	value string
	list  bool
}

// GroupAddress maps the node's mesh IPv4 (10.41.x.y) to its address in
// the group's subnet: 10.<id.SubnetOctet>.x.y. Host parts are unique on
// the mesh, so they stay unique inside the group.
func GroupAddress(meshIP net.IP, id Identity) (string, error) {
	ip4 := meshIP.To4()
	if ip4 == nil {
		return "", fmt.Errorf("macsecgroup: mesh address %q is not IPv4", meshIP)
	}

	return "10." + strconv.Itoa(id.SubnetOctet) + "." +
		strconv.Itoa(int(ip4[2])) + "." + strconv.Itoa(int(ip4[3])), nil
}

// legacyBridgeSection is numbered group n's bridge section.
func legacyBridgeSection(n int) string { return bridgeSection + strconv.Itoa(n) }

// ApplyGroupNetwork writes the group's bridge, interface and firewall
// zone, replacing any earlier copy, and commits. The caller reloads
// network and firewall.
func ApplyGroupNetwork(reader network.ConfigReader, ipaddr string) error {
	if err := removeSections(reader, NetworkName, bridgeSection); err != nil {
		return err
	}

	if err := reader.AddSection(uciNetwork, bridgeSection, uciDevice); err != nil {
		return fmt.Errorf("add bridge section: %w", err)
	}

	err := setOptions(reader, bridgeSection, []uciOpt{
		{name: "name", value: BridgeName},
		{name: "type", value: "bridge"},
		// The MACsec link exists only while the group runs; keep the
		// bridge (and its address) up without it.
		{name: "bridge_empty", value: "1"},
		{name: "ports", value: LinkName, list: true},
	})
	if err != nil {
		return err
	}

	if addErr := reader.AddSection(uciNetwork, NetworkName, uciInterface); addErr != nil {
		return fmt.Errorf("add interface section: %w", addErr)
	}

	err = setOptions(reader, NetworkName, []uciOpt{
		{name: "device", value: BridgeName},
		{name: "proto", value: "static"},
		{name: "ipaddr", value: ipaddr},
		{name: "netmask", value: groupNetmask},
	})
	if err != nil {
		return err
	}

	// fw4 rejects input on interfaces in no zone, so the group gets its
	// own zone (input/output/forward ACCEPT, no forwardings to others).
	if _, err := network.GetOrCreateZone(reader, NetworkName); err != nil {
		return fmt.Errorf("create firewall zone: %w", err)
	}

	if err := reader.Commit(); err != nil {
		return fmt.Errorf("commit group network: %w", err)
	}

	return nil
}

// RemoveGroupNetwork deletes the group's bridge, interface and firewall
// zone and commits. Missing sections are not an error.
func RemoveGroupNetwork(reader network.ConfigReader) error {
	if err := removeSections(reader, NetworkName, bridgeSection); err != nil {
		return err
	}

	if err := reader.Commit(); err != nil {
		return fmt.Errorf("commit group network removal: %w", err)
	}

	return nil
}

// RemoveLegacyGroupNetworks deletes the sections numbered groups 1-8
// left behind (grpN, br_grpN and their zones) and commits when anything
// was removed. It reports whether it removed anything.
func RemoveLegacyGroupNetworks(reader network.ConfigReader) (bool, error) {
	removed := false

	for n := 1; n <= LegacyMaxGroup; n++ {
		netName, br := LegacyNetworkName(n), legacyBridgeSection(n)
		if !networkPresent(reader, netName, br) {
			continue
		}

		if err := removeSections(reader, netName, br); err != nil {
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
// named netName, or covering only that network (GetOrCreateZone appends
// a counter to the name when netName is already taken).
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

// GroupNetworkPresent reports whether any UCI section of the group
// exists.
func GroupNetworkPresent(reader network.ConfigReader) bool {
	return networkPresent(reader, NetworkName, bridgeSection)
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

func setOptions(reader network.ConfigReader, section string, opts []uciOpt) error {
	for _, o := range opts {
		typ := uci.TypeOption
		if o.list {
			typ = uci.TypeList
		}

		if err := reader.SetType(uciNetwork, section, o.name, typ, o.value); err != nil {
			return fmt.Errorf("set network.%s.%s: %w", section, o.name, err)
		}
	}

	return nil
}
