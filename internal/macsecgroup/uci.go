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

	// groupSubnetBase puts group n in 10.(200+n).0.0/16: 10.201 to
	// 10.208. 10.41/16 is the mesh and 10.42.0.1 was the fresh-flash
	// address on older releases, so the low 10.4x ranges are avoided.
	groupSubnetBase = 200
	groupNetmask    = "255.255.0.0"
)

// uciOpt is one option write in the network config.
type uciOpt struct {
	name  string
	value string
	list  bool
}

// GroupAddress maps the node's mesh IPv4 (10.41.x.y) to its address in
// group n: 10.(200+n).x.y. Host parts are unique on the mesh, so they
// stay unique inside every group.
func GroupAddress(meshIP net.IP, n int) (string, error) {
	ip4 := meshIP.To4()
	if ip4 == nil {
		return "", fmt.Errorf("macsecgroup: mesh address %q is not IPv4", meshIP)
	}

	if n < MinGroup || n > MaxGroup {
		return "", fmt.Errorf("macsecgroup: group number %d out of range", n)
	}

	return "10." + strconv.Itoa(groupSubnetBase+n) + "." +
		strconv.Itoa(int(ip4[2])) + "." + strconv.Itoa(int(ip4[3])), nil
}

// bridgeSection is the UCI section name of group n's bridge device
// (section names cannot contain hyphens).
func bridgeSection(n int) string { return "br_grp" + strconv.Itoa(n) }

// ApplyGroupNetwork writes group n's bridge, interface and firewall
// zone, replacing any earlier copy, and commits. The caller reloads
// network and firewall.
func ApplyGroupNetwork(reader network.ConfigReader, n int, ipaddr string) error {
	if err := removeGroupSections(reader, n); err != nil {
		return err
	}

	br := bridgeSection(n)
	if err := reader.AddSection(uciNetwork, br, uciDevice); err != nil {
		return fmt.Errorf("add bridge section: %w", err)
	}

	err := setOptions(reader, br, []uciOpt{
		{name: "name", value: BridgeName(n)},
		{name: "type", value: "bridge"},
		// The MACsec link exists only while the group runs; keep the
		// bridge (and its address) up without it.
		{name: "bridge_empty", value: "1"},
		{name: "ports", value: LinkName(n), list: true},
	})
	if err != nil {
		return err
	}

	iface := NetworkName(n)
	if addErr := reader.AddSection(uciNetwork, iface, uciInterface); addErr != nil {
		return fmt.Errorf("add interface section: %w", addErr)
	}

	err = setOptions(reader, iface, []uciOpt{
		{name: "device", value: BridgeName(n)},
		{name: "proto", value: "static"},
		{name: "ipaddr", value: ipaddr},
		{name: "netmask", value: groupNetmask},
	})
	if err != nil {
		return err
	}

	// fw4 rejects input on interfaces in no zone, so the group gets its
	// own zone (input/output/forward ACCEPT, no forwardings to others).
	if _, err := network.GetOrCreateZone(reader, iface); err != nil {
		return fmt.Errorf("create firewall zone: %w", err)
	}

	if err := reader.Commit(); err != nil {
		return fmt.Errorf("commit group network: %w", err)
	}

	return nil
}

// RemoveGroupNetwork deletes group n's bridge, interface and firewall
// zone and commits. Missing sections are not an error.
func RemoveGroupNetwork(reader network.ConfigReader, n int) error {
	if err := removeGroupSections(reader, n); err != nil {
		return err
	}

	if err := reader.Commit(); err != nil {
		return fmt.Errorf("commit group network removal: %w", err)
	}

	return nil
}

func removeGroupSections(reader network.ConfigReader, n int) error {
	if err := delIfPresent(reader, uciNetwork, uciDevice, bridgeSection(n)); err != nil {
		return err
	}

	if err := delIfPresent(reader, uciNetwork, uciInterface, NetworkName(n)); err != nil {
		return err
	}

	zones, err := reader.GetSections(uciFirewall, uciZone)
	if err != nil {
		return fmt.Errorf("list firewall zones: %w", err)
	}

	for _, z := range zones {
		name, ok := reader.Get(uciFirewall, z, "name")
		if !ok || len(name) == 0 || name[0] != NetworkName(n) {
			continue
		}

		if err := reader.DelSection(uciFirewall, z); err != nil {
			return fmt.Errorf("delete firewall zone %s: %w", z, err)
		}
	}

	return nil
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
