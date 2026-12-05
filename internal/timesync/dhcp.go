package timesync

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/digineo/go-uci/v2"

	"github.com/openmanet/openmanetd/internal/network"
)

const (
	dhcpConfig     = "dhcp"
	dhcpPoolType   = "dhcp"
	dhcpOptionName = "dhcp_option"

	// NTPServerDHCPOption is DHCP option 42 (NTP servers, RFC 2132 8.3).
	// dnsmasq replaces 0.0.0.0 with its own address on the interface that
	// served the lease, so each EUD is pointed at the node it got its
	// address from.
	NTPServerDHCPOption = "42,0.0.0.0"
)

// ErrNoDHCPPool is returned when no dnsmasq pool serves the mesh interface.
var ErrNoDHCPPool = errors.New("timesync: no DHCP pool for the mesh interface")

// EnsureDHCPNTPOption adds DHCP option 42 to the dnsmasq pool serving iface
// (the UCI network name, e.g. "ahwlan"), keeping any options already there.
// It reports whether it changed anything; changes are committed.
func EnsureDHCPNTPOption(reader network.ConfigReader, iface string) (bool, error) {
	section, err := findDHCPPool(reader, iface)
	if err != nil {
		return false, err
	}

	current, _ := reader.Get(dhcpConfig, section, dhcpOptionName)
	if slices.ContainsFunc(current, isNTPServerOption) {
		return false, nil // ours, or the operator's own NTP server choice
	}

	values := append(slices.Clone(current), NTPServerDHCPOption)
	if err := reader.SetType(dhcpConfig, section, dhcpOptionName, uci.TypeList, values...); err != nil {
		return false, fmt.Errorf("timesync: set dhcp.%s.dhcp_option: %w", section, err)
	}

	if err := reader.Commit(); err != nil {
		return false, fmt.Errorf("timesync: commit dhcp: %w", err)
	}

	return true, nil
}

// RemoveDHCPNTPOption takes openmanetd's option 42 back out of the pool
// serving iface. It reports whether it changed anything.
func RemoveDHCPNTPOption(reader network.ConfigReader, iface string) (bool, error) {
	section, err := findDHCPPool(reader, iface)
	if err != nil {
		return false, err
	}

	current, _ := reader.Get(dhcpConfig, section, dhcpOptionName)
	if !slices.Contains(current, NTPServerDHCPOption) {
		return false, nil
	}

	rest := slices.DeleteFunc(slices.Clone(current), func(v string) bool { return v == NTPServerDHCPOption })

	if len(rest) == 0 {
		err = reader.Del(dhcpConfig, section, dhcpOptionName)
	} else {
		err = reader.SetType(dhcpConfig, section, dhcpOptionName, uci.TypeList, rest...)
	}

	if err != nil {
		return false, fmt.Errorf("timesync: update dhcp.%s.dhcp_option: %w", section, err)
	}

	if err := reader.Commit(); err != nil {
		return false, fmt.Errorf("timesync: commit dhcp: %w", err)
	}

	return true, nil
}

// isNTPServerOption matches any dnsmasq spelling of DHCP option 42.
func isNTPServerOption(v string) bool {
	v = strings.TrimSpace(v)

	return strings.HasPrefix(v, "42,") || strings.HasPrefix(v, "option:42,") || strings.HasPrefix(v, "option:ntp-server,")
}

func findDHCPPool(reader network.ConfigReader, iface string) (string, error) {
	sections, err := reader.GetSections(dhcpConfig, dhcpPoolType)
	if err != nil {
		return "", fmt.Errorf("timesync: list dhcp pools: %w", err)
	}

	for _, sec := range sections {
		if v, ok := reader.Get(dhcpConfig, sec, "interface"); ok && slices.Equal(v, []string{iface}) {
			return sec, nil
		}
	}

	return "", fmt.Errorf("%w %q", ErrNoDHCPPool, iface)
}
