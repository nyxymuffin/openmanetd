package timesync

import (
	"fmt"
	"slices"

	"github.com/digineo/go-uci/v2"

	"github.com/openmanet/openmanetd/internal/network"
)

const (
	systemConfig      = "system"
	timeserverType    = "timeserver"
	timeserverSection = "ntp"
)

// EnsureNTPServer sets system.ntp so the OpenWrt ntpd init script starts
// ntpd as a server (enabled=1, enable_server=1) and configures no internet
// servers. Plain NTP to public servers is neither encrypted nor
// authenticated, so mesh time comes only from GPS nodes and orphan mode.
// The init script skips ntpd entirely when there are no servers and
// enable_server is 0, which is the stock state once the pool list is gone.
// It reports whether anything changed; changes are committed.
func EnsureNTPServer(reader network.ConfigReader) (bool, error) {
	changed, err := ensureTimeserverSection(reader)
	if err != nil {
		return false, err
	}

	for _, opt := range []string{"enabled", "enable_server"} {
		if values, ok := reader.Get(systemConfig, timeserverSection, opt); ok && slices.Equal(values, []string{"1"}) {
			continue
		}

		if err := reader.SetType(systemConfig, timeserverSection, opt, uci.TypeOption, "1"); err != nil {
			return false, fmt.Errorf("timesync: set system.ntp.%s: %w", opt, err)
		}

		changed = true
	}

	if values, ok := reader.Get(systemConfig, timeserverSection, "server"); ok && len(values) > 0 {
		if err := reader.Del(systemConfig, timeserverSection, "server"); err != nil {
			return false, fmt.Errorf("timesync: delete system.ntp.server: %w", err)
		}

		changed = true
	}

	if !changed {
		return false, nil
	}

	if err := reader.Commit(); err != nil {
		return false, fmt.Errorf("timesync: commit system: %w", err)
	}

	return true, nil
}

func ensureTimeserverSection(reader network.ConfigReader) (bool, error) {
	sections, err := reader.GetSections(systemConfig, timeserverType)
	if err != nil {
		return false, fmt.Errorf("timesync: list system timeserver sections: %w", err)
	}

	if slices.Contains(sections, timeserverSection) {
		return false, nil
	}

	if err := reader.AddSection(systemConfig, timeserverSection, timeserverType); err != nil {
		return false, fmt.Errorf("timesync: add system.ntp: %w", err)
	}

	return true, nil
}
