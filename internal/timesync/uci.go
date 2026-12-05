package timesync

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/digineo/go-uci/v2"

	"github.com/openmanet/openmanetd/internal/network"
)

const (
	systemConfig      = "system"
	timeserverType    = "timeserver"
	timeserverSection = "ntp"
)

// SavedServersPath keeps the system.ntp server list openmanetd removed, so
// RestoreNTPServers can put it back when time sync is disabled.
const SavedServersPath = "/etc/openmanetd/ntp-servers.saved"

// EnsureNTPServer sets system.ntp so the OpenWrt ntpd init script starts
// ntpd as a server (enabled=1, enable_server=1) and configures no internet
// servers. Plain NTP to public servers is neither encrypted nor
// authenticated, so mesh time comes only from GPS nodes and orphan mode.
// The init script skips ntpd entirely when there are no servers and
// enable_server is 0, which is the stock state once the pool list is gone.
// The removed servers are saved to savedPath first (once). It reports
// whether anything changed; changes are committed.
func EnsureNTPServer(reader network.ConfigReader, files FileStore, savedPath string) (bool, error) {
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
		if err := saveServers(files, savedPath, values); err != nil {
			return false, err
		}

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

// saveServers records the server list unless an earlier save exists (the
// first save is the operator's list; later ones would be empty or ours).
func saveServers(files FileStore, savedPath string, servers []string) error {
	if _, err := os.Lstat(savedPath); err == nil {
		return nil
	}

	if _, err := files.WriteIfChanged(savedPath, []byte(strings.Join(servers, "\n")+"\n"), 0o644, -1); err != nil {
		return fmt.Errorf("timesync: save ntp servers: %w", err)
	}

	return nil
}

// RestoreNTPServers puts back the server list EnsureNTPServer removed and
// deletes the saved copy. It reports whether it changed anything.
func RestoreNTPServers(reader network.ConfigReader, files FileStore, savedPath string) (bool, error) {
	data, err := os.ReadFile(savedPath) //nolint:gosec // G304: fixed path
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("timesync: read saved ntp servers: %w", err)
	}

	servers := strings.Fields(string(data))
	if len(servers) > 0 {
		if err := reader.SetType(systemConfig, timeserverSection, "server", uci.TypeList, servers...); err != nil {
			return false, fmt.Errorf("timesync: restore system.ntp.server: %w", err)
		}

		if err := reader.Commit(); err != nil {
			return false, fmt.Errorf("timesync: commit system: %w", err)
		}
	}

	if _, err := files.Remove(savedPath); err != nil {
		return false, err
	}

	return len(servers) > 0, nil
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
