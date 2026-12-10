package timesync

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/digineo/go-uci/v2"
	"github.com/rs/zerolog"

	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
	"github.com/openmanet/openmanetd/internal/util"
)

const (
	// ntpdService is the OpenWrt init script name.
	ntpdService = "ntpd"
	// dnsmasqService serves the mesh DHCP pool.
	dnsmasqService = "dnsmasq"
	// ntpGroup and ntpUser are what ntpd drops to (ntpd -u ntp:ntp).
	ntpGroup = "ntp"
	ntpUser  = "ntp"
	// DefaultGPSDAddr is gpsd's local control socket.
	DefaultGPSDAddr = "localhost:2947"
	// DefaultPPSClassDir lists the kernel's PPS sources.
	DefaultPPSClassDir = "/sys/class/pps"
	// DefaultBoardFragmentDir holds board ntpd fragments, included before ours.
	DefaultBoardFragmentDir = "/etc/ntpd.d"

	// serviceTimeout bounds one init script call, so a hung script cannot
	// stop the reconcile loop.
	serviceTimeout = 30 * time.Second
)

// NodeOptions select the real dependencies on a node.
type NodeOptions struct {
	// IsGateway reports whether batman-adv runs in gw_mode server; nil means
	// asking batctl.
	IsGateway func() bool
	// MeshNetInterface is the mesh bridge, e.g. "br-ahwlan".
	MeshNetInterface string
	GPSDAddr         string
	PPSClassDir      string
	BoardFragmentDir string
	// UCIDir is the UCI config directory; empty means uci.DefaultTreePath.
	UCIDir string
	// GNSSEnabled is true when GNSS is enabled and the board supports it;
	// otherwise the node is never a GPS node.
	GNSSEnabled bool
}

func (o *NodeOptions) defaults() {
	if o.GPSDAddr == "" {
		o.GPSDAddr = DefaultGPSDAddr
	}

	if o.PPSClassDir == "" {
		o.PPSClassDir = DefaultPPSClassDir
	}

	if o.BoardFragmentDir == "" {
		o.BoardFragmentDir = DefaultBoardFragmentDir
	}

	if o.UCIDir == "" {
		o.UCIDir = uci.DefaultTreePath
	}

	if o.IsGateway == nil {
		o.IsGateway = batmanGateway
	}
}

// batmanGateway asks batman-adv whether this node is a gateway. A failed
// query (batctl missing, mesh down) counts as not a gateway.
func batmanGateway() bool {
	cfg, err := batmanadv.GetMeshConfig("")
	if err != nil {
		return false
	}

	return cfg.IsGatewayMode()
}

// NodeDeps returns the manager dependencies for a real node: UCI for the
// mesh credentials, subnet and system.ntp, gpsd and sysfs for the role, the
// local filesystem for the files and the init scripts for restarts.
func NodeDeps(opts NodeOptions) (Deps, error) {
	section, err := util.InterfaceWithoutBridge(opts.MeshNetInterface)
	if err != nil {
		return Deps{}, fmt.Errorf("timesync: mesh interface %q: %w", opts.MeshNetInterface, err)
	}

	opts.defaults()

	reader := NewTreeReader(opts.UCIDir)
	files := DiskFiles{ServiceUIDs: lookupNTPUser()}

	return Deps{
		Facts:        func(ctx context.Context) (Facts, error) { return readNodeFacts(ctx, reader, section, opts) },
		Files:        files,
		EnsureServer: func() (bool, error) { return EnsureNTPServer(reader, files, SavedServersPath) },
		RestartNTPD:  func(ctx context.Context) error { return runService(ctx, ntpdService, "restart") },
		NTPGroupID:   lookupNTPGroup,
		EnsureDHCP:   func() (bool, error) { return EnsureDHCPNTPOption(reader, section) },
		ReloadDHCP:   func(ctx context.Context) error { return runService(ctx, dnsmasqService, "reload") },
		PPSReach:     ppsReach,
		NTPDStatus:   func(ctx context.Context) (ControlStatus, error) { return QueryControl(ctx, DefaultControlAddr) },
	}, nil
}

func runService(ctx context.Context, service, action string) error {
	ctx, cancel := context.WithTimeout(ctx, serviceTimeout)
	defer cancel()

	r := &system.InitDReloader{}
	if action == "reload" {
		return r.Reload(ctx, service) //nolint:wrapcheck // the manager wraps it
	}

	return r.Restart(ctx, service) //nolint:wrapcheck // the manager wraps it
}

// ppsReach asks ntpd for the reach register of the gpsd PPS refclock.
func ppsReach(ctx context.Context) (uint8, bool) {
	st, err := QueryControl(ctx, DefaultControlAddr)
	if err != nil {
		return 0, false
	}

	for _, p := range st.Peers {
		if p.SrcAddr == refclockPPS {
			return p.Reach, true
		}
	}

	return 0, false
}

func readNodeFacts(ctx context.Context, reader network.ConfigReader, section string, opts NodeOptions) (Facts, error) {
	// Re-read UCI each time: the wizard, mesh join and wireless settings
	// commit it through other trees without telling this package.
	if err := reader.ReloadConfig(); err != nil {
		return Facts{}, err //nolint:wrapcheck // TreeReader wraps it
	}

	creds, err := ReadMeshCredentials(reader)
	if err != nil {
		return Facts{}, err
	}

	subnet, err := ReadMeshSubnet(reader, section)
	if err != nil {
		return Facts{}, err
	}

	facts := Facts{Credentials: creds, Subnet: subnet}

	if opts.GNSSEnabled {
		gps, gerr := GPSDHasDevice(ctx, opts.GPSDAddr)
		facts.GPSUnknown = gerr != nil
		facts.GPS = gps
		facts.PPS = gps && HasPPS(opts.PPSClassDir)
	}

	facts.Gateway = opts.IsGateway()
	if facts.Gateway {
		facts.Upstream = ReadUpstreamServers(SavedServersPath)
	}

	facts.Warnings = append(facts.Warnings, boardRefclockWarnings(opts.BoardFragmentDir)...)

	if w := interfaceWarning(reader, section); w != "" {
		facts.Warnings = append(facts.Warnings, w)
	}

	return facts, nil
}

// boardRefclockWarnings flags board fragments that also configure the gpsd
// refclocks. The init script includes /etc/ntpd.d before /tmp/ntpd.d and
// ntpd keeps the first definition, so an old Raven/Venice gps.conf would
// bring back NMEA as a selectable source next to PPS.
func boardRefclockWarnings(dir string) []string {
	matches, err := filepath.Glob(filepath.Join(dir, "*.conf"))
	if err != nil {
		return nil
	}

	var out []string

	for _, f := range matches {
		data, err := os.ReadFile(f) //nolint:gosec // G304: board fragment directory
		if err == nil && bytes.Contains(data, []byte("127.127.28.")) {
			out = append(out, fmt.Sprintf("%s also configures the gpsd refclocks and overrides openmanetd's; remove it.", f))
		}
	}

	return out
}

// interfaceWarning flags system.ntp.interface limiting ntpd to interfaces
// other than the mesh, where it would neither hear nor send broadcasts.
func interfaceWarning(reader network.ConfigReader, section string) string {
	ifaces, ok := reader.Get(systemConfig, timeserverSection, "interface")
	if !ok || len(ifaces) == 0 || slices.Contains(ifaces, section) {
		return ""
	}

	return fmt.Sprintf("system.ntp.interface limits ntpd to %v; add %q or mesh time broadcasts are not heard.", ifaces, section)
}

// lookupNTPUser returns the ntp user's ID as the one trusted directory owner
// besides root, or none when the node has no ntp user.
func lookupNTPUser() []int {
	u, err := user.Lookup(ntpUser)
	if err != nil {
		return nil
	}

	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil
	}

	return []int{uid}
}

func lookupNTPGroup() int {
	g, err := user.LookupGroup(ntpGroup)
	if err != nil {
		return -1
	}

	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1
	}

	return gid
}

// Disable undoes what the manager set up, for timesync.enable: false: it
// removes the fragment and keys file, restores the saved system.ntp server
// list, removes option 42 from the mesh DHCP pool and restarts ntpd and
// dnsmasq when anything changed. A node that never ran time sync is left
// untouched.
func Disable(ctx context.Context, log zerolog.Logger, opts NodeOptions) error {
	section, err := util.InterfaceWithoutBridge(opts.MeshNetInterface)
	if err != nil {
		return fmt.Errorf("timesync: mesh interface %q: %w", opts.MeshNetInterface, err)
	}

	opts.defaults()

	reader := NewTreeReader(opts.UCIDir)
	if reloadErr := reader.ReloadConfig(); reloadErr != nil {
		return reloadErr //nolint:wrapcheck // TreeReader wraps it
	}

	files := DiskFiles{ServiceUIDs: lookupNTPUser()}

	ntpdChanged, err := removeAll(files, FragmentPath, KeysPath)
	if err != nil {
		return err
	}

	restored, err := RestoreNTPServers(reader, files, SavedServersPath)
	if err != nil {
		return err
	}

	if ntpdChanged || restored {
		if restartErr := runService(ctx, ntpdService, "restart"); restartErr != nil {
			return fmt.Errorf("timesync: restart ntpd: %w", restartErr)
		}

		log.Info().Msg("timesync: disabled; openmanetd's ntpd configuration removed")
	}

	dhcpChanged, err := RemoveDHCPNTPOption(reader, section)
	if err != nil || !dhcpChanged {
		return nil //nolint:nilerr // no pool on the mesh interface means nothing to undo
	}

	if err := runService(ctx, dnsmasqService, "reload"); err != nil {
		return fmt.Errorf("timesync: reload dnsmasq: %w", err)
	}

	return nil
}

func removeAll(files FileStore, paths ...string) (bool, error) {
	changed := false

	for _, p := range paths {
		removed, err := files.Remove(p)
		if err != nil {
			return false, err
		}

		changed = changed || removed
	}

	return changed, nil
}
