package timesync

import (
	"context"
	"fmt"
	"os/user"
	"strconv"

	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
	"github.com/openmanet/openmanetd/internal/util"
)

const (
	// ntpdService is the OpenWrt init script name.
	ntpdService = "ntpd"
	// dnsmasqService serves the mesh DHCP pool.
	dnsmasqService = "dnsmasq"
	// ntpGroup is the group ntpd drops to (ntpd -u ntp:ntp).
	ntpGroup = "ntp"
	// DefaultGPSDAddr is gpsd's local control socket.
	DefaultGPSDAddr = "localhost:2947"
	// DefaultPPSClassDir lists the kernel's PPS sources.
	DefaultPPSClassDir = "/sys/class/pps"
)

// NodeOptions select the real dependencies on a node.
type NodeOptions struct {
	// MeshNetInterface is the mesh bridge, e.g. "br-ahwlan".
	MeshNetInterface string
	GPSDAddr         string
	PPSClassDir      string
	// GNSSEnabled is true when GNSS is enabled and the board supports it;
	// otherwise the node is never a GPS node.
	GNSSEnabled bool
}

// NodeDeps returns the manager dependencies for a real node: UCI for the
// mesh credentials, subnet and system.ntp, gpsd and sysfs for the role, the
// local filesystem for the files and the init script for restarts.
func NodeDeps(opts NodeOptions) (Deps, error) {
	section, err := util.InterfaceWithoutBridge(opts.MeshNetInterface)
	if err != nil {
		return Deps{}, fmt.Errorf("timesync: mesh interface %q: %w", opts.MeshNetInterface, err)
	}

	if opts.GPSDAddr == "" {
		opts.GPSDAddr = DefaultGPSDAddr
	}

	if opts.PPSClassDir == "" {
		opts.PPSClassDir = DefaultPPSClassDir
	}

	reader := network.NewUCINetworkConfigReader()
	reloader := &system.InitDReloader{}

	return Deps{
		Facts:        func(ctx context.Context) (Facts, error) { return readNodeFacts(ctx, reader, section, opts) },
		Files:        DiskFiles{},
		EnsureServer: func() (bool, error) { return EnsureNTPServer(reader) },
		RestartNTPD:  func(ctx context.Context) error { return reloader.Restart(ctx, ntpdService) },
		NTPGroupID:   lookupNTPGroup,
		EnsureDHCP:   func() (bool, error) { return EnsureDHCPNTPOption(reader, section) },
		ReloadDHCP:   func(ctx context.Context) error { return reloader.Reload(ctx, dnsmasqService) },
	}, nil
}

func readNodeFacts(ctx context.Context, reader network.ConfigReader, section string, opts NodeOptions) (Facts, error) {
	// Re-read UCI each time: the wizard, mesh join and wireless settings
	// change it without telling this package.
	if err := reader.ReloadConfig(); err != nil {
		return Facts{}, fmt.Errorf("timesync: reload uci: %w", err)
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
		// gpsd not running or not answering means no GPS this round.
		facts.GPS, _ = GPSDHasDevice(ctx, opts.GPSDAddr) //nolint:errcheck // an error is "no device"
		facts.PPS = facts.GPS && HasPPS(opts.PPSClassDir)
	}

	return facts, nil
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
