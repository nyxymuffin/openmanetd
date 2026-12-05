package timesync

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openmanet/openmanetd/internal/network"
)

const (
	wirelessConfig = "wireless"
	wifiIfaceType  = "wifi-iface"
	modeMesh       = "mesh"
	radioTypeMorse = "morse"

	// gpsdQueryTimeout bounds the whole ?DEVICES exchange with gpsd.
	gpsdQueryTimeout = 3 * time.Second

	// gpsdMaxReplyLines bounds how many JSON lines are read looking for the
	// DEVICES reply (gpsd sends VERSION first).
	gpsdMaxReplyLines = 8

	// ppsKtimer is the kernel's software test PPS source; it is not a GPS.
	ppsKtimer = "ktimer"

	// The mesh subnet's prefix must leave room for nodes and must not be so
	// wide that the restrict line without nopeer covers the internet.
	minMeshPrefix = 8
	maxMeshPrefix = 30
)

// ErrNoMeshIface is returned when no enabled mesh wifi-iface exists yet,
// for example before the setup wizard has run.
var ErrNoMeshIface = errors.New("timesync: no enabled mesh interface")

// MeshCredentials are the primary mesh's SAE passphrase and mesh ID.
type MeshCredentials struct {
	Passphrase string
	MeshID     string
}

// ReadMeshCredentials returns the credentials of the primary mesh: the
// enabled HaLow (morse) mesh iface if there is one, otherwise the first
// enabled mesh iface by section name. A secondary 2.4 GHz backhaul link can
// carry different credentials; the HaLow mesh is the one every node joins.
func ReadMeshCredentials(reader network.ConfigReader) (MeshCredentials, error) {
	sections, err := reader.GetSections(wirelessConfig, wifiIfaceType)
	if err != nil {
		return MeshCredentials{}, fmt.Errorf("timesync: list wifi-iface sections: %w", err)
	}

	sort.Strings(sections)

	var first *network.UCIWirelessIface

	for _, sec := range sections {
		iface, err := network.GetWirelessIfaceByNameWithReader(sec, reader)
		if err != nil {
			return MeshCredentials{}, fmt.Errorf("timesync: read wifi-iface %s: %w", sec, err)
		}

		if iface.Mode != modeMesh || iface.Disabled == "1" || iface.Device == "" {
			continue
		}

		if isMorse(iface.Device, reader) {
			return MeshCredentials{Passphrase: iface.Key, MeshID: iface.MeshID}, nil
		}

		if first == nil {
			first = iface
		}
	}

	if first == nil {
		return MeshCredentials{}, ErrNoMeshIface
	}

	return MeshCredentials{Passphrase: first.Key, MeshID: first.MeshID}, nil
}

func isMorse(device string, reader network.ConfigReader) bool {
	dev, err := network.GetWirelessDeviceByNameWithReader(device, reader)

	return err == nil && strings.EqualFold(dev.Type, radioTypeMorse)
}

// ReadMeshSubnet returns the IPv4 subnet of the mesh network interface
// (UCI section name, e.g. "ahwlan"). ipaddr may carry a prefix length;
// otherwise netmask applies, defaulting to the OpenMANET /16.
func ReadMeshSubnet(reader network.ConfigReader, section string) (*net.IPNet, error) {
	nw, err := network.GetUCINetworkByNameWithReader(section, reader)
	if err != nil {
		return nil, fmt.Errorf("timesync: read network %s: %w", section, err)
	}

	if strings.Contains(nw.IPAddr, "/") {
		_, subnet, err := net.ParseCIDR(nw.IPAddr)
		if err != nil {
			return nil, fmt.Errorf("timesync: network %s ipaddr: %w", section, err)
		}

		return checkMeshSubnet(section, subnet)
	}

	ip := net.ParseIP(nw.IPAddr).To4()
	if ip == nil {
		return nil, fmt.Errorf("timesync: network %s has no IPv4 ipaddr: %w", section, ErrNoSubnet)
	}

	maskText := nw.NetMask
	if maskText == "" {
		maskText = network.DefaultNetworkMask
	}

	maskIP := net.ParseIP(maskText).To4()
	if maskIP == nil {
		return nil, fmt.Errorf("timesync: network %s netmask %q: %w", section, maskText, ErrNoSubnet)
	}

	mask := net.IPMask(maskIP)
	if _, bits := mask.Size(); bits == 0 {
		return nil, fmt.Errorf("timesync: network %s netmask %q is not contiguous: %w", section, maskText, ErrNoSubnet)
	}

	return checkMeshSubnet(section, &net.IPNet{IP: ip.Mask(mask), Mask: mask})
}

func checkMeshSubnet(section string, subnet *net.IPNet) (*net.IPNet, error) {
	ones, bits := subnet.Mask.Size()
	if subnet.IP.To4() == nil || bits != 8*net.IPv4len || ones < minMeshPrefix || ones > maxMeshPrefix {
		return nil, fmt.Errorf("timesync: network %s subnet %s must be IPv4 /%d to /%d: %w",
			section, subnet, minMeshPrefix, maxMeshPrefix, ErrNoSubnet)
	}

	return subnet, nil
}

// gpsdDevices is the part of gpsd's DEVICES reply this package reads.
type gpsdDevices struct {
	Class   string            `json:"class"`
	Devices []json.RawMessage `json:"devices"`
}

// GPSDHasDevice asks gpsd at addr (host:port) whether it has any device.
// A gpsd that is not running means no GPS.
func GPSDHasDevice(ctx context.Context, addr string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, gpsdQueryTimeout)
	defer cancel()

	var d net.Dialer

	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, fmt.Errorf("timesync: dial gpsd: %w", err)
	}
	defer func() { _ = conn.Close() }() // read-only exchange; nothing to flush

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return false, fmt.Errorf("timesync: gpsd deadline: %w", err)
		}
	}

	if _, err := conn.Write([]byte("?DEVICES;\n")); err != nil {
		return false, fmt.Errorf("timesync: query gpsd: %w", err)
	}

	return readDevicesReply(conn)
}

func readDevicesReply(conn net.Conn) (bool, error) {
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)

	for range gpsdMaxReplyLines {
		if !sc.Scan() {
			break
		}

		var msg gpsdDevices
		if json.Unmarshal(sc.Bytes(), &msg) != nil || msg.Class != "DEVICES" {
			continue
		}

		return len(msg.Devices) > 0, nil
	}

	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("timesync: read gpsd: %w", err)
	}

	return false, fmt.Errorf("timesync: gpsd sent no DEVICES reply: %w", errNoDevicesReply)
}

var errNoDevicesReply = errors.New("no DEVICES reply")

// HasPPS reports whether the kernel has a hardware PPS source: any entry in
// the pps class directory (/sys/class/pps) whose name is not the software
// ktimer test source.
func HasPPS(classDir string) bool {
	entries, err := os.ReadDir(classDir)
	if err != nil {
		return false
	}

	for _, e := range entries {
		name, err := os.ReadFile(filepath.Join(classDir, e.Name(), "name")) //nolint:gosec // G304: sysfs path under a fixed class directory
		if err != nil {
			continue
		}

		if strings.TrimSpace(string(name)) != ppsKtimer {
			return true
		}
	}

	return false
}
