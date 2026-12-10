package mind

import (
	"cmp"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
)

const (
	// BLOSInterface is the BLOS tunnel's batman-adv hard interface. Rows
	// over it are the BLOS rows of LINK_RESP and carry the BLOS flag in
	// NODE_RESP. It matches blosIfname in the topology handler.
	BLOSInterface = "vxlan0"

	// maxRows is the max_items of every repeated row field in mind.proto.
	maxRows = 64
	// maxInterfaces is NodeResponse.interfaces' max_items.
	maxInterfaces = 8
	// maxIfnameLen is the interface name limit in mind.proto (IFNAMSIZ-1).
	maxIfnameLen = 15
	// slotReserve is the most a Slot adds to a body: tag, length, space
	// (2 bytes) and a number below 3556 (3 bytes). Cached bodies are fitted
	// to MaxBodyLen less this, so adding the held slot per request never
	// takes a body over the limit.
	slotReserve = 7
)

// LocalNeighbor is one row of this node's batman-adv neighbour table
// (batctl nj).
type LocalNeighbor struct {
	Interface string
	// ThroughputKbps is the BATMAN_V link throughput; 0 under BATMAN_IV.
	ThroughputKbps uint32
	// TQ is the BATMAN_IV link quality (the best TQ of the originator rows
	// whose next hop is this neighbour MAC); 0 under BATMAN_V.
	TQ         uint32
	LastSeenMs uint32
	MAC        MAC
}

// LocalOriginator is one row of batctl oj: a route to Originator through
// the one-hop neighbour interface NextHop. batctl oj lists a row per
// (originator, neighbour) pair; Best marks the route batman-adv uses.
type LocalOriginator struct {
	Interface  string
	Originator MAC
	// NextHop is the MAC of the neighbour's hard interface the OGMs came
	// in on. It equals Originator only when that interface is the
	// neighbour's primary one (bat0 is pinned to the primary MAC); over a
	// second radio, eth0 or vxlan0 it is the neighbour's interface MAC.
	NextHop MAC
	// Metric ranks routes through the same neighbour: the TQ under
	// BATMAN_IV, the throughput in kbit/s under BATMAN_V.
	Metric uint32
	Best   bool
}

// LocalInterface is one of this node's network interfaces.
type LocalInterface struct {
	Name string
	MAC  MAC
}

// Position is a GNSS fix.
type Position struct {
	Latitude  float64
	Longitude float64
	Altitude  float64
}

// LocalLinks is what the node info roles read from batman-adv.
type LocalLinks struct {
	Neighbors   []LocalNeighbor
	Originators []LocalOriginator
	Algorithm   mindv1.Algorithm
}

// LocalInfo is this node's own information, refreshed by the viewer and
// answered from by the LINK_REQ and NODE_REQ handlers.
type LocalInfo struct {
	Position   *Position
	IPv4       netip.Addr
	Hostname   string
	Interfaces []LocalInterface
	LocalLinks
	ConfigVersion uint32
}

// originatorSet returns the distinct originators in l, excluding self.
func (l *LocalInfo) originatorSet(self MAC) map[MAC]struct{} {
	out := make(map[MAC]struct{}, len(l.Originators))

	for i := range l.Originators {
		if o := l.Originators[i].Originator; o != self && !o.IsZero() && !o.IsMulticast() {
			out[o] = struct{}{}
		}
	}

	return out
}

// probeCandidates is how many originators routed through an unresolved
// neighbour interface are pulled per neighbour pull to learn its owner.
const probeCandidates = 2

// neighborTargets returns the nodes the every-node neighbour pull asks.
//
// direct are the one-hop neighbours, by bat0 MAC. Every neighbour MAC in
// batctl nj, and every next hop in batctl oj (a next hop is always a
// one-hop neighbour), belongs to a direct neighbour. When the MAC is an
// originator it is that neighbour's primary interface; otherwise it is a
// secondary interface (a second radio, eth0, vxlan0) and owners, built
// from the interface lists of the NODE_RESP answers held in the topology,
// maps it to its node. An originator reached through a relay but also
// heard directly is direct too.
//
// probe are originators to pull while a neighbour MAC has no known owner:
// the probeCandidates originators with the best metric through it, best
// first. The neighbour's own route through its interface has the best
// metric (TQ and throughput only fall with each hop), so the first
// candidate is almost always the owner, and its NODE_RESP names the
// interface, which resolves the MAC on the next refresh.
func (l *LocalInfo) neighborTargets(self MAC, owners map[MAC]MAC) (direct, probe []MAC) {
	origs := l.originatorSet(self)

	neighbors := make(map[MAC]struct{}, len(l.Neighbors))
	for i := range l.Neighbors {
		neighbors[l.Neighbors[i].MAC] = struct{}{}
	}

	for i := range l.Originators {
		neighbors[l.Originators[i].NextHop] = struct{}{}
	}

	directSet := make(map[MAC]struct{}, len(neighbors))

	var unresolved []MAC

	for n := range neighbors {
		if n == self || n.IsZero() || n.IsMulticast() {
			continue
		}

		if _, ok := origs[n]; ok {
			directSet[n] = struct{}{}

			continue
		}

		if owner, ok := owners[n]; ok {
			if _, isOrig := origs[owner]; isOrig {
				directSet[owner] = struct{}{}
			}

			continue
		}

		unresolved = append(unresolved, n)
	}

	direct = sortedMACs(directSet)

	probeSet := make(map[MAC]struct{}, probeCandidates*len(unresolved))

	for _, n := range unresolved {
		for _, c := range l.routedVia(n, self) {
			if _, ok := directSet[c]; !ok {
				probeSet[c] = struct{}{}
			}
		}
	}

	return direct, sortedMACs(probeSet)
}

// routedVia returns up to probeCandidates originators with a route through
// next hop n, by metric, best first, then by MAC.
func (l *LocalInfo) routedVia(n, self MAC) []MAC {
	var rows []LocalOriginator

	for i := range l.Originators {
		o := l.Originators[i]
		if o.NextHop == n && o.Originator != self && !o.Originator.IsZero() && !o.Originator.IsMulticast() {
			rows = append(rows, o)
		}
	}

	slices.SortFunc(rows, func(a, b LocalOriginator) int {
		if c := cmp.Compare(b.Metric, a.Metric); c != 0 {
			return c
		}

		return compareMAC(a.Originator, b.Originator)
	})

	out := make([]MAC, 0, probeCandidates)

	for i := range rows {
		if len(out) == probeCandidates {
			break
		}

		if !slices.Contains(out, rows[i].Originator) {
			out = append(out, rows[i].Originator)
		}
	}

	return out
}

func sortedMACs(set map[MAC]struct{}) []MAC {
	if len(set) == 0 {
		return nil
	}

	out := make([]MAC, 0, len(set))
	for mac := range set {
		out = append(out, mac)
	}

	slices.SortFunc(out, compareMAC)

	return out
}

func compareMAC(a, b MAC) int { return strings.Compare(string(a[:]), string(b[:])) }

// sortedNeighbors orders neighbours by throughput, then TQ, best first,
// then by MAC, so a truncated list keeps the best links (spec, Bodies).
func sortedNeighbors(in []LocalNeighbor) []LocalNeighbor {
	out := make([]LocalNeighbor, 0, len(in))

	for i := range in {
		if in[i].MAC.IsZero() || len(in[i].Interface) > maxIfnameLen {
			continue
		}

		out = append(out, in[i])
	}

	slices.SortStableFunc(out, func(a, b LocalNeighbor) int {
		if c := cmp.Compare(b.ThroughputKbps, a.ThroughputKbps); c != 0 {
			return c
		}

		if c := cmp.Compare(b.TQ, a.TQ); c != 0 {
			return c
		}

		return compareMAC(a.MAC, b.MAC)
	})

	return out
}

// BuildLinkResponse builds the LINK_RESP body for l, without the slot (the
// handler adds the held slot per request). Neighbors come first, by
// throughput, then the best originator rows over BLOS; rows past maxRows or
// past MaxBodyLen less slotReserve are dropped from the end (BLOS rows
// first, then the weakest neighbours) and counted in omitted.
func BuildLinkResponse(l *LocalInfo) *mindv1.LinkResponse {
	resp := &mindv1.LinkResponse{}

	neighbors := sortedNeighbors(l.Neighbors)
	for i := range neighbors {
		n := &neighbors[i]

		if len(resp.Neighbors) == maxRows {
			resp.Omitted++

			continue
		}

		resp.Neighbors = append(resp.Neighbors, &mindv1.LinkNeighbor{
			Mac:            n.MAC.HardwareAddr(),
			Interface:      n.Interface,
			ThroughputKbps: n.ThroughputKbps,
			Tq:             min(n.TQ, 255),
		})
	}

	blos := make([]LocalOriginator, 0, len(l.Originators))

	for i := range l.Originators {
		if o := l.Originators[i]; o.Best && o.Interface == BLOSInterface && !o.Originator.IsZero() {
			blos = append(blos, o)
		}
	}

	slices.SortFunc(blos, func(a, b LocalOriginator) int { return compareMAC(a.Originator, b.Originator) })

	for _, o := range blos {
		if len(resp.BlosOriginators) == maxRows {
			resp.Omitted++

			continue
		}

		resp.BlosOriginators = append(resp.BlosOriginators, &mindv1.BlosOriginator{
			Originator: o.Originator.HardwareAddr(),
			NextHop:    o.NextHop.HardwareAddr(),
			Interface:  o.Interface,
		})
	}

	for resp.SizeVT() > MaxBodyLen-slotReserve {
		switch {
		case len(resp.BlosOriginators) > 0:
			resp.BlosOriginators = resp.BlosOriginators[:len(resp.BlosOriginators)-1]
		case len(resp.Neighbors) > 0:
			resp.Neighbors = resp.Neighbors[:len(resp.Neighbors)-1]
		default:
			return resp
		}

		resp.Omitted++
	}

	return resp
}

// BuildNodeResponse builds the NODE_RESP body for l, without the slot (the
// handler adds it per request). Neighbors are listed by throughput until
// the body is full and the rest are counted in neighbors_omitted. An
// address that is not IPv4 is left out.
func BuildNodeResponse(l *LocalInfo) *mindv1.NodeResponse {
	resp := &mindv1.NodeResponse{
		Hostname:      trimHostname(l.Hostname),
		Algorithm:     l.Algorithm,
		ConfigVersion: l.ConfigVersion,
	}

	if ip := l.IPv4.Unmap(); ip.Is4() {
		a := ip.As4()
		resp.Ipv4 = a[:]
	}

	for _, ifc := range l.Interfaces {
		if len(resp.Interfaces) == maxInterfaces {
			break
		}

		if ifc.Name == "" || len(ifc.Name) > maxIfnameLen || ifc.MAC.IsZero() {
			continue
		}

		resp.Interfaces = append(resp.Interfaces, &mindv1.Interface{Mac: ifc.MAC.HardwareAddr(), Name: ifc.Name})
	}

	if p := l.Position; p != nil && validPosition(p) {
		resp.Position = &mindv1.Position{Latitude: p.Latitude, Longitude: p.Longitude, Altitude: p.Altitude}
	}

	neighbors := sortedNeighbors(l.Neighbors)
	for i := range neighbors {
		n := &neighbors[i]

		if len(resp.Neighbors) == maxRows {
			resp.NeighborsOmitted++

			continue
		}

		resp.Neighbors = append(resp.Neighbors, &mindv1.Neighbor{
			Mac:            n.MAC.HardwareAddr(),
			Interface:      n.Interface,
			ThroughputKbps: n.ThroughputKbps,
			Tq:             min(n.TQ, 255),
			LastSeenMs:     n.LastSeenMs,
			Blos:           n.Interface == BLOSInterface,
		})
	}

	for resp.SizeVT() > MaxBodyLen-slotReserve && len(resp.Neighbors) > 0 {
		resp.Neighbors = resp.Neighbors[:len(resp.Neighbors)-1]
		resp.NeighborsOmitted++
	}

	return resp
}

func validPosition(p *Position) bool {
	return p.Latitude >= -90 && p.Latitude <= 90 && p.Longitude >= -180 && p.Longitude <= 180 &&
		!math.IsNaN(p.Altitude) && !math.IsInf(p.Altitude, 0)
}

// SystemInterfaces lists this node's layer-2 interfaces for NODE_RESP:
// batIface first, then the interfaces in prefer (the batman-adv hard
// interfaces with neighbours), then the rest by name, at most
// maxInterfaces. It skips loopback and point-to-point interfaces, the
// tunnel and container prefixes, and placeholder MACs (all-zero lower five
// bytes, the Morse driver's 12:00:00:00:00:00), as the ALFRED neighbours
// worker's listLocalInterfaceMacs does.
func SystemInterfaces(batIface string, prefer []string) ([]LocalInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err //nolint:wrapcheck // net.Interfaces' error already names the operation
	}

	out := make([]LocalInterface, 0, len(ifaces))

	for _, ifc := range ifaces {
		if ifc.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || nonMeshInterface(ifc.Name) {
			continue
		}

		mac, macErr := MACFromBytes(ifc.HardwareAddr)
		if macErr != nil || !usableInterfaceMAC(mac) {
			continue
		}

		out = append(out, LocalInterface{Name: ifc.Name, MAC: mac})
	}

	return OrderInterfaces(out, batIface, prefer), nil
}

// OrderInterfaces puts batIface first, then the names in prefer, then the
// rest by name, and keeps at most maxInterfaces.
func OrderInterfaces(in []LocalInterface, batIface string, prefer []string) []LocalInterface {
	rank := func(name string) int {
		switch {
		case name == batIface:
			return 0
		case slices.Contains(prefer, name):
			return 1
		default:
			return 2
		}
	}

	out := slices.Clone(in)
	slices.SortStableFunc(out, func(a, b LocalInterface) int {
		if c := cmp.Compare(rank(a.Name), rank(b.Name)); c != 0 {
			return c
		}

		return strings.Compare(a.Name, b.Name)
	})

	if len(out) > maxInterfaces {
		out = out[:maxInterfaces]
	}

	return out
}

func nonMeshInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, p := range []string{"morse", "tun", "tap", "wg", "tailscale", "ppp", "docker"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}

	return false
}

func usableInterfaceMAC(m MAC) bool {
	return !m.IsMulticast() && m[1]|m[2]|m[3]|m[4]|m[5] != 0
}
