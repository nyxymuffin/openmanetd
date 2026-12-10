package mind

import (
	"slices"
	"strings"
	"sync"
	"time"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
)

// TopologyFreshness is how long a node's pulled LINK_RESP and NODE_RESP
// stay in the topology without a new answer (spec, Timers).
const TopologyFreshness = 600 * time.Second

// PeerInfo is what the viewer last pulled from one node. A nil Link or
// Node means none is fresh. The messages are never changed once stored, so
// readers may keep and read them without a lock.
type PeerInfo struct {
	LinkAt time.Time
	NodeAt time.Time
	Link   *mindv1.LinkResponse
	Node   *mindv1.NodeResponse
	MAC    MAC
}

// At returns when anything was last heard from the node.
func (p *PeerInfo) At() time.Time {
	if p.NodeAt.After(p.LinkAt) {
		return p.NodeAt
	}

	return p.LinkAt
}

// Topology holds this node's own information and what the viewer and the
// neighbour pull hear from other nodes, for the topology providers, the
// mesh_nodes writer and /tmp/bat-hosts. Entries older than
// TopologyFreshness are never returned and are dropped by Prune. It is
// safe for concurrent use.
type Topology struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	clock Clock

	mu       sync.RWMutex // protects the fields below
	self     MAC
	local    LocalInfo
	hasLocal bool
	peers    map[MAC]*PeerInfo
	version  uint64
}

// NewTopology returns an empty topology on clock (nil: SystemClock).
func NewTopology(clock Clock) *Topology {
	if clock == nil {
		clock = SystemClock{}
	}

	return &Topology{clock: clock, peers: make(map[MAC]*PeerInfo)}
}

// Now returns the topology clock's time.
func (t *Topology) Now() time.Time { return t.clock.Now() }

// Version rises with every change, so readers can cache what they build
// from the topology.
func (t *Topology) Version() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.version
}

// SetLocal stores this node's own information.
func (t *Topology) SetLocal(self MAC, l LocalInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.self, t.local, t.hasLocal = self, l, true
	t.version++
}

// Local returns this node's MAC and information, and false before the
// first SetLocal.
func (t *Topology) Local() (MAC, LocalInfo, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.self, t.local, t.hasLocal
}

// SetLink stores a node's LINK_RESP, heard now.
func (t *Topology) SetLink(mac MAC, resp *mindv1.LinkResponse) {
	now := t.clock.Now()

	t.mu.Lock()
	defer t.mu.Unlock()

	p := t.peer(mac)
	p.Link, p.LinkAt = resp, now
	t.version++
}

// SetNode stores a node's NODE_RESP, heard now.
func (t *Topology) SetNode(mac MAC, resp *mindv1.NodeResponse) {
	now := t.clock.Now()

	t.mu.Lock()
	defer t.mu.Unlock()

	p := t.peer(mac)
	p.Node, p.NodeAt = resp, now
	t.version++
}

// peer returns mac's entry, creating it. t.mu must be held.
func (t *Topology) peer(mac MAC) *PeerInfo {
	p, ok := t.peers[mac]
	if !ok {
		p = &PeerInfo{MAC: mac}
		t.peers[mac] = p
	}

	return p
}

// Prune drops answers older than TopologyFreshness, and nodes with none
// left. It reports whether a node's NODE_RESP went, which changes the
// names in /tmp/bat-hosts.
func (t *Topology) Prune() bool {
	now := t.clock.Now()

	t.mu.Lock()
	defer t.mu.Unlock()

	var (
		names   bool
		changed bool
		gone    []MAC
	)

	for mac, p := range t.peers {
		if p.Link != nil && !fresh(p.LinkAt, now) {
			p.Link, p.LinkAt, changed = nil, time.Time{}, true
		}

		if p.Node != nil && !fresh(p.NodeAt, now) {
			p.Node, p.NodeAt, changed, names = nil, time.Time{}, true, true
		}

		if p.Link == nil && p.Node == nil {
			gone = append(gone, mac)
		}
	}

	for _, mac := range gone {
		delete(t.peers, mac)
	}

	if changed || len(gone) > 0 {
		t.version++
	}

	return names
}

func fresh(at, now time.Time) bool { return now.Sub(at) < TopologyFreshness }

// Peers returns the fresh answers of every node other than this one,
// sorted by MAC.
func (t *Topology) Peers() []PeerInfo {
	now := t.clock.Now()

	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]PeerInfo, 0, len(t.peers))

	for mac, p := range t.peers {
		if mac == t.self {
			continue
		}

		c := *p
		if c.Link != nil && !fresh(c.LinkAt, now) {
			c.Link, c.LinkAt = nil, time.Time{}
		}

		if c.Node != nil && !fresh(c.NodeAt, now) {
			c.Node, c.NodeAt = nil, time.Time{}
		}

		if c.Link != nil || c.Node != nil {
			out = append(out, c)
		}
	}

	slices.SortFunc(out, func(a, b PeerInfo) int { return compareMAC(a.MAC, b.MAC) })

	return out
}

// InterfaceOwners maps the interface MACs listed in the fresh NODE_RESP
// answers to the bat0 MAC of the node that listed them, other than the
// node's own MAC. The neighbour pull uses it to tell which node a
// secondary-interface neighbour MAC belongs to.
func (t *Topology) InterfaceOwners() map[MAC]MAC {
	now := t.clock.Now()

	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make(map[MAC]MAC, len(t.peers))

	for mac, p := range t.peers {
		if mac == t.self || p.Node == nil || !fresh(p.NodeAt, now) {
			continue
		}

		for _, ifc := range p.Node.GetInterfaces() {
			if m, err := MACFromBytes(ifc.GetMac()); err == nil && m != mac && !m.IsZero() {
				out[m] = mac
			}
		}
	}

	return out
}

// RenderBatHosts renders /tmp/bat-hosts in the format bat-hosts.lua wrote
// and batmanadv.ParseBatHosts reads: a "# Node <bat0 MAC>" header per node
// (ParseBatHosts drops host lines before the first header), then one
// "<mac> <hostname>_<ifname>" line per interface, the form
// deriveSelfHostname and stripIfaceSuffix parse. This node comes first,
// then every node with a fresh NODE_RESP, by MAC. A MAC is written once in
// the file (batctl warns about a MAC named twice), at its first interface
// in the node's own order, which lists bat0 first. Nodes with no usable
// hostname are left out (nodes of other groups appear in the graph
// without names), and so are interfaces with an unusable name: both come
// from other nodes' NODE_RESP, and a newline or '#' in either would let a
// sender add lines or fake "# Node" blocks to the file. Hostnames and
// interface names are limited to [A-Za-z0-9._-] (RFC 1123 label
// characters plus '.' and '_', which OpenWrt hostnames and interface
// names use), at most maxHostnameLen and maxIfnameLen bytes.
func RenderBatHosts(self MAC, local *LocalInfo, peers []PeerInfo) []byte {
	var b strings.Builder

	seen := make(map[MAC]struct{}, 8*(len(peers)+1))

	write := func(node MAC, hostname string, ifaces []LocalInterface) {
		if !usableHostname(hostname) {
			return
		}

		header := false

		for _, ifc := range ifaces {
			if ifc.MAC.IsZero() || !usableIfname(ifc.Name) {
				continue
			}

			if _, dup := seen[ifc.MAC]; dup {
				continue
			}

			seen[ifc.MAC] = struct{}{}

			if !header {
				b.WriteString("# Node ")
				b.WriteString(node.String())
				b.WriteByte('\n')

				header = true
			}

			b.WriteString(ifc.MAC.String())
			b.WriteByte(' ')
			b.WriteString(hostname)
			b.WriteByte('_')
			b.WriteString(ifc.Name)
			b.WriteByte('\n')
		}
	}

	if local != nil {
		write(self, local.Hostname, local.Interfaces)
	}

	for i := range peers {
		n := peers[i].Node
		if n == nil || peers[i].MAC == self {
			continue
		}

		ifaces := make([]LocalInterface, 0, len(n.GetInterfaces()))

		for _, ifc := range n.GetInterfaces() {
			if mac, err := MACFromBytes(ifc.GetMac()); err == nil {
				ifaces = append(ifaces, LocalInterface{Name: ifc.GetName(), MAC: mac})
			}
		}

		write(peers[i].MAC, n.GetHostname(), ifaces)
	}

	return []byte(b.String())
}

func usableHostname(h string) bool { return len(h) <= maxHostnameLen && safeName(h) }

func usableIfname(n string) bool { return len(n) <= maxIfnameLen && safeName(n) }

// safeName reports whether s is non-empty and only [A-Za-z0-9._-].
func safeName(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}

	return true
}
