package openmanet

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	netv1 "github.com/openmanet/openmanetd/internal/api/openmanet/network/v1"
	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/mind"
)

// Numeric batman-adv algorithm codes, as batadv-vis and the type 103
// gossip payload carry them.
const (
	visAlgorithmIV int32 = 4
	visAlgorithmV  int32 = 15
)

// mindTopology serves MIND's pulled node info to the topology handler in
// place of the type 103 MeshNeighborsSnapshotter and batadv-vis: it
// implements batmanadv.MeshNeighborsProvider (records built from
// NODE_RESP, with LINK_RESP's edges for nodes of other groups and its BLOS
// originator rows for reachableViaBLOSChain) and batmanadv.VisProvider (a
// vis document built from LINK_RESP edges). Nodes whose answers are older
// than mind.TopologyFreshness are not served. The indices are rebuilt only
// when the topology changes. It is safe for concurrent use.
type mindTopology struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	topo *mind.Topology

	mu      sync.Mutex // protects the fields below
	version uint64
	built   bool
	records map[string]*batmanadv.MeshNeighborsRecord // by bat0 MAC
	byIface map[string]*batmanadv.MeshNeighborsRecord // by any interface MAC
	vis     *batmanadv.VisDoc
}

func newMindTopology(topo *mind.Topology) *mindTopology {
	return &mindTopology{topo: topo}
}

// Lookup implements batmanadv.MeshNeighborsProvider by bat0 MAC or any
// interface MAC the node listed.
func (p *mindTopology) Lookup(mac string) (*batmanadv.MeshNeighborsRecord, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.refresh()

	key := strings.ToLower(mac)
	if rec, ok := p.records[key]; ok {
		return rec, true
	}

	rec, ok := p.byIface[key]

	return rec, ok
}

// LookupByHostname implements batmanadv.MeshNeighborsProvider.
func (p *mindTopology) LookupByHostname(hostname string) (*batmanadv.MeshNeighborsRecord, bool) {
	if hostname == "" {
		return nil, false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.refresh()

	for _, rec := range p.records {
		if strings.EqualFold(rec.Payload.GetHostname(), hostname) {
			return rec, true
		}
	}

	return nil, false
}

// All implements batmanadv.MeshNeighborsProvider.
func (p *mindTopology) All() map[string]*batmanadv.MeshNeighborsRecord {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.refresh()

	out := make(map[string]*batmanadv.MeshNeighborsRecord, len(p.records))
	for k, v := range p.records {
		out[k] = v
	}

	return out
}

// GetMeshVis implements batmanadv.VisProvider. It returns
// batmanadv.ErrVisUnavailable until MIND has read this node's own links.
func (p *mindTopology) GetMeshVis(_ context.Context) (*batmanadv.VisDoc, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.refresh()

	if p.vis == nil {
		return nil, batmanadv.ErrVisUnavailable
	}

	doc := *p.vis
	doc.CollectedAt = time.Now()

	return &doc, nil
}

// refresh rebuilds the indices when the topology changed. p.mu must be
// held. The built records are never changed afterwards, so callers may
// keep them.
func (p *mindTopology) refresh() {
	v := p.topo.Version()
	if p.built && v == p.version {
		return
	}

	self, local, hasLocal := p.topo.Local()
	peers := p.topo.Peers()

	algorithm := visAlgorithm(local.Algorithm)

	p.records = make(map[string]*batmanadv.MeshNeighborsRecord, len(peers)+1)
	p.byIface = make(map[string]*batmanadv.MeshNeighborsRecord, 2*(len(peers)+1))

	var nodes []batmanadv.VisNode

	if hasLocal {
		selfInfo := mind.PeerInfo{
			MAC:    self,
			Link:   mind.BuildLinkResponse(&local),
			Node:   mind.BuildNodeResponse(&local),
			LinkAt: p.topo.Now(),
		}
		selfInfo.NodeAt = selfInfo.LinkAt
		p.add(&selfInfo, algorithm)
		nodes = append(nodes, visNode(&selfInfo, algorithm))
	}

	for i := range peers {
		p.add(&peers[i], algorithm)

		if peers[i].Link != nil || peers[i].Node != nil {
			nodes = append(nodes, visNode(&peers[i], algorithm))
		}
	}

	p.vis = nil
	if len(nodes) > 0 {
		p.vis = &batmanadv.VisDoc{SourceVersion: "mind", Algorithm: int(algorithm), Vis: nodes}
	}

	p.version, p.built = v, true
}

// add indexes one node's record. p.mu must be held.
func (p *mindTopology) add(info *mind.PeerInfo, localAlgorithm int32) {
	primary := info.MAC.String()
	at := info.At()

	payload := &netv1.MeshNeighbors{
		PrimaryMac:  primary,
		Hostname:    info.Node.GetHostname(),
		Algorithm:   localAlgorithm,
		CollectedAt: timestamppb.New(at),
	}

	if a := visAlgorithm(info.Node.GetAlgorithm()); a != 0 {
		payload.Algorithm = a
	}

	if info.Node != nil {
		for _, n := range info.Node.GetNeighbors() {
			payload.Neighbors = append(payload.Neighbors, &netv1.MeshNeighbor{
				Mac:            macText(n.GetMac()),
				HardIfname:     n.GetInterface(),
				Blos:           n.GetBlos() || n.GetInterface() == mind.BLOSInterface,
				LastSeenMsecs:  int32(min(n.GetLastSeenMs(), 1<<31-1)), //nolint:gosec // clamped to int32
				ThroughputKbps: int64(n.GetThroughputKbps()),
				Tq:             int32(n.GetTq()), //nolint:gosec // TQ is at most 255
			})
		}
	} else {
		for _, n := range info.Link.GetNeighbors() {
			payload.Neighbors = append(payload.Neighbors, &netv1.MeshNeighbor{
				Mac:            macText(n.GetMac()),
				HardIfname:     n.GetInterface(),
				Blos:           n.GetInterface() == mind.BLOSInterface,
				ThroughputKbps: int64(n.GetThroughputKbps()),
				Tq:             int32(n.GetTq()), //nolint:gosec // TQ is at most 255
			})
		}
	}

	for _, o := range info.Link.GetBlosOriginators() {
		payload.Originators = append(payload.Originators, &netv1.Originator{
			OrigMac:    macText(o.GetOriginator()),
			NextHopMac: macText(o.GetNextHop()),
			HardIfname: o.GetInterface(),
		})
	}

	payload.InterfaceMacs = append(payload.InterfaceMacs, primary)

	for _, ifc := range info.Node.GetInterfaces() {
		if m := macText(ifc.GetMac()); m != "" && m != primary && !slices.Contains(payload.InterfaceMacs, m) {
			payload.InterfaceMacs = append(payload.InterfaceMacs, m)
		}
	}

	rec := &batmanadv.MeshNeighborsRecord{Received: at, Payload: payload, SourceMac: primary}
	p.records[primary] = rec

	for _, m := range payload.InterfaceMacs {
		if _, taken := p.byIface[m]; !taken {
			p.byIface[m] = rec
		}
	}
}

// visNode builds a node's vis entry: its bat0 MAC as primary, its other
// interface MACs as secondaries, and its neighbour edges with the metric
// batadv-vis would print (Mbit/s under BATMAN_V, 255/TQ under BATMAN_IV;
// empty when the link carried none).
func visNode(info *mind.PeerInfo, algorithm int32) batmanadv.VisNode {
	primary := info.MAC.String()
	n := batmanadv.VisNode{Primary: primary}

	for _, ifc := range info.Node.GetInterfaces() {
		if m := macText(ifc.GetMac()); m != "" && m != primary && !slices.Contains(n.Secondary, m) {
			n.Secondary = append(n.Secondary, m)
		}
	}

	add := func(mac []byte, kbps, tq uint32) {
		if m := macText(mac); m != "" {
			n.Neighbors = append(n.Neighbors, batmanadv.VisNeighbor{Router: primary, Neighbor: m, Metric: visMetric(algorithm, kbps, tq)})
		}
	}

	if info.Link != nil {
		for _, l := range info.Link.GetNeighbors() {
			add(l.GetMac(), l.GetThroughputKbps(), l.GetTq())
		}
	} else {
		for _, l := range info.Node.GetNeighbors() {
			add(l.GetMac(), l.GetThroughputKbps(), l.GetTq())
		}
	}

	return n
}

func visMetric(algorithm int32, kbps, tq uint32) string {
	switch {
	case algorithm == visAlgorithmV && kbps > 0:
		return strconv.FormatFloat(float64(kbps)/1000, 'f', 3, 64)
	case algorithm == visAlgorithmIV && tq > 0:
		return strconv.FormatFloat(255/float64(tq), 'f', 3, 64)
	default:
		return ""
	}
}

func visAlgorithm(a mindv1.Algorithm) int32 {
	switch a {
	case mindv1.Algorithm_ALGORITHM_BATMAN_IV:
		return visAlgorithmIV
	case mindv1.Algorithm_ALGORITHM_BATMAN_V:
		return visAlgorithmV
	default:
		return 0
	}
}

func macText(b []byte) string {
	m, err := mind.MACFromBytes(b)
	if err != nil {
		return ""
	}

	return m.String()
}
