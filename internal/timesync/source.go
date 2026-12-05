package timesync

const (
	refclockNMEA = "127.127.28.0"
	refclockPPS  = "127.127.28.1"
)

// Source is where a node's time currently comes from.
type Source int

const (
	// SourceNone: ntpd is not synchronized (or not reachable).
	SourceNone Source = iota
	// SourceGPS: the local GPS receiver's NMEA time.
	SourceGPS
	// SourcePPS: the local GPS receiver's PPS.
	SourcePPS
	// SourceMesh: a mesh broadcast from another node.
	SourceMesh
	// SourceOrphan: no synced source anywhere; ntpd runs in orphan mode at
	// stratum 10 or above. Nodes agree with each other but not necessarily
	// with real time, so this must not count as "synchronized" for anything
	// that needs correct time (certificate checks, config conflict rules).
	SourceOrphan
)

// String names the source for logs.
func (s Source) String() string {
	switch s {
	case SourceNone:
		return "none"
	case SourceGPS:
		return "gps"
	case SourcePPS:
		return "pps"
	case SourceMesh:
		return "mesh"
	case SourceOrphan:
		return "orphan"
	default:
		return "unknown"
	}
}

// ClassifySource says where the time comes from, and for SourceMesh which
// node's address.
func ClassifySource(st ControlStatus) (Source, string) {
	if !st.Sys.Synced() {
		return SourceNone, ""
	}

	if st.Sys.Stratum >= orphanStratum {
		return SourceOrphan, ""
	}

	peer, ok := sysPeer(st)
	if !ok {
		return SourceMesh, ""
	}

	switch peer.SrcAddr {
	case refclockPPS:
		return SourcePPS, ""
	case refclockNMEA:
		return SourceGPS, ""
	default:
		return SourceMesh, peer.SrcAddr
	}
}

func sysPeer(st ControlStatus) (PeerVars, bool) {
	for _, p := range st.Peers {
		if st.Sys.SysPeer != 0 && p.AssocID == st.Sys.SysPeer {
			return p, true
		}
	}

	for _, p := range st.Peers {
		if p.Selection == SelectionSysPeer || p.Selection == SelectionPPSPeer {
			return p, true
		}
	}

	return PeerVars{}, false
}
