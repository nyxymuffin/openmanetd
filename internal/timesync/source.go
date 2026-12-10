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
	// SourceOrphan: no synced source anywhere; ntpd runs in orphan mode, at
	// stratum 10 on its own clock, or from stratum 7 when it is, or follows,
	// a mesh time anchor (pinned at 7, elected at 8). Nodes agree with each other but not
	// necessarily with real time, so this must not count as "synchronized"
	// for anything that needs correct time (certificate checks, config
	// conflict rules).
	SourceOrphan
	// SourceInternet: a gateway following an internet NTP server (plain,
	// unauthenticated NTP; mesh broadcasts are always authenticated).
	SourceInternet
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
	case SourceInternet:
		return "internet"
	default:
		return "unknown"
	}
}

// ClassifySource says where the time comes from, and for SourceMesh (or
// SourceOrphan following an anchor) which node's address.
func ClassifySource(st ControlStatus) (Source, string) {
	if !st.Sys.Synced() {
		return SourceNone, ""
	}

	peer, ok := sysPeer(st)

	// GPS time reaches the mesh at stratum 2; stratum 7 and up only comes
	// from orphan mode, directly or through an anchor.
	if st.Sys.Stratum >= pinnedStratum {
		if ok && !isRefclock(peer.SrcAddr) {
			return SourceOrphan, peer.SrcAddr
		}

		return SourceOrphan, ""
	}

	if !ok {
		return SourceMesh, ""
	}

	switch peer.SrcAddr {
	case refclockPPS:
		return SourcePPS, ""
	case refclockNMEA:
		return SourceGPS, ""
	}

	if !peer.Authentic {
		return SourceInternet, peer.SrcAddr
	}

	return SourceMesh, peer.SrcAddr
}

func isRefclock(addr string) bool {
	return addr == refclockPPS || addr == refclockNMEA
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
