package timesync

import (
	"bufio"
	"bytes"
	"os"
	"regexp"
	"time"
)

const (
	// gatewayResumeDelay is how long a gateway that stood down for a GPS
	// node must hear none before it broadcasts internet time again. ntpd
	// keeps a lost broadcaster's reach register non-zero for eight polls
	// (about 8.5 min), so the gateway resumes about 11 min after the last
	// GPS broadcast; after an ntpd restart, with no associations yet, it
	// waits this long before concluding there is no GPS node.
	gatewayResumeDelay = 3 * time.Minute

	// gpsStratum is the stratum a GPS node broadcasts at.
	gpsStratum = 1

	// maxUpstreamServers bounds the internet servers in the fragment.
	maxUpstreamServers = 4

	// maxSavedServersSize bounds the saved server list read.
	maxSavedServersSize = 4096
)

// DefaultUpstreamServers are OpenWrt's stock NTP servers, used by a gateway
// when no operator list was saved.
func DefaultUpstreamServers() []string {
	return []string{"0.openwrt.pool.ntp.org", "1.openwrt.pool.ntp.org", "2.openwrt.pool.ntp.org", "3.openwrt.pool.ntp.org"}
}

// serverName accepts a host name or an IPv4/IPv6 address, nothing that could
// break out of an ntpd config line.
var serverName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`)

// ValidUpstream returns the servers that are safe to write into the ntpd
// fragment, at most maxUpstreamServers of them.
func ValidUpstream(servers []string) []string {
	out := make([]string, 0, min(len(servers), maxUpstreamServers))

	for _, s := range servers {
		if len(out) == maxUpstreamServers {
			break
		}

		if serverName.MatchString(s) {
			out = append(out, s)
		}
	}

	return out
}

// ReadUpstreamServers returns the server list EnsureNTPServer saved from
// system.ntp, or DefaultUpstreamServers when none was saved or none of it is
// usable.
func ReadUpstreamServers(savedPath string) []string {
	info, err := os.Lstat(savedPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSavedServersSize {
		return DefaultUpstreamServers()
	}

	data, err := os.ReadFile(savedPath) //nolint:gosec // G304: fixed path, checked above
	if err != nil {
		return DefaultUpstreamServers()
	}

	var servers []string

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Split(bufio.ScanWords)

	for sc.Scan() {
		servers = append(servers, sc.Text())
	}

	if valid := ValidUpstream(servers); len(valid) > 0 {
		return valid
	}

	return DefaultUpstreamServers()
}

// gatewayFallback decides whether a gateway (batman-adv gw_mode server)
// without GPS broadcasts its internet time to the mesh. It broadcasts unless
// it hears a GPS node steadily (an authenticated stratum-1 broadcast with a
// full reach register), so a GPS node always wins and one present costs no
// extra airtime. It resumes once no GPS node has been heard for
// gatewayResumeDelay. Gateways do not stand down for each other: each serves
// the same internet time.
//
// The zero value is a gateway that broadcasts; callers serialize access.
type gatewayFallback struct {
	quietSince time.Time
	standDown  bool
}

// update feeds one ntpd snapshot taken at now and returns whether the
// gateway should broadcast.
func (g *gatewayFallback) update(st ControlStatus, now time.Time) bool {
	heard, steady := hearGPS(st)

	if !g.standDown {
		if steady {
			g.standDown = true
			g.quietSince = time.Time{}
		}

		return !g.standDown
	}

	if heard {
		g.quietSince = time.Time{}

		return false
	}

	if g.quietSince.IsZero() {
		g.quietSince = now
	}

	if now.Sub(g.quietSince) >= gatewayResumeDelay {
		g.standDown = false
	}

	return !g.standDown
}

// restartQuiet starts the quiet period again: after ntpd was silent or
// restarted, its empty association list says nothing about the mesh.
func (g *gatewayFallback) restartQuiet() {
	g.quietSince = time.Time{}
}

// reset is for a node that is not a gateway, or has GPS itself.
func (g *gatewayFallback) reset() {
	*g = gatewayFallback{}
}

// hearGPS reports whether ntpd hears an authenticated GPS node's broadcast
// at all, and whether steadily.
func hearGPS(st ControlStatus) (heard, steady bool) {
	for _, p := range st.Peers {
		if isRefclock(p.SrcAddr) || !p.Authentic || p.Reach == 0 || p.Stratum != gpsStratum {
			continue
		}

		heard = true
		steady = steady || p.Reach == fullReach
	}

	return heard, steady
}
