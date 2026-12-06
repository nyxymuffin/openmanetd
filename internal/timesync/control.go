package timesync

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// NTP mode 6 (control) client: the protocol ntpq speaks, enough of it to read
// the system and peer variables for the status page. OpenWrt's ntpd package
// does not ship ntpq (it is in ntp-utils), so openmanetd queries ntpd itself.
// ntpd answers mode 6 queries from 127.0.0.1 because the init script's
// "restrict 127.0.0.1" line carries no flags.

const (
	// DefaultControlAddr is ntpd on the node itself.
	DefaultControlAddr = "127.0.0.1:123"

	controlHeaderLen = 12
	controlMaxPacket = 512
	controlMaxPeers  = 16
	controlTimeout   = 2 * time.Second

	// li_vn_mode for a request: leap 0, version 2 (what ntpq sends), mode 6.
	controlVersionMode = 2<<3 | 6

	opReadStat byte = 1
	opReadVar  byte = 2

	flagResponse byte = 0x80
	flagError    byte = 0x40
	flagMore     byte = 0x20
	opMask       byte = 0x1f

	peerStatusAuthentic = 0x20
	peerStatusReach     = 0x10
	peerStatusBroadcast = 0x08
	peerStatusSelMask   = 0x07

	leapNotInSync = 3
)

// Selection is ntpd's verdict on a peer (the tally character in ntpq).
type Selection int

const (
	SelectionReject    Selection = iota // ' ' rejected
	SelectionFalsetick                  // 'x' falseticker
	SelectionExcess                     // '.' excess
	SelectionOutlier                    // '-' outlier
	SelectionCandidate                  // '+' candidate
	SelectionBackup                     // '#' backup
	SelectionSysPeer                    // '*' system peer
	SelectionPPSPeer                    // 'o' PPS peer
)

// SysVars are ntpd's system variables.
type SysVars struct {
	RefID      string
	Leap       int
	Stratum    int
	OffsetMS   float64
	JitterMS   float64
	RootDispMS float64
	// SysPeer is the association ID of the system peer, 0 for none.
	SysPeer uint16
}

// Synced reports whether ntpd's leap indicator says synchronized.
func (s SysVars) Synced() bool { return s.Leap != leapNotInSync }

// PeerVars describe one ntpd association.
type PeerVars struct {
	SrcAddr string
	// DstAddr is this node's local address for the association.
	DstAddr   string
	RefID     string
	Stratum   int
	Selection Selection
	OffsetMS  float64
	JitterMS  float64
	AssocID   uint16
	Reach     uint8
	Authentic bool
	Reachable bool
	Broadcast bool
}

// ControlStatus is one snapshot of ntpd.
type ControlStatus struct {
	Peers []PeerVars
	Sys   SysVars
}

// ErrControl is returned when ntpd answers a control request with an error.
var ErrControl = errors.New("timesync: ntpd control error")

// QueryControl reads ntpd's system variables and up to 16 associations.
func QueryControl(ctx context.Context, addr string) (ControlStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()

	var d net.Dialer

	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return ControlStatus{}, fmt.Errorf("timesync: dial ntpd control: %w", err)
	}
	defer func() { _ = conn.Close() }() // UDP; nothing to flush

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return ControlStatus{}, fmt.Errorf("timesync: control deadline: %w", err)
		}
	}

	c := &controlConn{conn: conn}

	return c.status()
}

type controlConn struct {
	conn net.Conn
	seq  uint16
}

func (c *controlConn) status() (ControlStatus, error) {
	var st ControlStatus

	sysData, err := c.request(opReadVar, 0, "leap,stratum,refid,offset,sys_jitter,rootdisp,peer")
	if err != nil {
		return st, err
	}

	st.Sys = parseSysVars(parseVars(sysData))

	statData, err := c.request(opReadStat, 0, "")
	if err != nil {
		return st, err
	}

	for i := 0; i+4 <= len(statData) && len(st.Peers) < controlMaxPeers; i += 4 {
		assoc := binary.BigEndian.Uint16(statData[i:])
		status := statData[i+2] // high byte of the peer status word

		peerData, err := c.request(opReadVar, assoc, "srcadr,dstadr,stratum,refid,reach,offset,jitter")
		if err != nil {
			return st, err
		}

		st.Peers = append(st.Peers, parsePeerVars(assoc, status, parseVars(peerData)))
	}

	return st, nil
}

// request sends one control request and reassembles the response fragments.
func (c *controlConn) request(op byte, assoc uint16, vars string) ([]byte, error) {
	c.seq++

	req := make([]byte, controlHeaderLen, controlHeaderLen+len(vars)+3)
	req[0] = controlVersionMode
	req[1] = op
	binary.BigEndian.PutUint16(req[2:], c.seq)
	binary.BigEndian.PutUint16(req[6:], assoc)
	binary.BigEndian.PutUint16(req[10:], uint16(len(vars))) //nolint:gosec // G115: variable lists are short constants

	req = append(req, vars...)
	for len(req)%4 != 0 {
		req = append(req, 0)
	}

	if _, err := c.conn.Write(req); err != nil {
		return nil, fmt.Errorf("timesync: send control request: %w", err)
	}

	return c.readResponse(op)
}

func (c *controlConn) readResponse(op byte) ([]byte, error) {
	var (
		data     []byte
		received int
		total    = -1
		buf      = make([]byte, controlMaxPacket)
		seen     = make(map[int]bool, 4) // fragment offsets already counted
	)

	for total < 0 || received < total {
		n, err := c.conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("timesync: read control response: %w", err)
		}

		frag, offset, more, ok, err := c.parseFragment(buf[:n], op)
		if err != nil {
			return nil, err
		}

		if !ok || seen[offset] {
			continue // stale, foreign or duplicated packet
		}

		seen[offset] = true

		if end := offset + len(frag); end > len(data) {
			data = append(data, make([]byte, end-len(data))...)
		}

		copy(data[offset:], frag)
		received += len(frag)

		if !more {
			total = offset + len(frag)
		}
	}

	return data, nil
}

func (c *controlConn) parseFragment(pkt []byte, op byte) (data []byte, offset int, more, ok bool, err error) {
	if len(pkt) < controlHeaderLen {
		return nil, 0, false, false, nil
	}

	flags := pkt[1]
	if flags&flagResponse == 0 || flags&opMask != op || binary.BigEndian.Uint16(pkt[2:]) != c.seq {
		return nil, 0, false, false, nil
	}

	if flags&flagError != 0 {
		return nil, 0, false, false, fmt.Errorf("%w: status %#04x", ErrControl, binary.BigEndian.Uint16(pkt[4:]))
	}

	offset = int(binary.BigEndian.Uint16(pkt[8:]))
	count := int(binary.BigEndian.Uint16(pkt[10:]))

	if controlHeaderLen+count > len(pkt) {
		return nil, 0, false, false, fmt.Errorf("%w: truncated fragment", ErrControl)
	}

	return pkt[controlHeaderLen : controlHeaderLen+count], offset, flags&flagMore != 0, true, nil
}

// parseVars splits "name=value, name=value" text, honoring quoted values.
func parseVars(data []byte) map[string]string {
	out := make(map[string]string, 8)
	text := strings.TrimRight(string(data), "\x00\r\n")

	for len(text) > 0 {
		text = strings.TrimLeft(text, " ,\r\n")

		eq := strings.IndexByte(text, '=')
		if eq < 0 {
			break
		}

		name := strings.TrimSpace(text[:eq])
		rest := text[eq+1:]

		var value string

		if strings.HasPrefix(rest, `"`) {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				value, rest = rest[1:], ""
			} else {
				value, rest = rest[1:end+1], rest[end+2:]
			}
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				value, rest = rest, ""
			} else {
				value, rest = rest[:end], rest[end+1:]
			}
		}

		out[name] = strings.TrimSpace(value)
		text = rest
	}

	return out
}

func parseSysVars(v map[string]string) SysVars {
	return SysVars{
		RefID:      v["refid"],
		Leap:       atoi(v["leap"], leapNotInSync),
		Stratum:    atoi(v["stratum"], 16),
		OffsetMS:   atof(v["offset"]),
		JitterMS:   atof(v["sys_jitter"]),
		RootDispMS: atof(v["rootdisp"]),
		SysPeer:    uint16(atoi(v["peer"], 0)), //nolint:gosec // G115: association IDs are 16-bit
	}
}

func parsePeerVars(assoc uint16, status byte, v map[string]string) PeerVars {
	reach, _ := strconv.ParseUint(v["reach"], 0, 8) // ntpd sends hex ("0xff"); ntpq shows it as octal. Bad text means 0

	return PeerVars{
		SrcAddr:   stripPort(v["srcadr"]),
		DstAddr:   stripPort(v["dstadr"]),
		RefID:     v["refid"],
		Stratum:   atoi(v["stratum"], 16),
		OffsetMS:  atof(v["offset"]),
		JitterMS:  atof(v["jitter"]),
		AssocID:   assoc,
		Reach:     uint8(reach),
		Selection: Selection(status & peerStatusSelMask),
		Authentic: status&peerStatusAuthentic != 0,
		Reachable: status&peerStatusReach != 0,
		Broadcast: status&peerStatusBroadcast != 0,
	}
}

// stripPort drops a ":port" suffix some ntpd versions add to addresses.
func stripPort(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}

	return addr
}

func atoi(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}

	return n
}

func atof(s string) float64 {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}

	return f
}
