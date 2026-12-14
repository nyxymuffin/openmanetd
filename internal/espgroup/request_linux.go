package espgroup

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	// FilterMax is the most SPIs one capture filter skips; classic BPF
	// jump offsets reach 255 instructions.
	FilterMax = 200
	// snapLen is how much of each captured packet is kept: the IPv4
	// header (up to 60 bytes) and the SPI.
	snapLen = 96
	// espProto is the IP protocol number of ESP.
	espProto = 50
)

// ESPPacket is the source, destination and SPI of a received ESP packet.
// A captured packet also carries the sender's link-layer address and the
// interface it arrived on; ParseESP leaves them empty.
type ESPPacket struct {
	Src     netip.Addr
	Dst     netip.Addr
	SrcMAC  net.HardwareAddr
	Ifindex int
	SPI     uint32
}

// CaptureFilter returns a classic BPF program for an AF_PACKET SOCK_DGRAM
// socket (packets start at the IPv4 header) that accepts ESP packets whose
// SPI is not in skip. With dropOutgoing it also drops packets this host
// sends. Only the first FilterMax SPIs of skip are used, so callers put
// the busiest first.
func CaptureFilter(skip []uint32, dropOutgoing bool) ([]bpf.RawInstruction, error) {
	if len(skip) > FilterMax {
		skip = skip[:FilterMax]
	}

	// The program ends with ACCEPT then DROP; a jump from instruction i
	// to DROP skips drop-i-1 instructions.
	n := 4 + len(skip) + 2
	if dropOutgoing {
		n += 2
	}

	drop := n - 1
	prog := make([]bpf.Instruction, 0, n)
	toDrop := func() uint8 {
		return uint8(drop - len(prog) - 1) //nolint:gosec // G115: at most FilterMax+7
	}

	prog = append(prog, bpf.LoadAbsolute{Off: 9, Size: 1})
	prog = append(prog, bpf.JumpIf{Cond: bpf.JumpEqual, Val: espProto, SkipFalse: toDrop()})

	if dropOutgoing {
		prog = append(prog, bpf.LoadExtension{Num: bpf.ExtType})
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.PACKET_OUTGOING, SkipTrue: toDrop()})
	}

	prog = append(prog, bpf.LoadMemShift{Off: 0}, bpf.LoadIndirect{Off: 0, Size: 4})

	for _, spi := range skip {
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpEqual, Val: spi, SkipTrue: toDrop()})
	}

	prog = append(prog, bpf.RetConstant{Val: snapLen}, bpf.RetConstant{Val: 0})

	raw, err := bpf.Assemble(prog)
	if err != nil {
		return nil, fmt.Errorf("espgroup: assemble filter: %w", err)
	}

	return raw, nil
}

// ParseESP reads an IPv4 packet (from its header) and returns its ESP
// source, destination and SPI.
func ParseESP(b []byte) (ESPPacket, bool) {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != espProto {
		return ESPPacket{}, false
	}

	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+4 {
		return ESPPacket{}, false
	}

	return ESPPacket{
		Src: netip.AddrFrom4([4]byte(b[12:16])),
		Dst: netip.AddrFrom4([4]byte(b[16:20])),
		SPI: binary.BigEndian.Uint32(b[ihl : ihl+4]),
	}, true
}

// ParseIGMP returns the IPv4 groups joined on any interface from the text
// of /proc/net/igmp, which prints each group as host-order hex.
func ParseIGMP(r io.Reader) (map[netip.Addr]struct{}, error) {
	out := make(map[netip.Addr]struct{})
	sc := bufio.NewScanner(r)

	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "\t") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 || len(fields[0]) != 8 {
			continue
		}

		var raw [4]byte

		v, err := parseHex32(fields[0])
		if err != nil {
			continue
		}

		binary.NativeEndian.PutUint32(raw[:], v)
		out[netip.AddrFrom4(raw)] = struct{}{}
	}

	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("espgroup: read igmp: %w", err)
	}

	return out, nil
}

func parseHex32(s string) (uint32, error) {
	var v uint32

	for _, c := range []byte(s) {
		var d byte

		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, errors.New("not hex")
		}

		v = v<<4 | uint32(d)
	}

	return v, nil
}

// CaptureSocket receives ESP packets on one interface for key requests.
type CaptureSocket struct {
	fd int
}

// ListenCapture opens an AF_PACKET socket on iface that sees received
// IPv4 ESP packets, with a read timeout so a reader can notice its context
// ending.
func ListenCapture(iface string, timeout unix.Timeval) (*CaptureSocket, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("espgroup: capture interface: %w", err)
	}

	proto := htons(unix.ETH_P_IP)

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return nil, fmt.Errorf("espgroup: capture socket: %w", err)
	}

	c := &CaptureSocket{fd: fd}

	if err := c.SetFilter(nil); err != nil {
		c.Close()

		return nil, err
	}

	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		c.Close()

		return nil, fmt.Errorf("espgroup: capture timeout: %w", err)
	}

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		c.Close()

		return nil, fmt.Errorf("espgroup: capture bind: %w", err)
	}

	return c, nil
}

func htons(v uint16) uint16 {
	return v<<8 | v>>8
}

// SetFilter replaces the capture filter, skipping the given SPIs.
func (c *CaptureSocket) SetFilter(skip []uint32) error {
	raw, err := CaptureFilter(skip, true)
	if err != nil {
		return err
	}

	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}

	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // G115: at most FilterMax+8 instructions

	if err := unix.SetsockoptSockFprog(c.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		return fmt.Errorf("espgroup: attach filter: %w", err)
	}

	return nil
}

// Read returns the next captured ESP packet. On timeout the error is
// unix.EAGAIN; a packet that does not parse returns ok false.
func (c *CaptureSocket) Read(buf []byte) (ESPPacket, bool, error) {
	n, from, err := unix.Recvfrom(c.fd, buf, 0)
	if err != nil {
		return ESPPacket{}, false, fmt.Errorf("espgroup: capture read: %w", err)
	}

	p, ok := ParseESP(buf[:n])
	if ll, isLL := from.(*unix.SockaddrLinklayer); ok && isLL && ll.Halen == ethAddrLen {
		p.SrcMAC = net.HardwareAddr(slices.Clone(ll.Addr[:ethAddrLen]))
		p.Ifindex = ll.Ifindex
	}

	return p, ok, nil
}

// ethAddrLen is the length of an Ethernet address.
const ethAddrLen = 6

// LearnNeighbour records ip at mac on the interface ifindex as a reachable
// neighbour entry, unless the kernel already has one. The frame just
// captured from that peer is the evidence. A node that asks the peer for a
// key then reaches it without resolving the address: batman-adv floods an
// ARP request to every node, and turns a probe of a stale entry into
// distributed-ARP-table lookups. The entry ages like any other. Arguments
// that cannot name a unicast IPv4 neighbour are ignored.
func LearnNeighbour(ifindex int, ip netip.Addr, mac net.HardwareAddr) error {
	if ifindex <= 0 || !ip.Is4() || len(mac) != ethAddrLen || mac[0]&1 != 0 {
		return nil
	}

	err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex:    ifindex,
		Family:       unix.AF_INET,
		State:        netlink.NUD_REACHABLE,
		IP:           net.IP(ip.AsSlice()),
		HardwareAddr: mac,
	})
	if errors.Is(err, unix.EEXIST) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("espgroup: learn neighbour: %w", err)
	}

	return nil
}

// Close closes the socket.
func (c *CaptureSocket) Close() {
	_ = unix.Close(c.fd) // nothing useful to do with a close error here
}
