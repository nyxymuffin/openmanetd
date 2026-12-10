package mind

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"
)

// ErrFrameDst is returned when a frame to send is too short to name its
// destination.
var ErrFrameDst = errors.New("mind: frame too short to send")

// Socket is a raw packet socket bound to one interface (br-ahwlan in
// production) for EtherType 0x88B5, so the kernel delivers only MIND
// frames and no BPF program is needed. Frames are read and written whole,
// Ethernet header included. Opening it needs CAP_NET_RAW.
//
// A packet socket sees every MIND frame the bridge passes up, including
// unicast frames flooded to it for other nodes; the responder drops frames
// not addressed to this node's bat0 MAC.
//
// The socket is bound to the interface's ifindex as it was at Listen. If
// the interface goes down, reads fail (ENETDOWN) and Serve returns. If it
// is deleted and recreated (netifd reloads br-ahwlan on a network restart
// or the setup wizard's handover), the new bridge has a new ifindex and
// this socket silently receives nothing more. The owner must re-open the
// socket after a Serve error and whenever Index no longer matches
// net.InterfaceByName for the same name.
type Socket struct {
	conn  *packet.Conn
	index int
}

// Listen opens the MIND socket on the named interface.
func Listen(ifname string) (*Socket, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("mind: interface %s: %w", ifname, err)
	}

	conn, err := packet.Listen(ifi, packet.Raw, EtherType, nil)
	if err != nil {
		return nil, fmt.Errorf("mind: listen on %s: %w", ifname, err)
	}

	return &Socket{conn: conn, index: ifi.Index}, nil
}

// Index returns the ifindex the socket was bound to at Listen.
func (s *Socket) Index() int { return s.index }

// ReadFrame reads one frame into buf and returns its length. A buf of
// MaxFrameLen+1 bytes is enough to tell oversized frames apart.
func (s *Socket) ReadFrame(buf []byte) (int, error) {
	n, _, err := s.conn.ReadFrom(buf)
	if err != nil {
		return 0, fmt.Errorf("mind: read: %w", err)
	}

	return n, nil
}

// WriteFrame sends one whole frame to the destination MAC in its first six
// bytes.
func (s *Socket) WriteFrame(frame []byte) error {
	if len(frame) < EthernetHeaderLen {
		return ErrFrameDst
	}

	dst := &packet.Addr{HardwareAddr: net.HardwareAddr(frame[:MACLen])}
	if _, err := s.conn.WriteTo(frame, dst); err != nil {
		return fmt.Errorf("mind: write: %w", err)
	}

	return nil
}

// SetReadDeadline sets the deadline for ReadFrame.
func (s *Socket) SetReadDeadline(t time.Time) error {
	if err := s.conn.SetReadDeadline(t); err != nil {
		return fmt.Errorf("mind: read deadline: %w", err)
	}

	return nil
}

// Close closes the socket; a blocked ReadFrame returns an error.
func (s *Socket) Close() error {
	if err := s.conn.Close(); err != nil {
		return fmt.Errorf("mind: close: %w", err)
	}

	return nil
}

// LinkHandle is the netlink access bat0 MAC pinning needs.
// *netlink.Handle satisfies it, as does SystemLinks.
type LinkHandle interface {
	LinkByName(name string) (netlink.Link, error)
	LinkSetHardwareAddr(link netlink.Link, hwaddr net.HardwareAddr) error
}

// SystemLinks is a LinkHandle on the host's network namespace.
type SystemLinks struct{}

// LinkByName looks up a link by name.
func (SystemLinks) LinkByName(name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("mind: link %s: %w", name, err)
	}

	return l, nil
}

// LinkSetHardwareAddr sets a link's MAC.
func (SystemLinks) LinkSetHardwareAddr(link netlink.Link, hwaddr net.HardwareAddr) error {
	if err := netlink.LinkSetHardwareAddr(link, hwaddr); err != nil {
		return fmt.Errorf("mind: set MAC of %s: %w", link.Attrs().Name, err)
	}

	return nil
}

// PinBatMAC sets the batman-adv soft interface's MAC (bat0) to the primary
// hard interface's address (hard_address from batctl mj) when the two
// differ, and reports whether it changed it. batman-adv re-announces its
// translation table when the soft interface's MAC changes. Afterwards every
// originator address in batctl oj and gwj is also that node's bat0 MAC, so
// MIND can address any originator with no lookup, and the node keeps one
// identity across reboots.
//
// Whether batman-adv, netifd and the Morse driver accept and keep this MAC
// is a hardware check (spec piece 8); the fallback is the hard MAC with the
// locally administered bit flipped.
func PinBatMAC(h LinkHandle, batIface string, hard MAC) (bool, error) {
	if hard.IsZero() || hard.IsMulticast() {
		return false, fmt.Errorf("mind: pin %s: %w", batIface, ErrSourceMAC)
	}

	link, err := h.LinkByName(batIface)
	if err != nil {
		return false, fmt.Errorf("mind: pin %s: %w", batIface, err)
	}

	attrs := link.Attrs()
	if attrs == nil {
		return false, fmt.Errorf("mind: pin %s: link has no attributes", batIface)
	}

	if cur, curErr := MACFromBytes(attrs.HardwareAddr); curErr == nil && cur == hard {
		return false, nil
	}

	if err := h.LinkSetHardwareAddr(link, hard.HardwareAddr()); err != nil {
		return false, fmt.Errorf("mind: pin %s to %s: %w", batIface, hard, err)
	}

	return true, nil
}
