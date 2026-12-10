package espgroup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
)

// MulticastTTL is the TTL of announces sent to a multicast group, so they
// reach as far across the mesh as the group's data.
const MulticastTTL = 32

// ErrNotIPv4Sender is returned when a frame arrives from a non-IPv4 address.
var ErrNotIPv4Sender = errors.New("espgroup: frame from a non-IPv4 address")

// Conn is the UDP socket announces and requests travel on.
type Conn struct {
	pc *net.UDPConn
}

// Listen opens the announce socket on port (Port in production) of all
// addresses, sending multicast out of the interface that holds local. The
// caller's xfrm policies must exempt this port from ESP, or announces would
// need the keys they carry.
func Listen(ctx context.Context, local netip.Addr, port uint16) (*Conn, error) {
	if !local.Is4() {
		return nil, ErrNotIPv4
	}

	// No SO_REUSEADDR: another process must not be able to share the port
	// and read or split the announces.
	var lc net.ListenConfig

	pc, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), port).String())
	if err != nil {
		return nil, fmt.Errorf("espgroup: listen: %w", err)
	}

	udp, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close() // not a UDP socket; nothing to keep

		return nil, fmt.Errorf("espgroup: listen: unexpected %T", pc)
	}

	if err := setMulticast(udp, local); err != nil {
		_ = udp.Close() // the setup error is the one to report

		return nil, err
	}

	return &Conn{pc: udp}, nil
}

func setMulticast(udp *net.UDPConn, local netip.Addr) error {
	p := ipv4.NewPacketConn(udp)

	if err := p.SetMulticastTTL(MulticastTTL); err != nil {
		return fmt.Errorf("espgroup: multicast TTL: %w", err)
	}

	if err := p.SetMulticastLoopback(false); err != nil {
		return fmt.Errorf("espgroup: multicast loopback: %w", err)
	}

	ifi, err := interfaceOf(local)
	if err != nil {
		return err
	}

	if err := p.SetMulticastInterface(ifi); err != nil {
		return fmt.Errorf("espgroup: multicast interface: %w", err)
	}

	return nil
}

func interfaceOf(local netip.Addr) (*net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("espgroup: interfaces: %w", err)
	}

	for i := range ifs {
		addrs, addrErr := ifs[i].Addrs()
		if addrErr != nil {
			continue
		}

		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}

			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap() == local {
				return &ifs[i], nil
			}
		}
	}

	return nil, fmt.Errorf("espgroup: no interface holds %s", local)
}

// Send sends one frame to port on dst (a node or a multicast group).
func (c *Conn) Send(frame []byte, dst netip.Addr, port uint16) error {
	if _, err := c.pc.WriteToUDPAddrPort(frame, netip.AddrPortFrom(dst, port)); err != nil {
		return fmt.Errorf("espgroup: send: %w", err)
	}

	return nil
}

// Receive reads one datagram into buf and returns its length and sender. A
// buf of FrameLen+1 bytes is enough to tell oversized frames apart.
func (c *Conn) Receive(buf []byte) (int, netip.Addr, error) {
	n, from, err := c.pc.ReadFromUDPAddrPort(buf)
	if err != nil {
		return 0, netip.Addr{}, fmt.Errorf("espgroup: receive: %w", err)
	}

	addr := from.Addr().Unmap()
	if !addr.Is4() {
		return 0, netip.Addr{}, ErrNotIPv4Sender
	}

	return n, addr, nil
}

// LocalPort returns the port the socket is bound to.
func (c *Conn) LocalPort() uint16 {
	return c.pc.LocalAddr().(*net.UDPAddr).AddrPort().Port() //nolint:forcetypeassert // a UDPConn's address is always a UDPAddr
}

// Close closes the socket; a blocked Receive returns an error.
func (c *Conn) Close() error {
	if err := c.pc.Close(); err != nil {
		return fmt.Errorf("espgroup: close: %w", err)
	}

	return nil
}
