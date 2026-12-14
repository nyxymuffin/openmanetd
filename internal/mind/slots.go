package mind

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"golang.org/x/crypto/blake2b"
)

// Space is an address slot space. The values are those of
// openmanet.mind.v1.SlotSpace.
type Space uint8

// Slot spaces.
const (
	// SpaceGateway is G0-G127: node addresses .0.1-.0.128 of the mesh /16,
	// DHCP windows from .239.0.
	SpaceGateway Space = 1
	// SpaceNode is 0-3555: node addresses .1.1-.14.254 of the mesh /16, in
	// order, DHCP windows from .16.0.
	SpaceNode Space = 2
)

const (
	// GatewaySlots is the size of the gateway slot space.
	GatewaySlots = 128
	// NodeSlots is the size of the node slot space: 14 third octets of 254
	// host addresses each (the emulator's SLOTS = 14 * 254).
	NodeSlots = 14 * 254
	// DHCPLeases is the size of every slot's DHCP window.
	DHCPLeases = 16

	// MeshPrefixBits is the mesh subnet's prefix length.
	MeshPrefixBits = 16

	nodeHostsPerOctet = 254
	// nodeBlockBits is NodeBlock's prefix length: .0.0-.15.255, below
	// nodeDHCPBase.
	nodeBlockBits   = 20
	nodeFirstOctet  = 1
	nodeDHCPBase    = 16 << 8  // .16.0
	gatewayDHCPBase = 239 << 8 // .239.0
)

var (
	// ErrSpace is returned for a slot space other than gateway or node.
	ErrSpace = errors.New("mind: unknown slot space")
	// ErrSlotRange is returned for a slot number outside its space.
	ErrSlotRange = errors.New("mind: slot outside its space")
	// ErrMeshSubnet is returned for a mesh subnet that is not an IPv4 /16.
	ErrMeshSubnet = errors.New("mind: mesh subnet must be an IPv4 /16")
)

// Size returns the number of slots in the space, or 0 for an unknown space.
func (s Space) Size() uint32 {
	switch s {
	case SpaceGateway:
		return GatewaySlots
	case SpaceNode:
		return NodeSlots
	default:
		return 0
	}
}

// prefix is the space's tag in the rendezvous score input. The node space
// has none, so its scores are exactly the emulator's (meshinfo.py has only
// node slots); gateway slots are tagged "G", as the spec writes them
// (G0-G127), so a gateway slot and the node slot of the same number get
// different rendezvous pairs.
func (s Space) prefix() string {
	if s == SpaceGateway {
		return "G"
	}

	return ""
}

// String names the space.
func (s Space) String() string {
	switch s {
	case SpaceGateway:
		return "gateway"
	case SpaceNode:
		return "node"
	default:
		return "space(" + strconv.Itoa(int(s)) + ")"
	}
}

func checkSlot(space Space, slot uint32) error {
	size := space.Size()
	if size == 0 {
		return ErrSpace
	}

	if slot >= size {
		return ErrSlotRange
	}

	return nil
}

// FirstChoice returns a node's first-choice slot in space: blake2b-32 of
// its bat0 MAC, read big-endian, mod the size of the space. The hash input
// is the MAC as 12 lowercase hex digits with no separators (ASCII), and
// blake2b-32 is BLAKE2b with a 4-byte digest (digest length is a BLAKE2b
// parameter, not a truncation). This is meshinfo.py's slot_of:
// blake2b(mac.hex().encode(), digest_size=4) mod 3556.
func FirstChoice(space Space, mac MAC) (uint32, error) {
	size := space.Size()
	if size == 0 {
		return 0, ErrSpace
	}

	var sum [4]byte
	hashInto(sum[:], []byte(mac.Hex()))

	return binary.BigEndian.Uint32(sum[:]) % size, nil
}

// NextChoice returns the slot a node claims after losing slot lost in
// space: blake2b-32 of the ASCII string "next/<space><lost>/<mac>" (the
// <space>, <slot> and <mac> forms Score uses), read big-endian, mod the
// size of the space, or lost+1 when that lands on lost itself. Each node
// follows its own sequence spread over the whole space, so a loser in a
// dense run of taken slots, such as the bottom of an ALFRED-numbered mesh,
// lands on a free slot in about one try instead of walking the run.
func NextChoice(space Space, lost uint32, mac MAC) (uint32, error) {
	size := space.Size()
	if size == 0 {
		return 0, ErrSpace
	}

	in := make([]byte, 0, 5+1+10+1+2*MACLen)
	in = append(in, "next/"...)
	in = append(in, space.prefix()...)
	in = strconv.AppendUint(in, uint64(lost), 10)
	in = append(in, '/')
	in = append(in, mac.Hex()...)

	var sum [4]byte
	hashInto(sum[:], in)

	next := binary.BigEndian.Uint32(sum[:]) % size
	if next == lost {
		next = (lost + 1) % size
	}

	return next, nil
}

// Score returns mac's rendezvous score for a slot: blake2b-64 of the ASCII
// string "<space><slot>/<mac>", read big-endian, where <space> is "" for
// node slots and "G" for gateway slots, <slot> is the slot number in
// decimal and <mac> is 12 lowercase hex digits with no separators.
// blake2b-64 is BLAKE2b with an 8-byte digest. For node slots this is
// meshinfo.py's _score: blake2b(f"{slot}/{mac}".encode(), digest_size=8).
func Score(space Space, slot uint32, mac MAC) uint64 {
	in := make([]byte, 0, 1+10+1+2*MACLen)
	in = append(in, space.prefix()...)
	in = strconv.AppendUint(in, uint64(slot), 10)
	in = append(in, '/')
	in = append(in, mac.Hex()...)

	var sum [8]byte
	hashInto(sum[:], in)

	return binary.BigEndian.Uint64(sum[:])
}

func hashInto(out, in []byte) {
	h, err := blake2b.New(len(out), nil)
	if err != nil {
		// Only a size outside 1-64 or an over-long key fails; both are
		// fixed here.
		panic(fmt.Sprintf("mind: blake2b-%d: %v", 8*len(out), err))
	}

	_, _ = h.Write(in) // hash.Hash.Write never fails
	h.Sum(out[:0])
}

// Rank orders self and originators by rendezvous score for the slot,
// highest first, the order meshinfo.py's rendezvous() sorts in. A MAC listed
// twice counts once. Equal scores (never seen in practice) fall back to the
// lower MAC first, so every node ranks the same set the same way.
func Rank(space Space, slot uint32, self MAC, originators []MAC) []MAC {
	type scored struct {
		mac   MAC
		score uint64
	}

	all := make([]scored, 0, len(originators)+1)
	all = append(all, scored{mac: self, score: Score(space, slot, self)})

	for _, o := range originators {
		if slices.ContainsFunc(all, func(s scored) bool { return s.mac == o }) {
			continue
		}

		all = append(all, scored{mac: o, score: Score(space, slot, o)})
	}

	slices.SortFunc(all, func(a, b scored) int {
		switch {
		case a.score > b.score:
			return -1
		case a.score < b.score:
			return 1
		default:
			return bytes.Compare(a.mac[:], b.mac[:])
		}
	})

	out := make([]MAC, len(all))
	for i := range all {
		out[i] = all[i].mac
	}

	return out
}

// Rendezvous is where a claimant sends a slot's claims.
type Rendezvous struct {
	// Pair is the slot's two top-ranked nodes, self included; fewer when
	// fewer nodes are known.
	Pair []MAC
	// Targets are the nodes the claimant sends CLAIM to: both members of
	// the pair, or, when it is itself a member, the other member and the
	// third-ranked node.
	Targets []MAC
	// SelfInPair reports whether the claimant is a member of the pair. It
	// then records its own claim locally.
	SelfInPair bool
}

// RendezvousFor ranks self and originators for the slot (see Rank) and
// picks the pair and the claim targets. A claimant in its own pair records
// its claim locally and claims at the other member and the third-ranked
// node, so two claimants of one slot always meet at both members of the
// pair.
func RendezvousFor(space Space, slot uint32, self MAC, originators []MAC) Rendezvous {
	ranked := Rank(space, slot, self, originators)

	var r Rendezvous

	r.Pair = ranked[:min(2, len(ranked))]

	for i, m := range ranked {
		if i >= 3 {
			break
		}

		if m == self {
			r.SelfInPair = i < 2

			continue
		}

		if i < 2 || r.SelfInPair {
			r.Targets = append(r.Targets, m)
		}
	}

	return r
}

// Subnet maps slots to addresses within the mesh /16 (10.41.0.0/16 by
// default, from BLOSAdvertisedMeshSubnet). Offsets are within the /16:
//
//	gateway slot g: address .0.(g+1), DHCP window .239.0 + 16g (to .246.255)
//	node slot s:    address .(1 + s/254).(1 + s%254), DHCP window .16.0 + 16s
//	                (to .238.63)
type Subnet struct {
	prefix netip.Prefix
}

// NewSubnet returns the slot map for an IPv4 /16 mesh subnet. Host bits are
// cleared.
func NewSubnet(p netip.Prefix) (Subnet, error) {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() != MeshPrefixBits {
		return Subnet{}, ErrMeshSubnet
	}

	return Subnet{prefix: p.Masked()}, nil
}

// Prefix returns the mesh subnet.
func (n Subnet) Prefix() netip.Prefix { return n.prefix }

// NodeBlock returns the part of the mesh subnet that holds every slot's
// node address, gateway and node slots alike (.0.1-.14.254), and none of
// the DHCP windows (from .16.0): the /20 at its bottom. ESP requires
// itself for the whole block, so a node needs no list of the others to
// refuse plaintext to or from them. It is invalid for the zero Subnet.
func (n Subnet) NodeBlock() netip.Prefix {
	if !n.prefix.IsValid() {
		return netip.Prefix{}
	}

	return netip.PrefixFrom(n.prefix.Addr(), nodeBlockBits)
}

// Address returns the node address of a slot.
func (n Subnet) Address(space Space, slot uint32) (netip.Addr, error) {
	if err := checkSlot(space, slot); err != nil {
		return netip.Addr{}, err
	}

	if !n.prefix.IsValid() {
		return netip.Addr{}, ErrMeshSubnet
	}

	if space == SpaceGateway {
		return n.at(uint16(slot + 1)), nil //nolint:gosec // slot < 128
	}

	third := nodeFirstOctet + slot/nodeHostsPerOctet
	fourth := 1 + slot%nodeHostsPerOctet

	return n.at(uint16(third<<8 | fourth)), nil //nolint:gosec // third <= 14, fourth <= 254
}

// DHCPStart returns the first lease of a slot's 16-lease DHCP window as an
// offset from the mesh subnet's network address, the form UCI's
// dhcp.<pool>.start takes (as CalculateAvailableDHCPStart returns it).
func (n Subnet) DHCPStart(space Space, slot uint32) (int, error) {
	if err := checkSlot(space, slot); err != nil {
		return 0, err
	}

	if space == SpaceGateway {
		return gatewayDHCPBase + DHCPLeases*int(slot), nil
	}

	return nodeDHCPBase + DHCPLeases*int(slot), nil
}

// DHCPStartAddr returns the first lease of a slot's DHCP window as an
// address.
func (n Subnet) DHCPStartAddr(space Space, slot uint32) (netip.Addr, error) {
	off, err := n.DHCPStart(space, slot)
	if err != nil {
		return netip.Addr{}, err
	}

	if !n.prefix.IsValid() {
		return netip.Addr{}, ErrMeshSubnet
	}

	return n.at(uint16(off)), nil //nolint:gosec // off <= .246.240
}

// SlotOf maps a node address back to its slot. ok is false for an address
// outside the mesh subnet or outside both slot ranges (the wizard's .254.x
// bootstrap addresses and ALFRED's random third octets among them).
func (n Subnet) SlotOf(addr netip.Addr) (Space, uint32, bool) {
	addr = addr.Unmap()
	if !n.prefix.IsValid() || !n.prefix.Contains(addr) {
		return 0, 0, false
	}

	a := addr.As4()
	third, fourth := uint32(a[2]), uint32(a[3])

	switch {
	case third == 0 && fourth >= 1 && fourth <= GatewaySlots:
		return SpaceGateway, fourth - 1, true
	case third >= nodeFirstOctet && third < nodeFirstOctet+NodeSlots/nodeHostsPerOctet &&
		fourth >= 1 && fourth <= nodeHostsPerOctet:
		return SpaceNode, (third-nodeFirstOctet)*nodeHostsPerOctet + fourth - 1, true
	default:
		return 0, 0, false
	}
}

// at returns the address at a host offset within the /16.
func (n Subnet) at(off uint16) netip.Addr {
	a := n.prefix.Addr().As4()
	a[2] = byte(off >> 8)
	a[3] = byte(off)

	return netip.AddrFrom4(a)
}
