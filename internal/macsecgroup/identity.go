package macsecgroup

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

const (
	// identityDomain separates group-identity hashes from any other use
	// of SHA-256 over a group name.
	identityDomain = "openmanet-group-id:"

	// vlanMin and vlanSpan put groups on VLANs 1024-4093, clear of the
	// low VLAN ids sites tend to configure by hand and of 4094-4095.
	vlanMin  = 1024
	vlanSpan = 3070

	// portSpan maps onto MACsec ports 1-65534 (hostap's macsec_port).
	portSpan = 65534
)

// Identity is everything members derive from the group name. Members
// agree on it because the name travels in the shared payload. Two groups
// with the same name share an Identity; their keys still keep their
// traffic apart, and a node holds one group, so the overlap is harmless.
//
// A group has no subnet of its own: it carries the mesh bridge, so every
// group uses the mesh's addressing (10.41.0.0/16) on its own isolated
// network.
type Identity struct {
	// ID is the short code shown next to the name: 4 uppercase hex
	// characters.
	ID string
	// VLAN is the 802.1Q id on bat0 that carries the group.
	VLAN int
	// Port is the MACsec SCI port, the same on every member.
	Port int
}

// DeriveIdentity hashes SHA-256("openmanet-group-id:" || name) and takes
// each field from its own slice of the digest. The slices are fixed:
// changing them would split every existing group.
func DeriveIdentity(name string) Identity {
	h := sha256.Sum256([]byte(identityDomain + name))

	return Identity{
		ID:   strings.ToUpper(hex.EncodeToString(h[0:2])),
		VLAN: vlanMin + int(binary.BigEndian.Uint16(h[2:4]))%vlanSpan,
		Port: 1 + int(binary.BigEndian.Uint16(h[4:6]))%portSpan,
	}
}
