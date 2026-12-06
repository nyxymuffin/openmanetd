package macsecgroup

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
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

	// subnetOctetMin and subnetOctetSpan put groups in 10.64.0.0/10: the
	// second octet is 64-127, clear of the mesh's 10.41/16 and of the
	// 10.201-10.208 ranges the numbered groups used.
	subnetOctetMin  = 64
	subnetOctetSpan = 64
)

// Identity is everything members derive from the group name. Members
// agree on it because the name travels in the shared payload. Two groups
// with the same name share an Identity; their keys still keep their
// traffic apart, and a node holds one group, so the overlap is harmless.
type Identity struct {
	// ID is the short code shown next to the name: 4 uppercase hex
	// characters.
	ID string
	// VLAN is the 802.1Q id on bat0 that carries the group.
	VLAN int
	// Port is the MACsec SCI port, the same on every member.
	Port int
	// SubnetOctet is the second octet of the group's 10.X.0.0/16.
	SubnetOctet int
}

// DeriveIdentity hashes SHA-256("openmanet-group-id:" || name) and takes
// each field from its own slice of the digest.
func DeriveIdentity(name string) Identity {
	h := sha256.Sum256([]byte(identityDomain + name))

	return Identity{
		ID:          strings.ToUpper(hex.EncodeToString(h[0:2])),
		VLAN:        vlanMin + int(binary.BigEndian.Uint16(h[2:4]))%vlanSpan,
		Port:        1 + int(binary.BigEndian.Uint16(h[4:6]))%portSpan,
		SubnetOctet: subnetOctetMin + int(h[6])%subnetOctetSpan,
	}
}

// Subnet is the group's IPv4 subnet in CIDR form.
func (id Identity) Subnet() string {
	return "10." + strconv.Itoa(id.SubnetOctet) + ".0.0/16"
}
