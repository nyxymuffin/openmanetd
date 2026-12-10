// Package meshgroup holds a node's group identity: the group key store
// shared by ESP group keying and MIND, the group ID every member derives
// from the group name, and the redacting CAK type.
//
// A node holds at most one group. A node with no group is in the
// mesh-wide default and has no group ID; no group is the default.
// Nothing in this package logs, and no error it returns contains key
// bytes or stored file content.
package meshgroup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	// IDLen is the length of a group ID in bytes.
	IDLen = 2

	// MaxNameLen is the longest group name, in bytes.
	MaxNameLen = 32

	// idDomain separates group-ID hashes from any other use of SHA-256
	// over a group name. It is the MACsec build's identity domain, so a
	// group keeps its ID across the move.
	idDomain = "openmanet-group-id:"
)

var (
	// ErrInvalidName is returned for a group name that is empty, longer
	// than MaxNameLen bytes, or not printable ASCII.
	ErrInvalidName = errors.New("meshgroup: group name must be 1-32 printable ASCII characters")

	// ErrReservedID is returned when a group name derives ID 0, which
	// marks mesh scope on the wire. The operator must choose another name.
	ErrReservedID = errors.New("meshgroup: group name derives the reserved ID 0000; choose another name")
)

// GroupID is a group's 2-byte ID, carried in the clear in ESP announces
// and MIND frame headers. The zero value means "no group" (mesh scope).
type GroupID [IDLen]byte

// String returns the ID as 4 uppercase hex characters, the short code
// shown next to the group name (the MACsec build's display format).
func (g GroupID) String() string {
	return strings.ToUpper(hex.EncodeToString(g[:]))
}

// IsZero reports whether g is the mesh-scope ID 0.
func (g GroupID) IsZero() bool { return g == GroupID{} }

// DeriveID returns the group ID for name: bytes 0-1 of
// SHA-256("openmanet-group-id:" || name), where name is hashed as its
// raw bytes with no terminator or length prefix. This is the ID slice of
// macsecgroup.DeriveIdentity, so a group named on the MACsec build keeps
// its ID. A name that is not valid returns ErrInvalidName, and a name
// whose ID is 0 returns ErrReservedID.
func DeriveID(name string) (GroupID, error) {
	if err := ValidateName(name); err != nil {
		return GroupID{}, err
	}

	h := sha256.Sum256([]byte(idDomain + name))

	var g GroupID
	copy(g[:], h[:IDLen])

	if g.IsZero() {
		return GroupID{}, ErrReservedID
	}

	return g, nil
}

// ValidateName checks the rule the MACsec build's protovalidate rules
// enforced on group names: 1-32 bytes of printable ASCII (0x20-0x7E).
// Names are compared byte for byte, so the rule keeps them unambiguous
// to type on any radio.
func ValidateName(name string) error {
	if name == "" || len(name) > MaxNameLen {
		return ErrInvalidName
	}

	for i := range len(name) {
		if c := name[i]; c < 0x20 || c > 0x7e {
			return ErrInvalidName
		}
	}

	return nil
}
