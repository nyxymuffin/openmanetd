package meshgroup

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// CAKLen is the length of a group's pre-shared key in bytes.
const CAKLen = 32

const redacted = "meshgroup.CAK(redacted)"

var (
	// ErrCAKLength is returned when key material is not CAKLen bytes.
	ErrCAKLength = errors.New("meshgroup: CAK must be 32 bytes")

	// ErrZeroCAK is returned when a key is all zero, which means "no
	// key": no generated key is zero.
	ErrZeroCAK = errors.New("meshgroup: CAK is all zero")
)

// CAK is a group's 32-byte pre-shared key (the MACsec build's
// connectivity association key; ESP and MIND derive their keys from it).
// Every fmt verb prints it redacted, so passing one to a logger or an
// error by mistake leaks nothing. Bytes returns the material for key
// derivation only.
type CAK [CAKLen]byte

// NewCAK draws a CAK from r, normally crypto/rand.Reader.
func NewCAK(r io.Reader) (CAK, error) {
	var k CAK
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return CAK{}, fmt.Errorf("meshgroup: read random key: %w", err)
	}

	return k, nil
}

// GenerateCAK draws a CAK from the kernel RNG.
func GenerateCAK() (CAK, error) { return NewCAK(rand.Reader) }

// CAKFromBytes copies b into a CAK. b must be CAKLen bytes.
func CAKFromBytes(b []byte) (CAK, error) {
	if len(b) != CAKLen {
		return CAK{}, ErrCAKLength
	}

	var k CAK
	copy(k[:], b)

	return k, nil
}

// Bytes returns a copy of the key material. The caller must not log it
// and should clear it once it has derived what it needs.
func (k CAK) Bytes() []byte {
	b := make([]byte, CAKLen)
	copy(b, k[:])

	return b
}

// IsZero reports whether k is all zero, which no generated key is; a
// zero CAK means "no key".
func (k CAK) IsZero() bool {
	var z CAK

	return subtle.ConstantTimeCompare(k[:], z[:]) == 1
}

// Equal compares two keys in constant time.
func (k CAK) Equal(o CAK) bool {
	return subtle.ConstantTimeCompare(k[:], o[:]) == 1
}

// String hides the key material.
func (CAK) String() string { return redacted }

// GoString hides the key material from %#v.
func (CAK) GoString() string { return redacted }

// Format hides the key material from every fmt verb, including %x and %d,
// which would otherwise print the array's bytes.
func (CAK) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redacted) // fmt.State writes to a buffer; nothing to report
}

// MarshalJSON writes the redacted placeholder, never the key, so a
// structured logger that JSON-encodes a Record (zerolog Interface/Any)
// leaks nothing. The store writes the key to disk through its own
// []byte-typed diskRecord, not through this method. CAK has no
// UnmarshalJSON: the placeholder cannot be read back as a key.
func (CAK) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redacted + `"`), nil
}
