package meshgroup

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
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

	// errCAKEncoding is returned when a stored CAK is not a base64 JSON
	// string. It never wraps the decoder error, which can quote input.
	errCAKEncoding = errors.New("meshgroup: CAK is not valid base64")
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

// MarshalJSON writes the key as a standard base64 string, the encoding
// encoding/json gives the MACsec build's []byte field, so group.json
// stays readable by both builds.
func (k CAK) MarshalJSON() ([]byte, error) {
	out, err := json.Marshal(base64.StdEncoding.EncodeToString(k[:]))
	if err != nil {
		return nil, fmt.Errorf("meshgroup: encode CAK: %w", err)
	}

	return out, nil
}

// UnmarshalJSON reads a base64 string of CAKLen bytes. JSON null leaves
// the key zero. Errors never quote the input.
func (k *CAK) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*k = CAK{}

		return nil
	}

	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errCAKEncoding
	}

	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return errCAKEncoding
	}

	key, err := CAKFromBytes(raw)
	clear(raw)

	if err != nil {
		return err
	}

	*k = key

	return nil
}
