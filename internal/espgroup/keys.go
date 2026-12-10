// Package espgroup keys OpenMANET groups with tunnel-less ESP: each node's kernel encrypts the
// IPv4 it sends inside the mesh in transport mode, and every security association's key is
// derived from the group's pre-shared key (CAK).
package espgroup

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/openmanet/openmanetd/internal/meshgroup"
)

const (
	// CAKLen is the length of a group's pre-shared key.
	CAKLen = meshgroup.CAKLen
	// SAKeyLen is the key material for one rfc4106(gcm(aes)) SA: an AES-256 key and the 4-byte
	// GCM salt.
	SAKeyLen = 36
	// HelloKeyLen is the length of the key that authenticates announces and requests.
	HelloKeyLen = 32
	// NonceLen is the length of a transmit SA's random nonce.
	NonceLen = 16

	// hkdfSalt changes whenever the key layout does, so nodes on different layouts never
	// install mismatched keys. Version 2 is AES-256 (version 1 was AES-128).
	hkdfSalt = "openmanet-esp-v2"
	// minSPI is the lowest SPI a node picks: RFC 4303 reserves 0 to 255.
	minSPI = 0x100
)

// GroupID is a group's 2-byte ID, derived from the group name by meshgroup.DeriveID.
type GroupID = meshgroup.GroupID

// Nonce is a transmit SA's random nonce. It is sent in the clear and never stored.
type Nonce [NonceLen]byte

var (
	// ErrCAKLength is returned when a CAK is not CAKLen bytes.
	ErrCAKLength = errors.New("espgroup: CAK must be 32 bytes")
	// ErrNotIPv4 is returned when an SA address is not IPv4.
	ErrNotIPv4 = errors.New("espgroup: SA addresses must be IPv4")
)

// SAKey derives the key material for the SA from src to dst with this SPI and nonce:
// HKDF-SHA256(ikm = CAK, salt = "openmanet-esp-v2",
// info = "esp" || group ID || src || dst || SPI || nonce). Every input differs between SAs,
// so no two SAs share a key. The caller zeroes the result once the kernel has it.
func SAKey(cak []byte, gid GroupID, src, dst netip.Addr, spi uint32, nonce Nonce) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, ErrNotIPv4
	}

	s, d := src.As4(), dst.As4()
	info := make([]byte, 0, 3+len(gid)+len(s)+len(d)+4+NonceLen)
	info = append(info, "esp"...)
	info = append(info, gid[:]...)
	info = append(info, s[:]...)
	info = append(info, d[:]...)
	info = binary.BigEndian.AppendUint32(info, spi)
	info = append(info, nonce[:]...)

	return derive(cak, info, SAKeyLen)
}

// HelloKey derives the group's key for authenticating announces and requests:
// HKDF-SHA256(ikm = CAK, salt = "openmanet-esp-v2", info = "hello" || group ID).
func HelloKey(cak []byte, gid GroupID) ([]byte, error) {
	info := make([]byte, 0, 5+len(gid))
	info = append(info, "hello"...)
	info = append(info, gid[:]...)

	return derive(cak, info, HelloKeyLen)
}

func derive(cak, info []byte, length int) ([]byte, error) {
	if len(cak) != CAKLen {
		return nil, ErrCAKLength
	}

	key, err := hkdf.Key(sha256.New, cak, []byte(hkdfSalt), string(info), length)
	if err != nil {
		return nil, fmt.Errorf("espgroup: derive key: %w", err)
	}

	return key, nil
}

// NewNonce reads a fresh nonce from r, normally crypto/rand.Reader.
func NewNonce(r io.Reader) (Nonce, error) {
	var n Nonce
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return Nonce{}, fmt.Errorf("espgroup: read nonce: %w", err)
	}

	return n, nil
}

// NewSPI reads a random SPI from r, normally crypto/rand.Reader, redrawing any value in the
// reserved range 0 to 255 so the result stays uniform.
func NewSPI(r io.Reader) (uint32, error) {
	var b [4]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, fmt.Errorf("espgroup: read SPI: %w", err)
		}

		if spi := binary.BigEndian.Uint32(b[:]); spi >= minSPI {
			return spi, nil
		}
	}
}
