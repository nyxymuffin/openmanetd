// Package ekc reads AES-256 traffic keys from a KFDtool / DVMProject KFDEKC
// encrypted key container (.ekc).
//
// The file is a 4-byte little-endian uncompressed length, then gzip of an
// XML OuterContainer: PBKDF2-HMAC-SHA512 parameters and an XML Encryption
// (AES-256-CBC, IV first) EncryptedData whose plaintext is the
// InnerContainer key list. Errors never include key material or decrypted
// text.
package ekc

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxSize bounds a container file and its expanded XML.
	MaxSize = 1 << 20

	// AlgAES256 is the P25 algorithm ID of the keys returned.
	AlgAES256 = 0x84

	keyLen        = 32
	maxIterations = 2_000_000
	// Auto key type: SLNs above this are key-encryption keys.
	maxTrafficSLN = 61439
	aes256CBC     = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
)

var (
	// ErrFormat means the file is not a readable .ekc container.
	ErrFormat = errors.New("ekc: not a valid key container")
	// ErrPassword means the container did not decrypt: wrong password or a
	// damaged file.
	ErrPassword = errors.New("ekc: wrong password or damaged container")
)

// Container is the AES-256 traffic keys of one .ekc file.
type Container struct {
	// Keys maps key ID to its 32-byte key.
	Keys map[uint16][]byte
	// Skipped counts keys that are not AES-256 traffic keys (DES, ARC4,
	// key-encryption keys), which comms cannot use.
	Skipped int
}

type outerXML struct {
	XMLName   xml.Name `xml:"OuterContainer"`
	Encrypted struct {
		Method struct {
			Algorithm string `xml:"Algorithm,attr"`
		} `xml:"EncryptionMethod"`
		CipherValue string `xml:"CipherData>CipherValue"`
	} `xml:"EncryptedData"`
	Version    string `xml:"version,attr"`
	Derivation struct {
		Algorithm  string `xml:"DerivationAlgorithm"`
		Hash       string `xml:"HashAlgorithm"`
		Salt       string `xml:"Salt"`
		Iterations int    `xml:"IterationCount"`
		KeyLength  int    `xml:"KeyLength"`
	} `xml:"KeyDerivation"`
}

type innerXML struct {
	XMLName xml.Name  `xml:"InnerContainer"`
	Version string    `xml:"version,attr"`
	Keys    []keyItem `xml:"Keys>KeyItem"`
}

type keyItem struct {
	Key       string `xml:"Key"`
	Sln       int    `xml:"Sln"`
	KeyID     int    `xml:"KeyId"`
	Algorithm int    `xml:"AlgorithmId"`
	Auto      bool   `xml:"KeyTypeAuto"`
	TEK       bool   `xml:"KeyTypeTek"`
	KEK       bool   `xml:"KeyTypeKek"`
}

// Read decrypts the container in r with password.
func Read(r io.Reader, password string) (*Container, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("ekc: read: %w", err)
	}

	outer, err := expand(raw)
	if err != nil {
		return nil, err
	}

	var o outerXML
	if xml.Unmarshal(outer, &o) != nil || major(o.Version) != "1" {
		return nil, fmt.Errorf("%w: unsupported outer container", ErrFormat)
	}

	d := o.Derivation
	if d.Algorithm != "PBKDF2" || d.Hash != "SHA512" || d.KeyLength != keyLen ||
		d.Iterations < 1 || d.Iterations > maxIterations {
		return nil, fmt.Errorf("%w: unsupported password derivation", ErrFormat)
	}

	salt, err := base64.StdEncoding.DecodeString(strings.TrimSpace(d.Salt))
	if err != nil || len(salt) < 16 || len(salt) > 1024 {
		return nil, fmt.Errorf("%w: bad salt", ErrFormat)
	}

	ct, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(o.Encrypted.CipherValue), ""))
	if o.Encrypted.Method.Algorithm != aes256CBC || err != nil ||
		len(ct) < 2*aes.BlockSize || len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: unsupported encryption", ErrFormat)
	}

	key, err := pbkdf2.Key(sha512.New, password, salt, d.Iterations, keyLen)
	if err != nil {
		return nil, fmt.Errorf("ekc: derive key: %w", err)
	}

	plain := decrypt(key, ct)
	clear(key)

	defer clear(plain)

	var in innerXML
	if plain == nil || xml.Unmarshal(plain, &in) != nil {
		return nil, ErrPassword // the parser error may quote decrypted text
	}

	if v := major(in.Version); v != "1" && v != "2" {
		return nil, fmt.Errorf("%w: unsupported inner container", ErrFormat)
	}

	return collect(in.Keys)
}

// expand checks the length prefix and gunzips the outer XML.
func expand(raw []byte) ([]byte, error) {
	if len(raw) < 4 || len(raw) > MaxSize {
		return nil, fmt.Errorf("%w: bad size", ErrFormat)
	}

	n := binary.LittleEndian.Uint32(raw)
	if n < 1 || n > MaxSize {
		return nil, fmt.Errorf("%w: bad expanded size", ErrFormat)
	}

	zr, err := gzip.NewReader(bytes.NewReader(raw[4:]))
	if err != nil {
		return nil, fmt.Errorf("%w: not gzip", ErrFormat)
	}

	out, err := io.ReadAll(io.LimitReader(zr, int64(n)+1))
	if err != nil || len(out) != int(n) {
		return nil, fmt.Errorf("%w: expanded size mismatch", ErrFormat)
	}

	return out, nil
}

// decrypt undoes AES-256-CBC with the IV first and XML Encryption padding
// (the last byte is the pad length; the others may be random). nil means it
// did not decrypt.
func decrypt(key, ct []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}

	out := make([]byte, len(ct)-aes.BlockSize)
	cipher.NewCBCDecrypter(block, ct[:aes.BlockSize]).CryptBlocks(out, ct[aes.BlockSize:])

	pad := int(out[len(out)-1])
	if pad < 1 || pad > aes.BlockSize {
		clear(out)

		return nil
	}

	return out[:len(out)-pad]
}

// collect keeps the AES-256 traffic keys.
func collect(items []keyItem) (*Container, error) {
	c := &Container{Keys: make(map[uint16][]byte, len(items))}

	for i := range items {
		it := &items[i]

		traffic := it.TEK
		if it.Auto {
			traffic = it.Sln >= 0 && it.Sln <= maxTrafficSLN
		}

		if !traffic || it.KEK || it.Algorithm != AlgAES256 {
			c.Skipped++

			continue
		}

		if it.KeyID < 1 || it.KeyID > 0xFFFF {
			return nil, fmt.Errorf("%w: a traffic key has key ID %d", ErrFormat, it.KeyID)
		}

		kid := uint16(it.KeyID)

		key, err := hex.DecodeString(strings.TrimSpace(it.Key))
		if err != nil || len(key) != keyLen {
			return nil, fmt.Errorf("%w: key ID 0x%04X is not a 32-byte key", ErrFormat, kid)
		}

		if prev, dup := c.Keys[kid]; dup {
			same := bytes.Equal(prev, key)
			clear(key)

			if !same {
				return nil, fmt.Errorf("%w: key ID 0x%04X has two different keys", ErrFormat, kid)
			}

			continue
		}

		c.Keys[kid] = key
	}

	return c, nil
}

// major returns the major part of a "1.0"-style version.
func major(v string) string {
	m, _, _ := strings.Cut(strings.TrimSpace(v), ".")

	return m
}
