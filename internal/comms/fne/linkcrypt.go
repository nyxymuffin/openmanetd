package fne

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// An FNE link with a preshared key wraps every datagram:
//
//	magic 0xC0FE (2) | AES-256-CBC ciphertext | IV (16)
//
// The plaintext is zero-padded to the block size; the FNE header's length
// field tells the receiver where the message ends. The IV is random per
// datagram. There is no integrity check beyond the FNE header's CRC.
const (
	linkMagic    = 0xC0FE
	linkOverhead = 2 + aes.BlockSize
)

// PresharedKeyLen is the length of an FNE link preshared key.
const PresharedKeyLen = 32

var errLinkCrypt = errors.New("fne: not a valid link-encrypted datagram")

type linkCrypt struct {
	block cipher.Block
}

func newLinkCrypt(key []byte) (*linkCrypt, error) {
	if len(key) != PresharedKeyLen {
		return nil, fmt.Errorf("fne: preshared key must be %d bytes", PresharedKeyLen)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("fne: preshared key: %w", err)
	}

	return &linkCrypt{block: block}, nil
}

// seal returns the wrapped form of plain.
func (l *linkCrypt) seal(plain []byte) ([]byte, error) {
	padded := (len(plain) + aes.BlockSize - 1) / aes.BlockSize * aes.BlockSize
	out := make([]byte, 2+padded+aes.BlockSize)
	binary.BigEndian.PutUint16(out, linkMagic)

	body, iv := out[2:2+padded], out[2+padded:]
	copy(body, plain) // the rest stays zero: the padding

	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("fne: random IV: %w", err)
	}

	cipher.NewCBCEncrypter(l.block, iv).CryptBlocks(body, body)

	return out, nil
}

// open unwraps b in place and returns the plaintext, which aliases b.
func (l *linkCrypt) open(b []byte) ([]byte, error) {
	n := len(b) - linkOverhead
	if n < aes.BlockSize || n%aes.BlockSize != 0 || binary.BigEndian.Uint16(b) != linkMagic {
		return nil, errLinkCrypt
	}

	body := b[2 : 2+n]
	cipher.NewCBCDecrypter(l.block, b[2+n:]).CryptBlocks(body, body)

	return body, nil
}
