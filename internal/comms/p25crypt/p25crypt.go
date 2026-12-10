// Package p25crypt implements P25 voice encryption with AES-256 (TIA-102
// algorithm ID 0x84) for IMBE codewords, so encrypted comms traffic can
// pass unchanged to P25 systems and radios that hold the same key.
//
// The scheme, per superframe of 18 IMBE frames (LDU1 + LDU2, 360 ms):
//
//   - The 9-byte message indicator (MI) is expanded to a 128-bit IV by
//     running its first 64 bits through the P25 LFSR
//     (x^64 + x^62 + x^46 + x^38 + x^27 + x^15 + 1) for 64 steps: the bits
//     shifted out form the IV's first half and the final register its
//     second half.
//   - AES-256 in OFB mode from that IV yields 240 bytes of keystream.
//   - Each 11-byte codeword is XORed with the keystream at a fixed offset
//     for its position in the superframe (see frameOffset).
//   - The next superframe's MI is the register after those 64 steps, with
//     the ninth byte zero (NextMI).
//
// Encryption and decryption are the same operation. There is no
// authentication: the cipher hides voice content but does not detect
// altered or replayed frames, as in P25 itself.
package p25crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// AlgIDClear is the P25 algorithm ID for unencrypted voice.
	AlgIDClear byte = 0x80
	// AlgIDAES256 is the P25 algorithm ID for AES-256.
	AlgIDAES256 byte = 0x84

	// MILen is the length of a P25 message indicator.
	MILen = 9
	// KeyLen is the AES-256 key length.
	KeyLen = 32
	// FrameLen is the length of one IMBE codeword.
	FrameLen = 11
	// FramesPerSuperframe is the number of codewords one MI covers.
	FramesPerSuperframe = 18

	framesPerLDU   = 9
	keystreamBytes = 240
	lfsrSteps      = 64
)

var (
	// ErrKeyLength is returned for a key that is not 32 bytes.
	ErrKeyLength = errors.New("p25crypt: AES-256 key must be 32 bytes")
	// ErrFrame is returned for a codeword that is not 11 bytes or a frame
	// index outside the superframe.
	ErrFrame = errors.New("p25crypt: bad frame")
)

// MI is a P25 message indicator.
type MI [MILen]byte

// NewMI returns a random, non-zero message indicator for a new call.
func NewMI() (MI, error) {
	var mi MI

	for mi == (MI{}) {
		if _, err := rand.Read(mi[:8]); err != nil {
			return MI{}, fmt.Errorf("p25crypt: random MI: %w", err)
		}
	}

	return mi, nil
}

// stepLFSR advances the P25 64-bit LFSR one step and returns the bit
// shifted out.
func stepLFSR(r uint64) (next, out uint64) {
	fb := (r>>63 ^ r>>61 ^ r>>45 ^ r>>37 ^ r>>26 ^ r>>14) & 1

	return r<<1 | fb, r >> 63
}

// expand runs the MI's first 64 bits through 64 LFSR steps and returns the
// bits shifted out and the final register.
func expand(mi MI) (shifted, register uint64) {
	register = binary.BigEndian.Uint64(mi[:8])

	for range lfsrSteps {
		var out uint64

		register, out = stepLFSR(register)
		shifted = shifted<<1 | out
	}

	return shifted, register
}

// NextMI returns the message indicator for the superframe after mi.
func NextMI(mi MI) MI {
	_, register := expand(mi)

	var next MI
	binary.BigEndian.PutUint64(next[:8], register)

	return next
}

// frameOffset is where frame idx (0-17) of a superframe starts in the
// keystream: the first block is skipped, LDU2 starts 101 bytes after LDU1,
// and the ninth frame of each LDU sits 2 bytes further on.
func frameOffset(idx int) int {
	ldu, pos := idx/framesPerLDU, idx%framesPerLDU
	off := aes.BlockSize + 101*ldu + FrameLen*(pos+1)

	if pos == framesPerLDU-1 {
		off += 2
	}

	return off
}

// Cipher encrypts and decrypts the codewords of one voice stream. It
// caches the keystream of the current superframe. Not safe for concurrent
// use; give each stream its own.
type Cipher struct {
	block cipher.Block
	ks    [keystreamBytes]byte
	mi    MI
	ready bool
}

// New returns a Cipher for a 32-byte AES-256 key.
func New(key []byte) (*Cipher, error) {
	if len(key) != KeyLen {
		return nil, ErrKeyLength
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("p25crypt: %w", err)
	}

	return &Cipher{block: block}, nil
}

// XORFrame encrypts or decrypts cw in place as frame idx (0-17) of the
// superframe whose message indicator is mi.
func (c *Cipher) XORFrame(mi MI, idx int, cw []byte) error {
	if len(cw) != FrameLen || idx < 0 || idx >= FramesPerSuperframe {
		return fmt.Errorf("%w: %d bytes, index %d", ErrFrame, len(cw), idx)
	}

	if !c.ready || mi != c.mi {
		c.keystream(mi)
	}

	off := frameOffset(idx)
	for i := range cw {
		cw[i] ^= c.ks[off+i]
	}

	return nil
}

// keystream fills c.ks with AES-256-OFB output from mi's IV.
func (c *Cipher) keystream(mi MI) {
	shifted, register := expand(mi)

	var block [aes.BlockSize]byte
	binary.BigEndian.PutUint64(block[:8], shifted)
	binary.BigEndian.PutUint64(block[8:], register)

	for off := 0; off < keystreamBytes; off += aes.BlockSize {
		c.block.Encrypt(block[:], block[:])
		copy(c.ks[off:], block[:])
	}

	c.mi = mi
	c.ready = true
}
