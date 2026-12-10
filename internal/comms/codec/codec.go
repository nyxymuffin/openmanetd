// Package codec defines the audio encoder/decoder interfaces used by comms
// and their P25 IMBE implementation. It is intentionally a leaf package so
// the comms package and its sub-packages can construct codecs without
// importing each other.
package codec

import "errors"

// AudioEncoder encodes one 20 ms frame of 48 kHz mono int16 PCM into a
// compressed codec frame.
type AudioEncoder interface {
	// EncodeS16 encodes a frame of PCM int16 samples into out and returns
	// the number of bytes written. Returns ErrShortBuffer when pcm or out
	// is too short.
	EncodeS16(pcm []int16, out []byte) (int, error)

	// Close releases codec resources. Safe to call multiple times.
	Close() error
}

// AudioDecoder decodes a compressed codec frame back into one 20 ms frame
// of 48 kHz mono int16 PCM.
type AudioDecoder interface {
	// DecodeS16 decodes data into dst and returns the number of samples
	// written. Passing nil data conceals a lost frame. Returns
	// ErrShortBuffer when dst is too short.
	DecodeS16(data []byte, dst []int16) (int, error)

	// Close releases codec resources. Safe to call multiple times.
	Close() error
}

var (
	// ErrShortBuffer is returned when a caller-supplied PCM or output
	// buffer is too short for a single frame.
	ErrShortBuffer = errors.New("codec: short buffer")

	// ErrBadFrame is returned when a received payload is not one IMBE
	// codeword, e.g. a packet from a node still sending Opus.
	ErrBadFrame = errors.New("codec: payload is not an IMBE frame")
)
