// Package fne is a peer client for DVMProject FNE networks: it logs in to
// an FNE master over UDP, keeps the link alive, and sends and receives P25
// voice as LDU1/LDU2/TDU messages. A comms gateway uses it to carry mesh
// talk groups to and from an FNE.
//
// Written from the protocol as DVMProject software speaks it on the wire,
// not from DVMProject source (which is AGPL/GPL-2.0); the tests pin byte
// layouts against frames produced by DVMProject's fnecore.
package fne

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Every FNE datagram is an RTP header with one header extension holding the
// FNE header, followed by the message:
//
//	RTP header        12 bytes  V=2, X=1, PT=0x56, SSRC = sender's peer ID
//	extension header   4 bytes  profile 0x00FE, length 4 (32-bit words)
//	FNE header        16 bytes  CRC-16 of the message, function,
//	                            sub-function, stream ID, peer ID, length
//	message           n bytes
const (
	rtpHeaderLen  = 12
	extHeaderLen  = 4
	fneHeaderLen  = 16
	frameOverhead = rtpHeaderLen + extHeaderLen + fneHeaderLen

	rtpPayloadType  = 0x56
	extProfile      = 0x00FE
	extLengthWords  = fneHeaderLen / 4
	rtpTimestampInc = 8000 / 133 // what DVMProject senders step per packet

	// SeqCallEnd is the RTP sequence for control messages and call
	// terminators.
	SeqCallEnd uint16 = 0xFFFF
)

// Function and sub-function codes.
const (
	funcProtocol   byte = 0x00
	subfuncP25     byte = 0x01
	funcRPTL       byte = 0x60 // login
	funcRPTK       byte = 0x61 // authorisation
	funcRPTC       byte = 0x62 // configuration
	funcRptClosing byte = 0x70
	funcMstClosing byte = 0x71
	funcPing       byte = 0x74
	funcPong       byte = 0x75
	funcACK        byte = 0x7E
	funcNAK        byte = 0x7F
	funcAnnounce   byte = 0x91
	subfuncAffil   byte = 0x00
	subfuncNOP     byte = 0xFF
)

var errFrame = errors.New("fne: malformed frame")

// header is the FNE header of one datagram.
type header struct {
	streamID uint32
	peerID   uint32
	seq      uint16
	function byte
	subfunc  byte
}

// appendFrame appends one datagram (headers and msg) to dst. ssrc is the
// sender's peer ID; ts is the RTP timestamp.
func appendFrame(dst []byte, h header, ssrc, ts uint32, msg []byte) []byte {
	var hdr [frameOverhead]byte

	hdr[0] = 0x90 // V=2, X=1
	hdr[1] = rtpPayloadType
	binary.BigEndian.PutUint16(hdr[2:], h.seq)
	binary.BigEndian.PutUint32(hdr[4:], ts)
	binary.BigEndian.PutUint32(hdr[8:], ssrc)
	binary.BigEndian.PutUint16(hdr[12:], extProfile)
	binary.BigEndian.PutUint16(hdr[14:], extLengthWords)
	binary.BigEndian.PutUint16(hdr[16:], crc16(msg))
	hdr[18] = h.function
	hdr[19] = h.subfunc
	binary.BigEndian.PutUint32(hdr[20:], h.streamID)
	binary.BigEndian.PutUint32(hdr[24:], h.peerID)
	binary.BigEndian.PutUint32(hdr[28:], uint32(len(msg))) //nolint:gosec // messages are < 64 KiB

	return append(append(dst, hdr[:]...), msg...)
}

// parseFrame splits a datagram into its FNE header and message. The message
// aliases b. Trailing bytes past the declared length (link-crypto padding)
// are ignored; a CRC mismatch is an error.
func parseFrame(b []byte) (header, []byte, error) {
	if len(b) < frameOverhead || b[0]>>6 != 2 || b[0]&0x10 == 0 ||
		binary.BigEndian.Uint16(b[12:]) != extProfile ||
		binary.BigEndian.Uint16(b[14:]) != extLengthWords {
		return header{}, nil, errFrame
	}

	n := binary.BigEndian.Uint32(b[28:])
	if uint64(n) > uint64(len(b)-frameOverhead) {
		return header{}, nil, fmt.Errorf("%w: length %d > %d", errFrame, n, len(b)-frameOverhead)
	}

	msg := b[frameOverhead : frameOverhead+int(n)]
	if crc16(msg) != binary.BigEndian.Uint16(b[16:]) {
		return header{}, nil, fmt.Errorf("%w: CRC", errFrame)
	}

	return header{
		seq:      binary.BigEndian.Uint16(b[2:]),
		function: b[18],
		subfunc:  b[19],
		streamID: binary.BigEndian.Uint32(b[20:]),
		peerID:   binary.BigEndian.Uint32(b[24:]),
	}, msg, nil
}

// crc16 is CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, MSB first).
func crc16(b []byte) uint16 {
	crc := uint16(0xFFFF)

	for _, c := range b {
		crc ^= uint16(c) << 8

		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}

	return crc
}
