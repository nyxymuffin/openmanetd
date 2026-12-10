package fne

import (
	"encoding/binary"
	"fmt"

	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
)

// A P25 message ("P25D") is a 24-byte header followed by DFSI-framed voice:
//
//	0-3   "P25D"        14     control (0x08: crypto params present)
//	4     LCO (0 group) 15     manufacturer ID
//	5-7   source RID    20-21  low speed data
//	8-10  talk group    22     DUID (LDU1 0x05, LDU2 0x0A, TDU 0x03)
//	                    23     header + DFSI length
//
// An LDU carries nine DFSI frames, one IMBE codeword each, starting at
// byte 24. Bytes 180-192 hold crypto params: frame type 0x01, then
// algorithm ID, key ID and message indicator. In an LDU1 that MI is the
// current superframe's; senders step the MI before building LDU2, so an
// LDU2's header and its DFSI encryption sync both carry the *next*
// superframe's MI.
const (
	p25MsgLen    = 200
	p25HeaderLen = 24
	ldu1DUID     = 0x05
	ldu2DUID     = 0x0A
	tduDUID      = 0x03

	lcoGroup        = 0x00
	ctrlCryptParams = 0x08
	ftDataUnit      = 0x00
	ftHDUValid      = 0x01
	offFrameType    = 180
	offAlgID        = 181
	offKeyID        = 182
	offMI           = 184

	svcPriority4 = 0x04
	svcProtected = 0x40
)

// FramesPerLDU is the number of IMBE codewords in one LDU.
const FramesPerLDU = 9

// dfsiFrame describes one DFSI voice frame inside an LDU: where it starts
// (relative to byte 24), its type byte, and where its codeword sits.
type dfsiFrame struct {
	off, imbe int
	typ       byte
}

// ldu1Frames and ldu2Frames are the fixed DFSI layouts; the LDU2 types are
// the LDU1 types + 9 (0x62-0x6A, 0x6B-0x73).
var ldu1Frames = [FramesPerLDU]dfsiFrame{ //nolint:gochecknoglobals // fixed wire layout
	{0, 10, 0x62}, {22, 1, 0x63}, {36, 5, 0x64}, {53, 5, 0x65}, {70, 5, 0x66},
	{87, 5, 0x67}, {104, 5, 0x68}, {121, 5, 0x69}, {138, 4, 0x6A},
}

const dfsiLen = 154 // 22 + 14 + 6×17 + 16

// LDU is one logical data unit of a P25 voice call: nine codewords and the
// call's identity and encryption state.
type LDU struct {
	Frames [FramesPerLDU][p25crypt.FrameLen]byte
	// MI is the message indicator of this LDU's superframe. It is
	// meaningful only when AlgID is not AlgIDClear.
	MI    p25crypt.MI
	Src   uint32 // source radio ID (24 bits)
	Dst   uint32 // talk group (24 bits)
	KeyID uint16
	AlgID byte
	// Second is true for LDU2, the second half of a superframe.
	Second bool
}

func (l *LDU) encrypted() bool { return l.AlgID != p25crypt.AlgIDClear }

// putP25Header writes the P25 message header for a group call.
func putP25Header(b []byte, duid byte, src, dst uint32) {
	copy(b, "P25D")
	b[4] = lcoGroup
	put24(b[5:], src)
	put24(b[8:], dst)
	b[22] = duid
}

// encodeLDU writes l as a 200-byte P25 message into b.
func encodeLDU(b []byte, l *LDU) {
	clear(b[:p25MsgLen])

	duid := byte(ldu1DUID)
	if l.Second {
		duid = ldu2DUID
	}

	putP25Header(b, duid, l.Src, l.Dst)
	b[23] = p25HeaderLen + dfsiLen

	// LDU2 carries the sync of the superframe that follows.
	mi := l.MI
	if l.Second && l.encrypted() {
		mi = p25crypt.NextMI(l.MI)
	}

	// Crypto params, as DVMProject consoles send them on every LDU (algorithm
	// 0x80 and zeros for a clear call).
	b[14] |= ctrlCryptParams
	b[offFrameType] = ftHDUValid
	b[offAlgID] = l.AlgID
	binary.BigEndian.PutUint16(b[offKeyID:], l.KeyID)
	copy(b[offMI:], mi[:])

	svc := byte(svcPriority4)
	if l.encrypted() {
		svc |= svcProtected
	}

	for i, f := range ldu1Frames {
		d := b[p25HeaderLen+f.off:]
		d[0] = f.typ

		if l.Second {
			d[0] += FramesPerLDU

			switch i {
			case 2, 3, 4: // message indicator, three bytes each
				copy(d[1:4], mi[3*(i-2):])
			case 5:
				d[1] = l.AlgID
				binary.BigEndian.PutUint16(d[2:], l.KeyID)
			}
		} else {
			switch i {
			case 2:
				d[1], d[2], d[3] = lcoGroup, 0, svc
			case 3:
				put24(d[1:], l.Dst)
			case 4:
				put24(d[1:], l.Src)
			}
		}

		copy(d[f.imbe:], l.Frames[i][:])
	}
}

// encodeTDU writes a 200-byte call terminator into b.
func encodeTDU(b []byte, src, dst uint32) {
	clear(b[:p25MsgLen])
	putP25Header(b, tduDUID, src, dst)
	b[23] = p25HeaderLen
}

// P25Kind is the kind of a received P25 message.
type P25Kind int

const (
	// P25Other is anything this client does not carry (HDU, TSDU, data).
	P25Other P25Kind = iota
	// P25Voice is an LDU1 or LDU2.
	P25Voice
	// P25End is a TDU: the call ended.
	P25End
)

// P25Message is one decoded P25 message from the FNE.
type P25Message struct {
	LDU LDU
	// NextMI is the next superframe's MI, carried by an encrypted LDU2.
	NextMI p25crypt.MI
	// HasMI reports that LDU.MI is this superframe's MI: an encrypted LDU1
	// with crypto params in its header. LDU.AlgID and KeyID are always
	// set for voice.
	HasMI bool
	Kind  P25Kind
}

// decodeP25 parses a P25 message into out. An LDU2 never carries its own
// superframe's MI; callers carry it over from the LDU1 before it.
func decodeP25(msg []byte, out *P25Message) error {
	if len(msg) < p25HeaderLen || string(msg[:4]) != "P25D" {
		return fmt.Errorf("%w: not P25D", errFrame)
	}

	*out = P25Message{}
	l := &out.LDU
	l.Src, l.Dst = get24(msg[5:]), get24(msg[8:])
	l.AlgID = p25crypt.AlgIDClear

	switch msg[22] {
	case tduDUID:
		out.Kind = P25End

		return nil
	case ldu1DUID, ldu2DUID:
	default:
		return nil
	}

	if len(msg) < p25HeaderLen+dfsiLen {
		return fmt.Errorf("%w: short LDU", errFrame)
	}

	l.Second = msg[22] == ldu2DUID
	typeBase := byte(0)

	if l.Second {
		typeBase = FramesPerLDU
	}

	for i, f := range ldu1Frames {
		d := msg[p25HeaderLen+f.off:]
		if d[0] != f.typ+typeBase {
			return fmt.Errorf("%w: DFSI frame %d type 0x%02X", errFrame, i, d[0])
		}

		copy(l.Frames[i][:], d[f.imbe:])

		if l.Second {
			switch i {
			case 2, 3, 4:
				copy(out.NextMI[3*(i-2):3*(i-1)], d[1:4])
			case 5:
				l.AlgID = d[1]
				l.KeyID = binary.BigEndian.Uint16(d[2:])
			}
		}
	}

	if !l.Second && len(msg) >= offMI+p25crypt.MILen && msg[offFrameType] == ftHDUValid {
		l.AlgID = msg[offAlgID]
		l.KeyID = binary.BigEndian.Uint16(msg[offKeyID:])
		copy(l.MI[:], msg[offMI:])
		out.HasMI = l.encrypted()
	} else if !l.Second {
		// Without crypto params, LDU1's service options say whether the
		// call is protected; the sync arrives with LDU2.
		if msg[p25HeaderLen+ldu1Frames[2].off+3]&svcProtected != 0 {
			l.AlgID = 0 // encrypted, algorithm not yet known
		}
	}

	out.Kind = P25Voice

	return nil
}

func put24(b []byte, v uint32) { b[0], b[1], b[2] = byte(v>>16), byte(v>>8), byte(v) }

func get24(b []byte) uint32 { return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]) }
