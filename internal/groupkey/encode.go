// Package groupkey encodes and decodes the group share code: the text an
// operator copies (or scans as a QR code) from one radio to another to put
// both in the same group. It also computes the short key fingerprint
// operators compare between radios.
//
// The code is "OPENMANETGK2:" followed by a GroupKeyPayload protobuf,
// base64url-encoded without padding. The wire layout is the MACsec
// build's (openmanet.group_key.v1 on feat/macsec-group-keys), so a code
// exported there imports here. That proto also carries MACsec-only fields
// (CKN, cipher suite) and a ConnectRPC service, so rather than bring the
// MACsec proto onto this branch the few fields are read and written with
// protowire directly:
//
//	GroupKeyPayload  { 1: source_hostname string, 2: group GroupKeyMaterial }
//	GroupKeyMaterial { 1: name string, 3: ckn bytes, 4: cak bytes,
//	                   5: cipher_suite enum, 6: created_at Timestamp }
//	Timestamp        { 1: seconds int64, 2: nanos int32 }
//
// The payload carries the group CAK. Nothing in this package logs, and no
// error it returns contains payload text or key bytes.
package groupkey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/openmanet/openmanetd/internal/meshgroup"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	// Prefix is the version marker every share code starts with.
	Prefix = "OPENMANETGK2:"

	// MaxHostnameLen is the longest source hostname a code carries, in
	// characters (the MACsec proto's max_len); hostnames here are ASCII,
	// so it is also the byte length.
	MaxHostnameLen = 63

	// prefixFamily is shared by every version of the marker. It is not
	// "OPENMANET" followed by digits, so mesh-join decoders reject group
	// codes as foreign rather than as a newer mesh code.
	prefixFamily = "OPENMANETGK"

	// maxCodeLen bounds the text Decode will parse. The largest code
	// Encode emits (63-byte hostname, 32-byte name, CKN, CAK, cipher,
	// timestamp) is under 250 characters.
	maxCodeLen = 1024

	// fingerprintDomain separates fingerprint hashes from any other use
	// of SHA-256 over the CAK.
	fingerprintDomain = "openmanet-gk-fp:"

	// fingerprintBytes is how much of the digest the fingerprint shows:
	// 4 bytes, 8 hex characters.
	fingerprintBytes = 4

	// Field numbers of the MACsec build's group_key.v1 messages.
	fieldSourceHostname protowire.Number = 1
	fieldGroup          protowire.Number = 2
	fieldName           protowire.Number = 1
	fieldCKN            protowire.Number = 3
	fieldCAK            protowire.Number = 4
	fieldCipherSuite    protowire.Number = 5
	fieldCreatedAt      protowire.Number = 6
	fieldSeconds        protowire.Number = 1
	fieldNanos          protowire.Number = 2
)

var (
	// ErrNotGroupKey is returned by Decode when the text does not start
	// with an OPENMANETGK<n>: marker.
	ErrNotGroupKey = errors.New("groupkey: not an OpenMANET group key code")

	// ErrUnsupportedVersion is returned when the marker names a version
	// this build does not understand.
	ErrUnsupportedVersion = errors.New("groupkey: unsupported payload version")

	// ErrCorrupt is returned when the base64 or protobuf body cannot be
	// parsed. It never wraps the underlying error, whose text could quote
	// payload bytes.
	ErrCorrupt = errors.New("groupkey: corrupt payload")

	// ErrInvalidHostname is returned by Encode for a hostname longer than
	// MaxHostnameLen or holding a character outside printable ASCII.
	ErrInvalidHostname = errors.New("groupkey: source hostname must be at most 63 printable ASCII characters")
)

// Payload is a decoded share code.
type Payload struct {
	// SourceHostname names the node that exported the code. Display only.
	SourceHostname string
	// Group is the group to store, enabled, with its CAK.
	Group meshgroup.Record
}

// Encode returns the share code for rec, exported by sourceHostname. It
// refuses a record whose name or key the store would refuse.
func Encode(sourceHostname string, rec meshgroup.Record) (string, error) {
	if len(sourceHostname) > MaxHostnameLen || SanitizeHostname(sourceHostname) != sourceHostname {
		return "", ErrInvalidHostname
	}

	if _, err := rec.ID(); err != nil {
		return "", err //nolint:wrapcheck // meshgroup sentinels are already prefixed and checked with errors.Is
	}

	if rec.CAK.IsZero() {
		return "", meshgroup.ErrZeroCAK
	}

	cak := rec.CAK.Bytes()
	defer clear(cak)

	group := make([]byte, 0, 128)
	group = appendString(group, fieldName, rec.Name)

	if len(rec.CKN) > 0 {
		group = protowire.AppendTag(group, fieldCKN, protowire.BytesType)
		group = protowire.AppendBytes(group, rec.CKN)
	}

	group = protowire.AppendTag(group, fieldCAK, protowire.BytesType)
	group = protowire.AppendBytes(group, cak)

	// The MACsec enum is the csindex plus one (0 is UNSPECIFIED). It was
	// only meaningful next to a CKN, so a group created here, which has
	// neither, sends no cipher suite.
	if len(rec.CKN) > 0 {
		group = protowire.AppendTag(group, fieldCipherSuite, protowire.VarintType)

		suite := uint64(1) // MACSEC_CIPHER_SUITE_GCM_AES_128 = csindex 0
		if rec.Cipher == 1 {
			suite = 2 // MACSEC_CIPHER_SUITE_GCM_AES_256 = csindex 1
		}

		group = protowire.AppendVarint(group, suite)
	}

	if !rec.CreatedAt.IsZero() {
		group = protowire.AppendTag(group, fieldCreatedAt, protowire.BytesType)
		group = protowire.AppendBytes(group, appendTimestamp(nil, rec.CreatedAt))
	}

	raw := make([]byte, 0, len(group)+len(sourceHostname)+8)
	if sourceHostname != "" {
		raw = appendString(raw, fieldSourceHostname, sourceHostname)
	}

	raw = protowire.AppendTag(raw, fieldGroup, protowire.BytesType)
	raw = protowire.AppendBytes(raw, group)

	text := Prefix + base64.RawURLEncoding.EncodeToString(raw)

	clear(group)
	clear(raw)

	return text, nil
}

// Decode parses a share code produced by Encode or by the MACsec build.
// Surrounding whitespace is ignored so pasted text survives a trailing
// newline. The returned group is checked as the store checks it: the
// name must derive a non-zero ID (meshgroup.ErrInvalidName,
// meshgroup.ErrReservedID) and the CAK must be 32 bytes
// (meshgroup.ErrCAKLength) and not all zero (meshgroup.ErrZeroCAK).
//
// SourceHostname is display text from an untrusted code: every character
// outside printable ASCII (control bytes, terminal escapes, non-ASCII)
// comes back as '?', so printing it cannot drive the terminal. Its
// length is checked after that, in characters, as the MACsec proto's
// max_len counts them.
func Decode(text string) (Payload, error) {
	text = strings.TrimSpace(text)
	if len(text) > maxCodeLen {
		return Payload{}, ErrCorrupt
	}

	body, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		if isVersionMarker(text) {
			return Payload{}, ErrUnsupportedVersion
		}

		return Payload{}, ErrNotGroupKey
	}

	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return Payload{}, ErrCorrupt
	}

	defer clear(raw)

	var (
		p   Payload
		cak []byte
	)

	err = walk(raw, func(num protowire.Number, typ protowire.Type, v []byte) bool {
		switch {
		case num == fieldSourceHostname && typ == protowire.BytesType:
			p.SourceHostname = SanitizeHostname(string(v))
		case num == fieldGroup && typ == protowire.BytesType:
			// A repeated message field merges, as proto.Unmarshal would.
			return decodeGroup(v, &p.Group, &cak)
		}

		return true
	})
	if err != nil {
		return Payload{}, err
	}

	defer clear(cak)

	if len(p.SourceHostname) > MaxHostnameLen {
		return Payload{}, ErrCorrupt
	}

	if _, idErr := p.Group.ID(); idErr != nil {
		return Payload{}, idErr //nolint:wrapcheck // meshgroup sentinels are already prefixed and checked with errors.Is
	}

	key, err := meshgroup.CAKFromBytes(cak)
	if err != nil {
		return Payload{}, err //nolint:wrapcheck // meshgroup sentinel, checked with errors.Is
	}

	if key.IsZero() {
		return Payload{}, meshgroup.ErrZeroCAK
	}

	p.Group.CAK = key
	p.Group.Enabled = true

	return p, nil
}

// decodeGroup reads a GroupKeyMaterial into rec, leaving the CAK bytes in
// cak for the caller to check and clear.
func decodeGroup(b []byte, rec *meshgroup.Record, cak *[]byte) bool {
	err := walk(b, func(num protowire.Number, typ protowire.Type, v []byte) bool {
		switch {
		case num == fieldName && typ == protowire.BytesType:
			rec.Name = string(v)
		case num == fieldCKN && typ == protowire.BytesType:
			rec.CKN = append([]byte(nil), v...)
		case num == fieldCAK && typ == protowire.BytesType:
			clear(*cak)

			*cak = append([]byte(nil), v...)
		case num == fieldCipherSuite && typ == protowire.VarintType:
			n, _ := protowire.ConsumeVarint(v) // walk already checked the varint

			rec.Cipher = 0
			if n == 2 { // MACSEC_CIPHER_SUITE_GCM_AES_256 = csindex 1
				rec.Cipher = 1
			}
		case num == fieldCreatedAt && typ == protowire.BytesType:
			t, ok := decodeTimestamp(v)
			if !ok {
				return false
			}

			rec.CreatedAt = t
		}

		return true
	})

	return err == nil
}

// walk calls fn for each field in b. For a bytes field v is its content;
// for a varint field v is the encoded varint. fn returns false to stop
// with ErrCorrupt.
func walk(b []byte, fn func(protowire.Number, protowire.Type, []byte) bool) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ErrCorrupt
		}

		b = b[n:]

		var v []byte

		switch typ {
		case protowire.BytesType:
			val, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return ErrCorrupt
			}

			v, n = val, m
		default:
			n = protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return ErrCorrupt
			}

			v = b[:n]
		}

		if !fn(num, typ, v) {
			return ErrCorrupt
		}

		b = b[n:]
	}

	return nil
}

func appendString(b []byte, num protowire.Number, s string) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)

	return protowire.AppendString(b, s)
}

// appendTimestamp encodes t as google.protobuf.Timestamp.
func appendTimestamp(b []byte, t time.Time) []byte {
	if s := t.Unix(); s != 0 {
		b = protowire.AppendTag(b, fieldSeconds, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(s)) //nolint:gosec // int64 is sent as its two's-complement varint, as proto does
	}

	if ns := t.Nanosecond(); ns != 0 {
		b = protowire.AppendTag(b, fieldNanos, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(ns)) //nolint:gosec // 0 <= ns < 1e9
	}

	return b
}

// decodeTimestamp reads a google.protobuf.Timestamp. Out-of-range nanos
// fail; the time is display only, so any seconds value is accepted.
func decodeTimestamp(b []byte) (time.Time, bool) {
	var secs, nanos int64

	err := walk(b, func(num protowire.Number, typ protowire.Type, v []byte) bool {
		if typ != protowire.VarintType {
			return true
		}

		n, _ := protowire.ConsumeVarint(v) // walk already checked the varint

		switch num {
		case fieldSeconds:
			secs = int64(n) //nolint:gosec // two's-complement int64, as proto encodes it
		case fieldNanos:
			nanos = int64(int32(n)) //nolint:gosec // proto int32 is sign-extended to 64 bits on the wire
		}

		return true
	})
	if err != nil || nanos < 0 || nanos >= int64(time.Second) {
		return time.Time{}, false
	}

	return time.Unix(secs, nanos).UTC(), true
}

// Fingerprint returns the first 8 lowercase hex characters of
// SHA-256("openmanet-gk-fp:" || cak). Equal fingerprints on two radios
// mean they hold the same key; it reveals nothing usable about the key.
func Fingerprint(cak meshgroup.CAK) string {
	raw := cak.Bytes()
	defer clear(raw)

	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(raw)

	return hex.EncodeToString(h.Sum(nil)[:fingerprintBytes])
}

// isVersionMarker reports whether text starts with OPENMANETGK<digits>:
// for some version other than the one Decode understands.
func isVersionMarker(text string) bool {
	rest, ok := strings.CutPrefix(text, prefixFamily)
	if !ok {
		return false
	}

	digits := 0
	for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
		digits++
	}

	return digits > 0 && digits < len(rest) && rest[digits] == ':'
}

// SanitizeHostname returns s with every character outside printable
// ASCII (0x20-0x7E) replaced by '?', one '?' per character (an invalid
// UTF-8 byte counts as one). Use it on a hostname before Encode, and
// Decode applies it to the hostname it returns.
func SanitizeHostname(s string) string {
	clean := true

	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			clean = false

			break
		}
	}

	if clean {
		return s
	}

	var b strings.Builder

	b.Grow(len(s))

	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			r = '?'
		}

		b.WriteRune(r)
	}

	return b.String()
}
