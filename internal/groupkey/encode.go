// Package groupkey encodes and decodes the "share group key" QR payload:
// a GroupKeyPayload serialized as binary protobuf, base64url-encoded
// without padding and prefixed with the format version marker
// "OPENMANETGK2:". It also renders the text as an SVG QR code and
// computes the short key fingerprint operators compare between radios.
//
// The payload carries a MACsec CAK. Nothing in this package logs, and no
// error it returns contains payload text or key bytes.
//
// The package has no UCI or handler dependencies so the CLI and tests
// can use it directly.
package groupkey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	"github.com/openmanet/openmanetd/internal/meshjoin"
	"google.golang.org/protobuf/proto"
)

const (
	// Prefix is the version marker every payload text starts with.
	Prefix = "OPENMANETGK2:"

	// prefixFamily is shared by every version of the marker. It is not
	// "OPENMANET" followed by digits, so mesh-join decoders reject group
	// codes as foreign rather than as a newer mesh code.
	prefixFamily = "OPENMANETGK"

	// fingerprintDomain separates fingerprint hashes from any other use
	// of SHA-256 over the CAK.
	fingerprintDomain = "openmanet-gk-fp:"

	// fingerprintBytes is how much of the digest the fingerprint shows:
	// 4 bytes, 8 hex characters.
	fingerprintBytes = 4

	svgLabel = "Group key QR code"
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

	// ErrEmptyKey is returned by Fingerprint for an empty CAK.
	ErrEmptyKey = errors.New("groupkey: empty key")
)

// Encode serializes p and returns the QR text.
func Encode(p *groupkeyv1.GroupKeyPayload) (string, error) {
	if p == nil {
		return "", errors.New("groupkey: nil payload")
	}

	raw, err := proto.Marshal(p)
	if err != nil {
		// proto.Marshal errors name fields, never values.
		return "", fmt.Errorf("marshal payload: %w", err)
	}

	return Prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// Decode parses QR text produced by Encode. Surrounding whitespace is
// ignored so pasted text survives a trailing newline. It does not
// validate field values; callers run protovalidate.
func Decode(text string) (*groupkeyv1.GroupKeyPayload, error) {
	text = strings.TrimSpace(text)

	body, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		if isVersionMarker(text) {
			return nil, ErrUnsupportedVersion
		}

		return nil, ErrNotGroupKey
	}

	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, ErrCorrupt
	}

	p := &groupkeyv1.GroupKeyPayload{}
	if err := proto.Unmarshal(raw, p); err != nil {
		return nil, ErrCorrupt
	}

	return p, nil
}

// RenderSVG renders QR text as an SVG document, using the mesh-join
// renderer with a group key label.
func RenderSVG(text string) (string, error) {
	svg, err := meshjoin.RenderSVGWithLabel(text, svgLabel)
	if err != nil {
		return "", fmt.Errorf("render group key qr: %w", err)
	}

	return svg, nil
}

// Fingerprint returns the first 8 lowercase hex characters of
// SHA-256("openmanet-gk-fp:" || cak). Equal fingerprints on two radios
// mean they hold the same key; it reveals nothing usable about the key.
func Fingerprint(cak []byte) (string, error) {
	if len(cak) == 0 {
		return "", ErrEmptyKey
	}

	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(cak)

	return hex.EncodeToString(h.Sum(nil)[:fingerprintBytes]), nil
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
