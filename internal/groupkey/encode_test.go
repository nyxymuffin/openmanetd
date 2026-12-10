package groupkey_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Codes produced by the MACsec build (feat/macsec-group-keys,
// groupkey.Encode over group_key.v1.GroupKeyPayload). CAK is 00 01 .. 1f.
const (
	// macsecFullCode: hostname "node-7", group "Blue", CKN a0 .. af,
	// GCM-AES-256, created 2026-12-05T01:02:03.0000004Z.
	macsecFullCode = "OPENMANETGK2:CgZub2RlLTcSRwoEQmx1ZRoQoKGio6SlpqeoqaqrrK2uryIgAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8oAjIJCIvFzdgGEJAD"
	// macsecMinimalCode: group "CT" with only a CAK.
	macsecMinimalCode = "OPENMANETGK2:EiYKAkNUIiAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHw"
)

func seqCAK(t *testing.T) meshgroup.CAK {
	t.Helper()

	b := make([]byte, meshgroup.CAKLen)
	for i := range b {
		b[i] = byte(i)
	}

	k, err := meshgroup.CAKFromBytes(b)
	require.NoError(t, err)

	return k
}

func sampleRecord(t *testing.T) meshgroup.Record {
	t.Helper()

	rec, err := meshgroup.NewRecord("Team Blue", rand.Reader, time.Date(2026, 12, 9, 10, 11, 12, 13, time.UTC))
	require.NoError(t, err)

	return rec
}

func TestDecode_macsecCodes(t *testing.T) {
	p, err := groupkey.Decode(macsecFullCode)
	require.NoError(t, err)

	ckn := make([]byte, 16)
	for i := range ckn {
		ckn[i] = byte(0xa0 + i)
	}

	assert.Equal(t, "node-7", p.SourceHostname)
	assert.Equal(t, "Blue", p.Group.Name)
	assert.True(t, p.Group.CAK.Equal(seqCAK(t)))
	assert.Equal(t, ckn, p.Group.CKN)
	assert.Equal(t, 1, p.Group.Cipher, "GCM-AES-256 is csindex 1")
	assert.True(t, p.Group.Enabled)
	assert.Equal(t, time.Date(2026, 12, 5, 1, 2, 3, 400, time.UTC), p.Group.CreatedAt)

	p, err = groupkey.Decode(macsecMinimalCode)
	require.NoError(t, err)
	assert.Empty(t, p.SourceHostname)
	assert.Equal(t, "CT", p.Group.Name)
	assert.True(t, p.Group.CAK.Equal(seqCAK(t)))
	assert.True(t, p.Group.CreatedAt.IsZero())
}

// TestEncode_macsecLayout checks Encode writes byte for byte what the
// MACsec build's proto.Marshal wrote for the same payload.
func TestEncode_macsecLayout(t *testing.T) {
	ckn := make([]byte, 16)
	for i := range ckn {
		ckn[i] = byte(0xa0 + i)
	}

	full := meshgroup.Record{
		Name: "Blue", CAK: seqCAK(t), CKN: ckn, Cipher: 1,
		CreatedAt: time.Date(2026, 12, 5, 1, 2, 3, 400, time.UTC),
	}

	got, err := groupkey.Encode("node-7", full)
	require.NoError(t, err)
	assert.Equal(t, macsecFullCode, got)

	got, err = groupkey.Encode("", meshgroup.Record{Name: "CT", CAK: seqCAK(t)})
	require.NoError(t, err)
	assert.Equal(t, macsecMinimalCode, got)
}

func TestEncode_roundTrip(t *testing.T) {
	rec := sampleRecord(t)

	text, err := groupkey.Encode("alpha", rec)
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(text, groupkey.Prefix))
	assert.NotContains(t, text, "=", "base64url without padding")
	assert.NotContains(t, text, "+")
	assert.NotContains(t, text, "/")

	p, err := groupkey.Decode("  " + text + "\n")
	require.NoError(t, err)
	assert.Equal(t, "alpha", p.SourceHostname)
	assert.Equal(t, rec, p.Group)
}

func TestEncode_worstCaseFitsQR(t *testing.T) {
	rec := sampleRecord(t)
	rec.Name = strings.Repeat("n", meshgroup.MaxNameLen)
	rec.CKN = bytes.Repeat([]byte{1}, 16)

	text, err := groupkey.Encode(strings.Repeat("h", groupkey.MaxHostnameLen), rec)
	require.NoError(t, err)
	assert.Less(t, len(text), 250)

	_, err = groupkey.Decode(text)
	assert.NoError(t, err)
}

func TestEncode_refuses(t *testing.T) {
	rec := sampleRecord(t)

	_, err := groupkey.Encode(strings.Repeat("h", 64), rec)
	require.ErrorIs(t, err, groupkey.ErrInvalidHostname)

	bad := rec
	bad.Name = "g56392"
	_, err = groupkey.Encode("", bad)
	require.ErrorIs(t, err, meshgroup.ErrReservedID)

	bad = rec
	bad.CAK = meshgroup.CAK{}
	_, err = groupkey.Encode("", bad)
	assert.ErrorIs(t, err, meshgroup.ErrZeroCAK)

	_, err = groupkey.Encode("bad\x1b[2Jhost", rec)
	assert.ErrorIs(t, err, groupkey.ErrInvalidHostname, "control characters")

	_, err = groupkey.Encode("höst", rec)
	assert.ErrorIs(t, err, groupkey.ErrInvalidHostname, "non-ASCII")
}

// encodeRaw wraps a hand-built protobuf body as a share code.
func encodeRaw(raw []byte) string {
	return groupkey.Prefix + base64.RawURLEncoding.EncodeToString(raw)
}

// material builds a GroupKeyPayload with one group of name and cak.
func material(name string, cak []byte) []byte {
	g := append([]byte{0x0a, byte(len(name))}, name...)
	g = append(g, 0x22, byte(len(cak)))
	g = append(g, cak...)

	return append([]byte{0x12, byte(len(g))}, g...)
}

func TestDecode_errors(t *testing.T) {
	secret := bytes.Repeat([]byte{0x7e}, 31)
	key := bytes.Repeat([]byte{0x7e}, 32)

	tests := map[string]struct {
		text string
		want error
	}{
		"empty":            {text: "", want: groupkey.ErrNotGroupKey},
		"mesh join code":   {text: "OPENMANET1:abc", want: groupkey.ErrNotGroupKey},
		"newer version":    {text: "OPENMANETGK3:abc", want: groupkey.ErrUnsupportedVersion},
		"older version":    {text: "OPENMANETGK1:abc", want: groupkey.ErrUnsupportedVersion},
		"bad base64":       {text: groupkey.Prefix + "!!!", want: groupkey.ErrCorrupt},
		"bad protobuf":     {text: encodeRaw([]byte{0x12, 0x40, 0x01}), want: groupkey.ErrCorrupt},
		"too long":         {text: groupkey.Prefix + strings.Repeat("A", 2000), want: groupkey.ErrCorrupt},
		"no group":         {text: encodeRaw([]byte{0x0a, 0x01, 'h'}), want: meshgroup.ErrInvalidName},
		"short key":        {text: encodeRaw(material("Blue", secret)), want: meshgroup.ErrCAKLength},
		"reserved id":      {text: encodeRaw(material("g56392", key)), want: meshgroup.ErrReservedID},
		"zero key":         {text: encodeRaw(material("Blue", make([]byte, 32))), want: meshgroup.ErrZeroCAK},
		"merged group":     {text: encodeRaw(append(material("Blue", key), 0x12, 0x04, 0x32, 0x02, 0x10, 0x7f)), want: nil},
		"nanos too large":  {text: encodeRaw([]byte{0x12, 0x0b, 0x0a, 0x01, 'B', 0x32, 0x06, 0x10, 0x80, 0x94, 0xeb, 0xdc, 0x03}), want: groupkey.ErrCorrupt},
		"long source host": {text: encodeRaw(append(append([]byte{0x0a, 64}, bytes.Repeat([]byte{'h'}, 64)...), material("Blue", key)...)), want: groupkey.ErrCorrupt},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := groupkey.Decode(tc.text)
			if tc.want == nil {
				// A second group message merges; nanos 127 is valid.
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, err.Error(), hex.EncodeToString(secret))
			assert.NotContains(t, err.Error(), string(secret))
		})
	}
}

func TestFingerprint(t *testing.T) {
	// SHA-256("openmanet-gk-fp:" || 00 01 .. 1f), first 4 bytes: the
	// MACsec build's fingerprint for the same key.
	assert.Equal(t, "09c09fb6", groupkey.Fingerprint(seqCAK(t)))

	other := sampleRecord(t)
	assert.NotEqual(t, "09c09fb6", groupkey.Fingerprint(other.CAK))
	assert.Len(t, groupkey.Fingerprint(other.CAK), 8)
}

func TestDecode_sanitizesSourceHostname(t *testing.T) {
	key := bytes.Repeat([]byte{0x7e}, 32)

	tests := map[string]struct {
		host []byte
		want string
	}{
		"terminal escape": {host: []byte("evil\x1b[2K\rFingerprint: 00000000"), want: "evil?[2K?Fingerprint: 00000000"},
		"bell and nul":    {host: []byte("a\x07b\x00c"), want: "a?b?c"},
		"invalid utf-8":   {host: []byte{'a', 0xff, 'b'}, want: "a?b"},
		// 63 two-byte characters: 126 bytes, but within the MACsec
		// proto's max_len of 63 characters, so it must decode.
		"63 non-ascii": {host: bytes.Repeat([]byte("é"), 63), want: strings.Repeat("?", 63)},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			raw := append([]byte{0x0a, byte(len(tc.host))}, tc.host...)
			raw = append(raw, material("Blue", key)...)

			p, err := groupkey.Decode(encodeRaw(raw))
			require.NoError(t, err)
			assert.Equal(t, tc.want, p.SourceHostname)
		})
	}
}

func TestSanitizeHostname(t *testing.T) {
	tests := map[string]string{
		"node-1.local":        "node-1.local",
		"":                    "",
		"tab\there":           "tab?here",
		"del\x7f":             "del?",
		"über☃":               "?ber?",
		"esc\x1b]0;title\x07": "esc?]0;title?",
	}

	for in, want := range tests {
		assert.Equal(t, want, groupkey.SanitizeHostname(in), "%q", in)
	}
}
