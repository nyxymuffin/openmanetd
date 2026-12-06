package groupkey_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/meshjoin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// randomBytes returns n bytes from crypto/rand. Tests never use fixed
// key bytes.
func randomBytes(t *testing.T, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)

	return b
}

// samplePayload builds a valid payload with fresh random key material.
func samplePayload(t *testing.T) *groupkeyv1.GroupKeyPayload {
	t.Helper()

	return &groupkeyv1.GroupKeyPayload{
		SourceHostname: "alpha",
		Group: &groupkeyv1.GroupKeyMaterial{
			Name:        "Team Blue",
			Ckn:         randomBytes(t, 16),
			Cak:         randomBytes(t, 32),
			CipherSuite: groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_128,
			CreatedAt:   timestamppb.Now(),
		},
	}
}

// worstCasePayload fills every string to its proto maximum, the largest
// thing ExportGroupKey can ever emit.
func worstCasePayload(t *testing.T) *groupkeyv1.GroupKeyPayload {
	t.Helper()

	p := samplePayload(t)
	p.SourceHostname = strings.Repeat("h", 63)
	p.Group.Name = strings.Repeat("n", 32)

	return p
}

func TestEncode_prefixAndRoundTrip(t *testing.T) {
	p := samplePayload(t)

	text, err := groupkey.Encode(p)
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(text, groupkey.Prefix), "text must start with the version marker")
	assert.NotContains(t, text, "=", "base64url without padding")
	assert.NotContains(t, text, "+")
	assert.NotContains(t, text, "/")

	got, err := groupkey.Decode(text)
	require.NoError(t, err)
	assert.True(t, proto.Equal(p, got), "decode must reproduce the payload")
}

func TestEncode_nilPayload(t *testing.T) {
	_, err := groupkey.Encode(nil)
	assert.Error(t, err)
}

func TestDecode_errors(t *testing.T) {
	tests := []struct {
		name string
		text string
		want error
	}{
		{name: "wifi string", text: "WIFI:S:foo;P:bar;;", want: groupkey.ErrNotGroupKey},
		{name: "empty", text: "", want: groupkey.ErrNotGroupKey},
		{name: "mesh join code", text: "OPENMANET1:AAAA", want: groupkey.ErrNotGroupKey},
		{name: "newer version", text: "OPENMANETGK3:AAAA", want: groupkey.ErrUnsupportedVersion},
		{name: "numbered-group code", text: "OPENMANETGK1:AAAA", want: groupkey.ErrUnsupportedVersion},
		{name: "family without version", text: "OPENMANETGKX:AAAA", want: groupkey.ErrNotGroupKey},
		{name: "family without colon", text: "OPENMANETGK2", want: groupkey.ErrNotGroupKey},
		{name: "bad base64", text: "OPENMANETGK2:%%%not-base64%%%", want: groupkey.ErrCorrupt},
		{name: "bad protobuf", text: "OPENMANETGK2:_____w", want: groupkey.ErrCorrupt},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := groupkey.Decode(tc.text)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestDecode_meshJoinRejectsGroupCode(t *testing.T) {
	text, err := groupkey.Encode(samplePayload(t))
	require.NoError(t, err)

	_, err = meshjoin.Decode(text)
	assert.ErrorIs(t, err, meshjoin.ErrNotMeshJoin, "a group code must not read as a newer mesh code")
}

func TestDecode_trimsWhitespace(t *testing.T) {
	text, err := groupkey.Encode(samplePayload(t))
	require.NoError(t, err)

	got, err := groupkey.Decode("  " + text + "\n")
	require.NoError(t, err)
	assert.Equal(t, "Team Blue", got.GetGroup().GetName())
}

func TestDecode_corruptErrorHidesPayload(t *testing.T) {
	p := samplePayload(t)
	raw, err := proto.Marshal(p)
	require.NoError(t, err)

	// Truncate inside the CAK so the protobuf body is invalid.
	body := base64.RawURLEncoding.EncodeToString(raw[:len(raw)-20])

	_, err = groupkey.Decode(groupkey.Prefix + body)
	require.ErrorIs(t, err, groupkey.ErrCorrupt)

	msg := err.Error()
	assert.NotContains(t, msg, body)
	assert.NotContains(t, msg, hex.EncodeToString(p.GetGroup().GetCak()[:8]))
	assert.NotContains(t, msg, string(p.GetGroup().GetCak()[:8]))
}

func TestEncode_worstCaseFitsQRVersion15M(t *testing.T) {
	text, err := groupkey.Encode(worstCasePayload(t))
	require.NoError(t, err)

	// 415 bytes is the byte-mode capacity of a version 15 QR code at
	// error-correction level M, the same budget the mesh-join code uses.
	assert.LessOrEqual(t, len(text), 415, "worst-case text must fit QR v15-M")
}

func TestRenderSVG_labelsGroupKey(t *testing.T) {
	svg, err := groupkey.RenderSVG(groupkey.Prefix + "AAAA")
	require.NoError(t, err)

	assert.Contains(t, svg, `aria-label="Group key QR code"`)
	assert.Contains(t, svg, `fill="currentColor"`)
}

func TestRenderSVG_emptyText(t *testing.T) {
	_, err := groupkey.RenderSVG("")
	assert.Error(t, err)
}

func TestFingerprint(t *testing.T) {
	a := randomBytes(t, 32)
	b := randomBytes(t, 32)

	fa1, err := groupkey.Fingerprint(a)
	require.NoError(t, err)

	fa2, err := groupkey.Fingerprint(a)
	require.NoError(t, err)

	fb, err := groupkey.Fingerprint(b)
	require.NoError(t, err)

	assert.Equal(t, fa1, fa2, "one key always gives one fingerprint")
	assert.NotEqual(t, fa1, fb, "different keys give different fingerprints")
	assert.Len(t, fa1, 8)
	assert.Equal(t, strings.ToLower(fa1), fa1)
	assert.NotContains(t, hex.EncodeToString(a), fa1, "fingerprint is not a slice of the key")
}

func TestFingerprint_emptyKey(t *testing.T) {
	_, err := groupkey.Fingerprint(nil)
	assert.ErrorIs(t, err, groupkey.ErrEmptyKey)
}
