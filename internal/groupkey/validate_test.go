package groupkey_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"buf.build/go/protovalidate"
	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newValidator(t *testing.T) protovalidate.Validator {
	t.Helper()

	v, err := protovalidate.New()
	require.NoError(t, err)

	return v
}

func TestValidate_samplePayload(t *testing.T) {
	assert.NoError(t, newValidator(t).Validate(samplePayload(t)))
}

func TestValidate_cakLength(t *testing.T) {
	v := newValidator(t)

	for _, n := range []int{0, 16, 31, 33} {
		p := samplePayload(t)
		p.Group.Cak = randomBytes(t, n)
		assert.Error(t, v.Validate(p), "CAK of %d bytes must be rejected", n)
	}
}

func TestValidate_errorHidesKeyBytes(t *testing.T) {
	p := samplePayload(t)
	p.Group.Cak = randomBytes(t, 31)

	err := newValidator(t).Validate(p)
	require.Error(t, err)

	msg := err.Error()
	assert.NotContains(t, msg, hex.EncodeToString(p.GetGroup().GetCak()))
	assert.NotContains(t, msg, strings.ToUpper(hex.EncodeToString(p.GetGroup().GetCak())))
	assert.NotContains(t, msg, string(p.GetGroup().GetCak()))
}

func TestValidate_cknLength(t *testing.T) {
	v := newValidator(t)

	for _, n := range []int{0, 15, 17, 32} {
		p := samplePayload(t)
		p.Group.Ckn = randomBytes(t, n)
		assert.Error(t, v.Validate(p), "CKN of %d bytes must be rejected", n)
	}
}

func TestValidate_generateName(t *testing.T) {
	v := newValidator(t)

	tests := []struct {
		name  string
		valid bool
	}{
		{"", false},
		{"a", true},
		{strings.Repeat("n", 32), true},
		{strings.Repeat("n", 33), false},
		{"new\nline", false},
	}

	for _, tc := range tests {
		err := v.Validate(&groupkeyv1.GenerateGroupKeyRequest{Name: tc.name})
		if tc.valid {
			assert.NoError(t, err, "name %q", tc.name)
		} else {
			assert.Error(t, err, "name %q", tc.name)
		}
	}
}

func TestValidate_name(t *testing.T) {
	v := newValidator(t)

	tests := []struct {
		name  string
		valid bool
	}{
		{"", false},
		{"a", true},
		{strings.Repeat("n", 32), true},
		{strings.Repeat("n", 33), false},
		{"tab\there", false},
		{"café", false},
	}

	for _, tc := range tests {
		p := samplePayload(t)
		p.Group.Name = tc.name

		err := v.Validate(p)
		if tc.valid {
			assert.NoError(t, err, "name %q", tc.name)
		} else {
			assert.Error(t, err, "name %q", tc.name)
		}
	}
}

func TestValidate_cipherSuite(t *testing.T) {
	v := newValidator(t)

	p := samplePayload(t)
	p.Group.CipherSuite = groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_UNSPECIFIED
	assert.Error(t, v.Validate(p), "payload must name a suite")

	p.Group.CipherSuite = groupkeyv1.MacsecCipherSuite(99)
	assert.Error(t, v.Validate(p), "undefined suite")

	p.Group.CipherSuite = groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_256
	assert.NoError(t, v.Validate(p))

	req := &groupkeyv1.GenerateGroupKeyRequest{Name: "x"}
	assert.NoError(t, v.Validate(req), "generate may leave the suite to the node default")
}

func TestValidate_payloadRequiresGroup(t *testing.T) {
	assert.Error(t, newValidator(t).Validate(&groupkeyv1.GroupKeyPayload{SourceHostname: "a"}))
}
