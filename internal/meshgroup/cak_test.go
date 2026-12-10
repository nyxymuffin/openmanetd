package meshgroup_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seqCAK is 40 41 ... 5f: a recognizable pattern, so a leak shows up as
// its hex or decimal bytes in the output.
func seqCAK(t *testing.T) meshgroup.CAK {
	t.Helper()

	b := make([]byte, meshgroup.CAKLen)
	for i := range b {
		b[i] = byte(i + 0x40)
	}

	k, err := meshgroup.CAKFromBytes(b)
	require.NoError(t, err)

	return k
}

func TestCAK_formatRedacts(t *testing.T) {
	k := seqCAK(t)
	raw := k.Bytes()

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%d", "%q"} {
		out := fmt.Sprintf(verb, k)
		assert.Equal(t, "meshgroup.CAK(redacted)", out, verb)

		rec := meshgroup.Record{Name: "Blue", CAK: k}
		out = fmt.Sprintf(verb, rec)
		assert.NotContains(t, out, hex.EncodeToString(raw), "record %s", verb)
		assert.NotContains(t, out, "64 65 66", "record %s", verb)
		assert.NotContains(t, out, string(raw), "record %s", verb)
	}

	assert.Equal(t, "meshgroup.CAK(redacted)", k.String())
	assert.Equal(t, "meshgroup.CAK(redacted)", k.GoString())
}

func TestCAK_bytesIsACopy(t *testing.T) {
	k := seqCAK(t)
	b := k.Bytes()
	b[0] ^= 0xff

	assert.True(t, k.Equal(seqCAK(t)), "changing the copy must not change the key")
}

func TestCAKFromBytes_length(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		_, err := meshgroup.CAKFromBytes(make([]byte, n))
		assert.ErrorIs(t, err, meshgroup.ErrCAKLength, "%d bytes", n)
	}
}

func TestNewCAK(t *testing.T) {
	src := bytes.Repeat([]byte{0xa5}, meshgroup.CAKLen)
	k, err := meshgroup.NewCAK(bytes.NewReader(src))
	require.NoError(t, err)
	assert.Equal(t, src, k.Bytes())
	assert.False(t, k.IsZero())

	_, err = meshgroup.NewCAK(bytes.NewReader(src[:10]))
	assert.Error(t, err, "a short read is an error")

	g, err := meshgroup.GenerateCAK()
	require.NoError(t, err)
	assert.False(t, g.IsZero())
	assert.True(t, meshgroup.CAK{}.IsZero())
}

func TestCAK_json(t *testing.T) {
	k := seqCAK(t)

	data, err := json.Marshal(k)
	require.NoError(t, err)

	// The MACsec build stored the CAK as []byte, which encoding/json
	// writes as a standard base64 string.
	want, err := json.Marshal(k.Bytes())
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(data))

	var got meshgroup.CAK
	require.NoError(t, json.Unmarshal(data, &got))
	assert.True(t, got.Equal(k))

	require.NoError(t, json.Unmarshal([]byte("null"), &got))
	assert.True(t, got.IsZero())
}

func TestCAK_jsonErrorsHideInput(t *testing.T) {
	tests := map[string]string{
		"not a string": `12345`,
		"bad base64":   `"c2VjcmV0!!"`,
		"short key":    `"c2VjcmV0"`,
	}

	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			var k meshgroup.CAK

			err := json.Unmarshal([]byte(in), &k)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "c2VjcmV0")
			assert.NotContains(t, err.Error(), "12345")

			if name == "short key" {
				assert.True(t, errors.Is(err, meshgroup.ErrCAKLength))
			}
		})
	}
}
