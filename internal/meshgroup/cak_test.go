package meshgroup_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

// TestCAK_jsonRedacts checks that JSON, which structured loggers use for
// Interface/Any fields, never carries the key, alone or in a Record.
func TestCAK_jsonRedacts(t *testing.T) {
	k := seqCAK(t)
	raw := k.Bytes()

	data, err := json.Marshal(k)
	require.NoError(t, err)
	assert.JSONEq(t, `"meshgroup.CAK(redacted)"`, string(data))

	data, err = json.Marshal(meshgroup.Record{Name: "Blue", CAK: k})
	require.NoError(t, err)

	for _, leak := range []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		string(raw),
		"64,65,66",
	} {
		assert.NotContains(t, string(data), leak)
	}

	assert.Contains(t, string(data), `"cak":"meshgroup.CAK(redacted)"`)

	var back meshgroup.CAK
	assert.Error(t, json.Unmarshal([]byte(`"meshgroup.CAK(redacted)"`), &back), "the placeholder is not a key")
}
