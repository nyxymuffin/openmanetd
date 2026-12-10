package ekc_test

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/ekc"
)

// testdata/kfdtool.ekc was written by KFDtool's container writer (MIT) with
// password "correct horse battery": an AES-256 TEK 0x1234, an AES-256 auto
// key 0x0050 (traffic SLN), a DES TEK and an AES-256 auto KEK (SLN 61500).
const vectorPassword = "correct horse battery"

func readVector(t *testing.T) []byte {
	t.Helper()

	b, err := os.ReadFile("testdata/kfdtool.ekc")
	require.NoError(t, err)

	return b
}

func TestRead_kfdtoolVector(t *testing.T) {
	c, err := ekc.Read(bytes.NewReader(readVector(t)), vectorPassword)
	require.NoError(t, err)

	require.Len(t, c.Keys, 2)
	assert.Equal(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", hex.EncodeToString(c.Keys[0x1234]))
	assert.Equal(t, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100", hex.EncodeToString(c.Keys[0x0050]))
	assert.Equal(t, 2, c.Skipped, "the DES key and the KEK")
}

func TestRead_wrongPassword(t *testing.T) {
	_, err := ekc.Read(bytes.NewReader(readVector(t)), "nope")
	assert.ErrorIs(t, err, ekc.ErrPassword)
}

func TestRead_badFiles(t *testing.T) {
	gz := func(xml string, claimed int) []byte {
		var buf bytes.Buffer

		buf.Write(binary.LittleEndian.AppendUint32(nil, uint32(claimed))) //nolint:gosec // test sizes are small

		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(xml))
		_ = zw.Close()

		return buf.Bytes()
	}

	const outer = `<OuterContainer version="1.0"><KeyDerivation><DerivationAlgorithm>PBKDF2</DerivationAlgorithm><HashAlgorithm>MD5</HashAlgorithm></KeyDerivation></OuterContainer>`

	vector := readVector(t)

	for name, b := range map[string][]byte{
		"empty":         nil,
		"not gzip":      append([]byte{4, 0, 0, 0}, "abcd"...),
		"size mismatch": gz("<x/>", 99),
		"not xml":       gz("hello", 5),
		"bad hash":      gz(outer, len(outer)),
		"truncated":     vector[:len(vector)/2],
	} {
		_, err := ekc.Read(bytes.NewReader(b), vectorPassword)
		assert.ErrorIs(t, err, ekc.ErrFormat, name)
	}
}
