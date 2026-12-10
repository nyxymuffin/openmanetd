package p25crypt_test

import (
	"bufio"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
)

type vector struct {
	mi            p25crypt.MI
	frame         int
	plain, cipher []byte
}

// loadVectors reads testdata/fnecore_aes256.txt, produced by DVMProject's
// fnecore P25Crypto, so these tests pin interop with real P25 software.
func loadVectors(t *testing.T) (key []byte, mis []p25crypt.MI, vecs []vector) {
	t.Helper()

	f, err := os.Open("testdata/fnecore_aes256.txt")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })

	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)

		return b
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())

		switch {
		case len(fields) == 0 || fields[0] == "#":
		case fields[0] == "key":
			key = unhex(fields[1])
		case fields[0] == "mi":
			var mi p25crypt.MI
			copy(mi[:], unhex(fields[1]))
			mis = append(mis, mi)
		default:
			require.Len(t, fields, 4)
			frame, err := strconv.Atoi(fields[1])
			require.NoError(t, err)

			vecs = append(vecs, vector{
				mi: mis[len(mis)-1], frame: frame,
				plain: unhex(fields[2]), cipher: unhex(fields[3]),
			})
		}
	}

	require.NoError(t, sc.Err())
	require.Len(t, key, p25crypt.KeyLen)
	require.Len(t, vecs, 2*p25crypt.FramesPerSuperframe)

	return key, mis, vecs
}

func TestXORFrame_matchesFnecore(t *testing.T) {
	key, _, vecs := loadVectors(t)

	enc, err := p25crypt.New(key)
	require.NoError(t, err)

	dec, err := p25crypt.New(key)
	require.NoError(t, err)

	for _, v := range vecs {
		cw := append([]byte(nil), v.plain...)
		require.NoError(t, enc.XORFrame(v.mi, v.frame, cw))
		assert.Equal(t, v.cipher, cw, "encrypt mi %x frame %d", v.mi, v.frame)

		require.NoError(t, dec.XORFrame(v.mi, v.frame, cw))
		assert.Equal(t, v.plain, cw, "decrypt mi %x frame %d", v.mi, v.frame)
	}
}

// TestXORFrame_lateEntry verifies a receiver joining mid-call decrypts a
// frame from its MI and index alone, with no earlier frames.
func TestXORFrame_lateEntry(t *testing.T) {
	key, _, vecs := loadVectors(t)
	v := vecs[len(vecs)-1]

	c, err := p25crypt.New(key)
	require.NoError(t, err)

	cw := append([]byte(nil), v.cipher...)
	require.NoError(t, c.XORFrame(v.mi, v.frame, cw))
	assert.Equal(t, v.plain, cw)
}

func TestNextMI_matchesFnecore(t *testing.T) {
	_, mis, _ := loadVectors(t)
	require.Len(t, mis, 2)

	assert.Equal(t, mis[1], p25crypt.NextMI(mis[0]))
}

func TestNew_rejectsWrongKeyLength(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		_, err := p25crypt.New(make([]byte, n))
		assert.ErrorIs(t, err, p25crypt.ErrKeyLength, "length %d", n)
	}
}

func TestXORFrame_rejectsBadFrames(t *testing.T) {
	c, err := p25crypt.New(make([]byte, p25crypt.KeyLen))
	require.NoError(t, err)

	mi := p25crypt.MI{1}
	assert.ErrorIs(t, c.XORFrame(mi, 0, make([]byte, 10)), p25crypt.ErrFrame)
	assert.ErrorIs(t, c.XORFrame(mi, -1, make([]byte, p25crypt.FrameLen)), p25crypt.ErrFrame)
	assert.ErrorIs(t, c.XORFrame(mi, p25crypt.FramesPerSuperframe, make([]byte, p25crypt.FrameLen)), p25crypt.ErrFrame)
}

func TestNewMI_isRandomAndNonZero(t *testing.T) {
	a, err := p25crypt.NewMI()
	require.NoError(t, err)

	b, err := p25crypt.NewMI()
	require.NoError(t, err)

	assert.NotEqual(t, p25crypt.MI{}, a)
	assert.NotEqual(t, a, b)
	assert.Zero(t, a[8], "ninth MI byte is always zero")
}

func BenchmarkXORFrame(b *testing.B) {
	c, err := p25crypt.New(make([]byte, p25crypt.KeyLen))
	require.NoError(b, err)

	mi := p25crypt.MI{1, 2, 3}
	cw := make([]byte, p25crypt.FrameLen)

	for i := 0; b.Loop(); i++ {
		// A new superframe every 18 frames, as in a real call.
		if i%p25crypt.FramesPerSuperframe == 0 {
			mi = p25crypt.NextMI(mi)
		}

		_ = c.XORFrame(mi, i%p25crypt.FramesPerSuperframe, cw)
	}
}
