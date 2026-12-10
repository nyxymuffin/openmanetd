package codec_test

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/codec"
	"github.com/openmanet/openmanetd/internal/comms/codec/codectest"
)

const frame48k = 960

func TestMain(m *testing.M) {
	codectest.RunFakeHelperIfRequested()
	os.Exit(m.Run())
}

func newPair(t *testing.T) (codec.AudioEncoder, codec.AudioDecoder) {
	t.Helper()

	path := codectest.HelperPath(t, codectest.ModeWorking)

	enc, err := codec.NewIMBEEncoder(path, "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = enc.Close() })

	dec, err := codec.NewIMBEDecoder(path, "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = dec.Close() })

	return enc, dec
}

func constantFrame(level int16) []int16 {
	pcm := make([]int16, frame48k)
	for i := range pcm {
		pcm[i] = level
	}

	return pcm
}

func TestIMBE_roundTripKeepsLevel(t *testing.T) {
	enc, dec := newPair(t)

	code := make([]byte, codec.IMBEFrameBytes)
	out := make([]int16, frame48k)

	// A few frames let the resampling filters settle.
	for range 4 {
		n, err := enc.EncodeS16(constantFrame(8000), code)
		require.NoError(t, err)
		require.Equal(t, codec.IMBEFrameBytes, n)

		n, err = dec.DecodeS16(code, out)
		require.NoError(t, err)
		require.Equal(t, frame48k, n)
	}

	for _, s := range out {
		assert.InDelta(t, 8000, s, 300)
	}
}

func TestIMBEDecoder_rejectsWrongSize(t *testing.T) {
	_, dec := newPair(t)

	_, err := dec.DecodeS16(make([]byte, 40), make([]int16, frame48k))
	require.ErrorIs(t, err, codec.ErrBadFrame)
}

func TestIMBEDecoder_concealment(t *testing.T) {
	enc, dec := newPair(t)
	out := make([]int16, frame48k)

	n, err := dec.DecodeS16(nil, out)
	require.NoError(t, err)
	assert.Equal(t, frame48k, n)
	assert.Equal(t, constantFrame(0), out, "nothing to repeat yet: silence")

	code := make([]byte, codec.IMBEFrameBytes)

	for range 4 {
		_, err = enc.EncodeS16(constantFrame(16000), code)
		require.NoError(t, err)
		_, err = dec.DecodeS16(code, out)
		require.NoError(t, err)
	}

	good := float64(out[frame48k-1])

	// Each lost frame in a row halves the repeated frame again.
	for lost := 1; lost <= 3; lost++ {
		_, err = dec.DecodeS16(nil, out)
		require.NoError(t, err)
		assert.InDelta(t, good/float64(int(1)<<lost), float64(out[frame48k-1]), 300, "lost frame %d", lost)
	}
}

func TestIMBE_shortBuffers(t *testing.T) {
	enc, dec := newPair(t)

	_, err := enc.EncodeS16(make([]int16, frame48k-1), make([]byte, codec.IMBEFrameBytes))
	require.ErrorIs(t, err, codec.ErrShortBuffer)

	_, err = enc.EncodeS16(make([]int16, frame48k), make([]byte, codec.IMBEFrameBytes-1))
	require.ErrorIs(t, err, codec.ErrShortBuffer)

	_, err = dec.DecodeS16(make([]byte, codec.IMBEFrameBytes), make([]int16, frame48k-1))
	require.ErrorIs(t, err, codec.ErrShortBuffer)
}

func TestIMBE_deadHelperFailsInsteadOfHanging(t *testing.T) {
	path := codectest.HelperPath(t, codectest.ModeExit)

	enc, err := codec.NewIMBEEncoder(path, "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = enc.Close() })

	_, err = enc.EncodeS16(constantFrame(0), make([]byte, codec.IMBEFrameBytes))
	require.Error(t, err)
}

func TestIMBE_missingHelper(t *testing.T) {
	_, err := codec.NewIMBEEncoder(filepath.Join(t.TempDir(), "nope"), "")
	require.Error(t, err)

	_, err = codec.NewIMBEDecoder(filepath.Join(t.TempDir(), "nope"), "")
	require.Error(t, err)
}

func TestIMBE_closeTwice(t *testing.T) {
	enc, dec := newPair(t)

	require.NoError(t, enc.Close())
	require.NoError(t, enc.Close())
	require.NoError(t, dec.Close())
	require.NoError(t, dec.Close())
}

func sine(rate, freq float64, n int, amp float64) []int16 {
	s := make([]int16, n)
	for i := range s {
		s[i] = int16(amp * math.Sin(2*math.Pi*freq*float64(i)/rate))
	}

	return s
}

// peak ignores the first frame, while the filter history is still filling.
func peak(s []int16, skip int) float64 {
	var p float64
	for _, v := range s[skip:] {
		p = math.Max(p, math.Abs(float64(v)))
	}

	return p
}

func TestResample_passesSpeechBand(t *testing.T) {
	const amp = 10000

	down := codec.Decimate48kTo8k(sine(48000, 1000, frame48k*10, amp))
	assert.InDelta(t, amp, peak(down, 160), amp*0.05)

	up := codec.Interpolate8kTo48k(sine(8000, 1000, 160*10, amp))
	assert.InDelta(t, amp, peak(up, frame48k), amp*0.05)
}

func TestResample_rejectsAboveNyquist(t *testing.T) {
	const amp = 10000

	// 6 kHz would alias to 2 kHz at 8 kHz if it got through the filter.
	down := codec.Decimate48kTo8k(sine(48000, 6000, frame48k*10, amp))
	assert.Less(t, peak(down, 160), amp*0.03, "at least ~30 dB of attenuation")
}

// TestIMBEEncoder_PassesExternalVocoder verifies a configured external
// library reaches the helper's command line, and that none is passed by
// default.
func TestIMBEEncoder_PassesExternalVocoder(t *testing.T) {
	path := codectest.HelperPath(t, codectest.ModeWorking)
	pcm := make([]int16, 960)
	out := make([]byte, codec.IMBEFrameBytes)

	for _, tc := range []struct {
		name, lib string
		want      byte
	}{
		{name: "external", lib: "/opt/vocoder/libambe.so", want: codectest.ExternalMarker},
		{name: "built-in", lib: "", want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := codec.NewIMBEEncoder(path, tc.lib)
			require.NoError(t, err)
			t.Cleanup(func() { _ = enc.Close() })

			n, err := enc.EncodeS16(pcm, out)
			require.NoError(t, err)
			require.Equal(t, codec.IMBEFrameBytes, n)
			assert.Equal(t, tc.want, out[codec.IMBEFrameBytes-1])
		})
	}
}
