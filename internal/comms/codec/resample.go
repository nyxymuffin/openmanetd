package codec

import "math"

// The pipeline runs at 48 kHz and IMBE at 8 kHz: an exact factor of 6, so
// one 20 ms frame is 960 samples on one side and 160 on the other.
const (
	resampleFactor = 6
	firTaps        = 72 // 12 taps per polyphase branch
	firPhaseTaps   = firTaps / resampleFactor
	firCutoffHz    = 3600.0 // below the 4 kHz Nyquist limit of 8 kHz audio
	firRateHz      = 48000.0
	q15            = 15
)

// lowPassQ15 returns a Hamming-windowed sinc low-pass filter in Q15 whose
// taps sum to 1.0. Integer taps keep the per-sample work off the soft-float
// path on mipsle targets.
func lowPassQ15() [firTaps]int32 {
	var (
		taps [firTaps]float64
		sum  float64
	)

	center := float64(firTaps-1) / 2
	fc := firCutoffHz / firRateHz

	for i := range taps {
		x := float64(i) - center
		sinc := 2 * fc

		if x != 0 {
			sinc = math.Sin(2*math.Pi*fc*x) / (math.Pi * x)
		}

		window := 0.54 - 0.46*math.Cos(2*math.Pi*float64(i)/float64(firTaps-1))
		taps[i] = sinc * window
		sum += taps[i]
	}

	var out [firTaps]int32
	for i, v := range taps {
		out[i] = int32(math.Round(v / sum * (1 << q15)))
	}

	return out
}

func saturate16(v int64) int16 {
	switch {
	case v > math.MaxInt16:
		return math.MaxInt16
	case v < math.MinInt16:
		return math.MinInt16
	default:
		return int16(v)
	}
}

// decimator converts 48 kHz frames to 8 kHz, keeping filter history across
// frames. Not safe for concurrent use.
type decimator struct {
	taps [firTaps]int32
	buf  [firTaps - 1 + frameSamples48k]int16
}

func newDecimator() *decimator {
	return &decimator{taps: lowPassQ15()}
}

// process filters in (frameSamples48k samples) into out (frameSamples8k).
func (d *decimator) process(in, out []int16) {
	copy(d.buf[firTaps-1:], in[:frameSamples48k])

	for k := range frameSamples8k {
		newest := firTaps - 1 + resampleFactor*k + resampleFactor - 1

		var acc int64
		for j, h := range d.taps {
			acc += int64(h) * int64(d.buf[newest-j])
		}

		out[k] = saturate16(acc >> q15)
	}

	copy(d.buf[:firTaps-1], d.buf[frameSamples48k:])
}

// interpolator converts 8 kHz frames to 48 kHz with a polyphase filter,
// keeping history across frames. Not safe for concurrent use.
type interpolator struct {
	taps [firTaps]int32
	buf  [firPhaseTaps - 1 + frameSamples8k]int16
}

func newInterpolator() *interpolator {
	return &interpolator{taps: lowPassQ15()}
}

// process filters in (frameSamples8k samples) into out (frameSamples48k).
func (p *interpolator) process(in, out []int16) {
	copy(p.buf[firPhaseTaps-1:], in[:frameSamples8k])

	for n := range frameSamples8k {
		for phase := range resampleFactor {
			var acc int64
			for i := range firPhaseTaps {
				acc += int64(p.taps[phase+resampleFactor*i]) * int64(p.buf[firPhaseTaps-1+n-i])
			}

			// Zero-stuffing drops the level by the factor; scale it back.
			out[resampleFactor*n+phase] = saturate16(acc * resampleFactor >> q15)
		}
	}

	copy(p.buf[:firPhaseTaps-1], p.buf[frameSamples8k:])
}
