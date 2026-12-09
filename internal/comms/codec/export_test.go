package codec

// Decimate48kTo8k runs fresh decimator state over consecutive 960-sample
// frames and returns the 8 kHz output, for black-box filter tests.
func Decimate48kTo8k(in []int16) []int16 {
	d := newDecimator()
	out := make([]int16, 0, len(in)/resampleFactor)
	frame := make([]int16, frameSamples8k)

	for i := 0; i+frameSamples48k <= len(in); i += frameSamples48k {
		d.process(in[i:i+frameSamples48k], frame)
		out = append(out, frame...)
	}

	return out
}

// Interpolate8kTo48k is the inverse of Decimate48kTo8k.
func Interpolate8kTo48k(in []int16) []int16 {
	p := newInterpolator()
	out := make([]int16, 0, len(in)*resampleFactor)
	frame := make([]int16, frameSamples48k)

	for i := 0; i+frameSamples8k <= len(in); i += frameSamples8k {
		p.process(in[i:i+frameSamples8k], frame)
		out = append(out, frame...)
	}

	return out
}
