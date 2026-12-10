// Package codectest provides a fake imbe-vocoder helper for tests, so they
// don't need the real GPL-2.0-only vocoder installed.
//
// The fake is the test binary itself: a package's TestMain calls
// RunFakeHelperIfRequested first, and HelperPath points the codec at
// os.Args[0] with an environment variable that makes it act as the helper.
//
// The fake codec carries a single level: encode writes the frame's mean
// sample, divided by 256, into byte 0 of the codeword; decode outputs that
// byte times 256 for all 160 samples. A constant input level therefore
// survives a round trip to within 256. When started with --external, encode
// also sets the last codeword byte to ExternalMarker, so tests can see the
// flag reached the helper.
package codectest

import (
	"encoding/binary"
	"io"
	"os"
	"testing"
)

const (
	envKey = "OPENMANETD_FAKE_IMBE_HELPER"

	// ModeWorking makes the fake helper serve frames.
	ModeWorking = "serve"
	// ModeExit makes the fake helper exit at once, so every exchange fails.
	ModeExit = "exit"

	// ExternalMarker is the last codeword byte the fake encoder writes
	// when it was started with --external.
	ExternalMarker = 0xEE

	samples   = 160
	pcmBytes  = samples * 2
	codeBytes = 11
)

// RunFakeHelperIfRequested turns this process into the fake helper and
// exits when the environment asks for it. Call it first in TestMain.
func RunFakeHelperIfRequested() {
	mode := os.Getenv(envKey)
	if mode == "" {
		return
	}

	if mode == ModeExit || len(os.Args) < 2 {
		os.Exit(1)
	}

	external := len(os.Args) == 4 && os.Args[1] == "--external"

	switch os.Args[len(os.Args)-1] {
	case "encode":
		serve(pcmBytes, codeBytes, func(pcm, code []byte) {
			encode(pcm, code)

			if external {
				code[codeBytes-1] = ExternalMarker
			}
		})
	case "decode":
		serve(codeBytes, pcmBytes, decode)
	}

	os.Exit(0)
}

// HelperPath returns a helper path for codec constructors and sets the
// environment so child processes act as the fake in the given mode.
func HelperPath(t testing.TB, mode string) string {
	t.Helper()
	t.Setenv(envKey, mode)

	return os.Args[0]
}

func serve(inSize, outSize int, fn func(in, out []byte)) {
	in := make([]byte, inSize)
	out := make([]byte, outSize)

	for {
		if _, err := io.ReadFull(os.Stdin, in); err != nil {
			return
		}

		fn(in, out)

		if _, err := os.Stdout.Write(out); err != nil {
			return
		}
	}
}

func encode(pcm, code []byte) {
	var sum int

	for i := range samples {
		sum += int(int16(binary.NativeEndian.Uint16(pcm[2*i:])))
	}

	clear(code)
	code[0] = byte(int8((sum / samples) >> 8))
}

func decode(code, pcm []byte) {
	level := int16(int8(code[0])) << 8

	for i := range samples {
		binary.NativeEndian.PutUint16(pcm[2*i:], uint16(level))
	}
}
