package codec

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

const (
	// IMBEFrameBytes is the size of one 88-bit P25 IMBE codeword, which
	// carries 20 ms of speech.
	IMBEFrameBytes = 11

	// DefaultHelperPath is where the imbe-vocoder package installs the
	// helper program.
	DefaultHelperPath = "/usr/bin/imbe-vocoder"

	frameSamples48k = 960
	frameSamples8k  = 160
	pcmBytes8k      = frameSamples8k * 2

	// helperTimeout bounds one frame exchange so a wedged helper cannot
	// stall the audio threads; a frame is only 20 ms long.
	helperTimeout = 200 * time.Millisecond
)

// helper is one running imbe-vocoder process. The vocoder is GPL-2.0-only,
// so it runs as a separate program rather than being linked in. Each
// process holds the state of exactly one encoder or decoder stream.
//
// shortcut: a helper that exits is not restarted; every later frame on
// that stream fails until comms restarts. Add a respawn if this shows up
// in the field.
type helper struct {
	cmd       *exec.Cmd
	stdin     *os.File
	stdout    *os.File
	closeOnce sync.Once
}

// startHelper runs the helper for one stream. A non-empty externalLib asks
// it to use that operator-supplied vocoder library; the helper falls back to
// its built-in vocoder if the library is unusable, and says which it uses on
// stderr, which is passed through to the daemon's.
func startHelper(path, externalLib, mode string) (*helper, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("imbe helper stdin pipe: %w", err)
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()

		return nil, fmt.Errorf("imbe helper stdout pipe: %w", err)
	}

	args := []string{mode}
	if externalLib != "" {
		args = []string{"--external", externalLib, mode}
	}

	cmd := exec.Command(path, args...) //nolint:noctx,gosec // lifetime is managed by Close; path and args come from the node's own config
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = os.Stderr

	startErr := cmd.Start()

	// The child holds its own copies of these ends now (or failed to start).
	_ = inR.Close()
	_ = outW.Close()

	if startErr != nil {
		_ = inW.Close()
		_ = outR.Close()

		return nil, fmt.Errorf("imbe helper %s %s: %w", path, mode, startErr)
	}

	return &helper{cmd: cmd, stdin: inW, stdout: outR}, nil
}

// exchange writes one request frame and reads exactly len(resp) bytes back.
func (h *helper) exchange(req, resp []byte) error {
	deadline := time.Now().Add(helperTimeout)

	if err := h.stdin.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("imbe helper: %w", err)
	}

	if err := h.stdout.SetReadDeadline(deadline); err != nil {
		return fmt.Errorf("imbe helper: %w", err)
	}

	if _, err := h.stdin.Write(req); err != nil {
		return fmt.Errorf("imbe helper write: %w", err)
	}

	if _, err := io.ReadFull(h.stdout, resp); err != nil {
		return fmt.Errorf("imbe helper read: %w", err)
	}

	return nil
}

func (h *helper) close() {
	h.closeOnce.Do(func() {
		_ = h.stdin.Close()
		// The helper keeps no state worth flushing, so don't wait for EOF.
		_ = h.cmd.Process.Kill()
		_ = h.cmd.Wait()
		_ = h.stdout.Close()
	})
}

// imbeEncoder resamples 48 kHz frames to 8 kHz and encodes them with the
// helper. mu serializes EncodeS16 against Close.
type imbeEncoder struct { //nolint:govet // fieldalignment: mu must sit directly above the fields it guards (.claude/rules/concurrency.md).
	mu   sync.Mutex // protects the fields below
	h    *helper
	down *decimator
	pcm  [frameSamples8k]int16
	req  [pcmBytes8k]byte
}

// NewIMBEEncoder starts an encoder helper at helperPath, using externalLib
// as its vocoder when set.
func NewIMBEEncoder(helperPath, externalLib string) (AudioEncoder, error) {
	h, err := startHelper(helperPath, externalLib, "encode")
	if err != nil {
		return nil, err
	}

	return &imbeEncoder{h: h, down: newDecimator()}, nil
}

// EncodeS16 encodes one 960-sample frame into an 11-byte IMBE codeword.
func (e *imbeEncoder) EncodeS16(pcm []int16, out []byte) (int, error) {
	if len(pcm) < frameSamples48k || len(out) < IMBEFrameBytes {
		return 0, ErrShortBuffer
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.down.process(pcm, e.pcm[:])

	for i, s := range e.pcm {
		binary.NativeEndian.PutUint16(e.req[2*i:], uint16(s))
	}

	if err := e.h.exchange(e.req[:], out[:IMBEFrameBytes]); err != nil {
		return 0, err
	}

	return IMBEFrameBytes, nil
}

// Close stops the helper process.
func (e *imbeEncoder) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.h.close()

	return nil
}

// imbeDecoder decodes codewords with the helper and resamples the result to
// 48 kHz. Lost frames are concealed by repeating the last good codeword at
// halving volume. Not safe for concurrent use, like the decoder it
// replaces: each receive port owns one.
type imbeDecoder struct {
	h        *helper
	up       *interpolator
	last     [IMBEFrameBytes]byte
	haveLast bool
	lost     int
	pcm      [frameSamples8k]int16
	resp     [pcmBytes8k]byte
}

// NewIMBEDecoder starts a decoder helper at helperPath, using externalLib
// as its vocoder when set.
func NewIMBEDecoder(helperPath, externalLib string) (AudioDecoder, error) {
	h, err := startHelper(helperPath, externalLib, "decode")
	if err != nil {
		return nil, err
	}

	return &imbeDecoder{h: h, up: newInterpolator()}, nil
}

// DecodeS16 decodes one IMBE codeword into 960 samples at 48 kHz. nil data
// conceals a lost frame.
func (d *imbeDecoder) DecodeS16(data []byte, dst []int16) (int, error) {
	if len(dst) < frameSamples48k {
		return 0, ErrShortBuffer
	}

	switch {
	case data == nil && !d.haveLast:
		clear(dst[:frameSamples48k])

		return frameSamples48k, nil
	case data == nil:
		d.lost++
	case len(data) != IMBEFrameBytes:
		return 0, fmt.Errorf("%w: %d bytes", ErrBadFrame, len(data))
	default:
		copy(d.last[:], data)
		d.haveLast = true
		d.lost = 0
	}

	if err := d.h.exchange(d.last[:], d.resp[:]); err != nil {
		return 0, err
	}

	shift := min(d.lost, 15)

	for i := range d.pcm {
		d.pcm[i] = int16(binary.NativeEndian.Uint16(d.resp[2*i:])) >> shift
	}

	d.up.process(d.pcm[:], dst)

	return frameSamples48k, nil
}

// Close stops the helper process.
func (d *imbeDecoder) Close() error {
	d.h.close()

	return nil
}
