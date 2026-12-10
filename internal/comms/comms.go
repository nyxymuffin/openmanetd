package comms

import (
	"fmt"
	"time"

	"github.com/openmanet/openmanetd/internal/comms/codec"
	"github.com/openmanet/openmanetd/internal/comms/control"
)

// ─── Package-level constants ──────────────────────────────────────────────────

const (
	defaultKey        string = "any"
	defaultIface      string = "br-ahwlan"
	defaultCommDevice string = "/dev/hidraw0/*"
	defaultCommName   string = "AllInOneCable"
	defaultCtrlSrc    string = "openvlm"
)

// ─── codec construction ──────────────────────────────────────────────────────

// helperPath is the imbe-vocoder program every codec instance runs.
func (cfg *CommsConfig) helperPath() string {
	if cfg.VocoderPath == "" {
		return codec.DefaultHelperPath
	}

	return cfg.VocoderPath
}

func (cfg *CommsConfig) buildEncoder() (codec.AudioEncoder, error) {
	enc, err := codec.NewIMBEEncoder(cfg.helperPath(), cfg.ExternalVocoder)
	if err != nil {
		return nil, fmt.Errorf("imbe encoder: %w", err)
	}

	return enc, nil
}

// buildPortDecoders allocates a private IMBE decoder for every receive-capable
// port. Decoders are stateful and NOT safe for concurrent use, and any number
// of ports can be receive-enabled at once (each with its own playback thread),
// so one decoder per port is a correctness requirement, not an optimization.
// Each decoder is its own small imbe-vocoder process.
func (cfg *CommsConfig) buildPortDecoders(ports []*PortChannel) error {
	for _, pc := range ports {
		if pc.Receiver == nil {
			continue
		}

		dec, err := codec.NewIMBEDecoder(cfg.helperPath(), cfg.ExternalVocoder)
		if err != nil {
			return fmt.Errorf("port decoder: %w", err)
		}

		pc.Decoder = dec
	}

	return nil
}

// sendToAllPorts sends an encoded RTP payload to every port where sendEnabled
// is true and an rtpSess is configured. Send errors are logged at Debug level
// and do not abort remaining ports.
func (cfg *CommsConfig) sendToAllPorts(rt *CommsRuntime, payload []byte) {
	if !cfg.transmissionAllowed() {
		return
	}

	rt.txMu.Lock()
	defer rt.txMu.Unlock()

	now := time.Now()

	for _, pc := range rt.Ports {
		if !pc.SendEnabled.Load() || pc.RTPSess == nil {
			continue
		}

		frame, sync, sealErr := pc.sealTxFrame(payload, now)
		if sealErr != nil {
			// Never fall back to sending clear on an encrypted talk group.
			cfg.Log.Warn().Err(sealErr).Int("port", pc.cfg.Port).Msg("comms: encrypt failed; frame not sent")

			continue
		}

		if pc.fne != nil {
			pc.fne.tapTx(frame, sync)
		}

		if err := pc.RTPSess.Send(frame, sync); err != nil {
			cfg.Log.Debug().Err(err).
				Str("addr", pc.cfg.Address).
				Int("port", pc.cfg.Port).
				Msg("comms: RTP send failed")
		}
	}
}

// ─── buildEventSource ─────────────────────────────────────────────────────────

// buildEventSource constructs the PTT EventSource for cfg.ControlSource by
// looking the name up in the control-source registry. The four supported
// backends — "openvlm", "roip", "web", "nanoptt" — register themselves via
// init() in control_register.go. Validate() (called from CommsManager.Enable)
// rejects unknown sources up front; this function returns an error if a
// caller still reaches it with an unregistered source.
func (cfg *CommsConfig) buildEventSource(rt *CommsRuntime) (control.EventSource, error) {
	factory, ok := controlLookup(cfg.ControlSource)
	if !ok {
		return nil, fmt.Errorf("comms: unknown ControlSource %q", cfg.ControlSource)
	}

	deps, err := cfg.buildControlDeps(rt)
	if err != nil {
		return nil, err
	}

	es, err := factory(deps)
	if err != nil {
		return nil, err
	}

	return es, nil
}
