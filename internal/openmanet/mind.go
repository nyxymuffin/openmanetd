package openmanet

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/rs/zerolog"

	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/mind"
)

// mindBootRetry is how long MIND's start waits before asking batman-adv
// for its primary hard interface again (bat0 may not exist yet at boot).
const mindBootRetry = 10 * time.Second

// alfredGatewayEnabled reports whether the ALFRED gateway workers (type
// 100 send and receive) run. They never run beside MIND, whose gateway
// lookup replaces them: a node runs exactly one of the two.
func alfredGatewayEnabled(gatewayDataType, mindEnabled bool) bool {
	return gatewayDataType && !mindEnabled
}

// startMind starts the MIND manager on its own goroutine when mind.enable
// is set, and reports whether it did; the manager runs until ctx ends. The
// group keyring is left empty (mesh scope) until the group key store is
// wired to it.
func startMind(ctx context.Context, cfg *config.Config, log zerolog.Logger) bool {
	if !cfg.GetMindEnable() {
		return false
	}

	prefix, err := netip.ParsePrefix(cfg.GetBLOSAdvertisedMeshSubnet())
	if err != nil {
		log.Error().Err(err).Msg("mind: mesh subnet; MIND not started")

		return false
	}

	subnet, err := mind.NewSubnet(prefix)
	if err != nil {
		log.Error().Err(err).Str("subnet", prefix.String()).Msg("mind: mesh subnet; MIND not started")

		return false
	}

	batIface := cfg.GetBatmanInterface()

	boot := mindBoot{
		log:        log,
		meshConfig: func() (*batmanadv.MeshConfig, error) { return batmanadv.GetMeshConfig(batIface) },
		links:      mind.SystemLinks{},
		wait:       waitOrDone,
		batIface:   batIface,
		deps: mind.Deps{
			Log:       log,
			Subnet:    subnet,
			Interface: cfg.GetMindInterface(),
			Gateways: func(context.Context) ([]mind.BatmanGateway, error) {
				gws, gwErr := batmanadv.GetMeshGateways(batIface)
				if gwErr != nil {
					return nil, fmt.Errorf("mind: batctl gwj: %w", gwErr)
				}

				return mindGateways(gws), nil
			},
			GatewayMode: func(context.Context) (bool, error) {
				mc, mcErr := batmanadv.GetMeshConfig(batIface)
				if mcErr != nil {
					return false, fmt.Errorf("mind: batctl mj: %w", mcErr)
				}

				return mc.IsGatewayMode(), nil
			},
		},
	}

	go boot.run(ctx)

	return true
}

// mindGateways converts batctl gwj rows to the follower's copy of them.
func mindGateways(gws *batmanadv.Gateways) []mind.BatmanGateway {
	if gws == nil {
		return nil
	}

	out := make([]mind.BatmanGateway, 0, len(*gws))
	for _, g := range *gws {
		out = append(out, mind.BatmanGateway{OrigAddress: g.OrigAddress, Throughput: g.Throughput, TQ: g.TQ, Best: g.Best})
	}

	return out
}

// mindBoot pins bat0's MAC and then runs the manager with it as Self.
type mindBoot struct {
	log zerolog.Logger
	// meshConfig reads batctl mj.
	meshConfig func() (*batmanadv.MeshConfig, error)
	links      mind.LinkHandle
	// wait waits d and reports false if ctx ended first.
	wait     func(ctx context.Context, d time.Duration) bool
	batIface string
	// deps are the manager's dependencies, all but Self.
	deps mind.Deps
}

// run pins bat0, retrying every mindBootRetry until batman-adv reports a
// hard interface, then runs the manager until ctx ends.
func (b mindBoot) run(ctx context.Context) {
	self, ok := b.self(ctx)
	if !ok {
		return
	}

	b.deps.Self = self

	m, err := mind.New(true, b.deps)
	if err != nil {
		b.log.Error().Err(err).Msg("mind: MIND not started")

		return
	}

	b.log.Info().Str("self", self.String()).Str("interface", b.deps.Interface).Msg("mind: started")
	m.Run(ctx)
}

// self returns the pinned bat0 MAC, or false if ctx ended first.
func (b mindBoot) self(ctx context.Context) (mind.MAC, bool) {
	for {
		mac, err := b.pin()
		if err == nil {
			return mac, true
		}

		b.log.Warn().Err(err).Dur("retry", mindBootRetry).Msg("mind: waiting for batman-adv")

		if !b.wait(ctx, mindBootRetry) {
			return mind.MAC{}, false
		}
	}
}

// pin sets bat0's MAC to the primary hard interface's address (spec,
// Addressing) and returns that address, MIND's identity for this node.
func (b mindBoot) pin() (mind.MAC, error) {
	mc, err := b.meshConfig()
	if err != nil {
		return mind.MAC{}, fmt.Errorf("mind: batctl mj: %w", err)
	}

	hard, err := mind.ParseMAC(mc.HardAddress)
	if err != nil {
		return mind.MAC{}, fmt.Errorf("mind: hard address: %w", err)
	}

	changed, err := mind.PinBatMAC(b.links, b.batIface, hard)
	if err != nil {
		return mind.MAC{}, err //nolint:wrapcheck // PinBatMAC's errors already name bat0 and the MAC
	}

	if changed {
		b.log.Info().Str("interface", b.batIface).Str("mac", hard.String()).Msg("mind: pinned bat0 MAC to the hard interface")
	}

	return hard, nil
}

// waitOrDone waits d on the wall clock and reports false if ctx ended.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
