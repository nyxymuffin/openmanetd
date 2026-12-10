package mind

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/util"
)

const (
	// listenBackoffMin and listenBackoffMax bound the wait before the
	// socket is re-opened after a failure.
	listenBackoffMin = time.Second
	listenBackoffMax = 30 * time.Second
	// indexCheck is how often the manager checks that the socket's
	// interface still has the ifindex it was bound to.
	indexCheck = 10 * time.Second
)

// Deps are the MIND manager's inputs and side effects. Fields marked
// optional fall back to the node's real implementation when nil.
type Deps struct {
	Log zerolog.Logger
	// Clock is the monotonic clock. Optional: SystemClock.
	Clock Clock
	// Claims reports the held slot for the gateway responder's gate; nil
	// until the claims role exists, which keeps the responder closed.
	Claims ClaimHolder
	// Rand supplies nonces, the boot ID and jitter. Optional: crypto/rand.
	Rand io.Reader
	// Gateways reads batctl gwj (batmanadv.GetMeshGateways, converted).
	// Required.
	Gateways func(ctx context.Context) ([]BatmanGateway, error)
	// IfIndex returns an interface's current ifindex, to notice the bridge
	// being recreated under the socket. Optional: net.InterfaceByName. It
	// is used only when the transport has an Index() int method.
	IfIndex func(ifname string) (int, error)
	// DHCPConfigured reads openmanetd.config.dhcpconfigured. Optional.
	DHCPConfigured func() (bool, error)
	// Addrs lists an interface's addresses. Optional.
	Addrs func(ifname string) ([]netip.Addr, error)
	// Hostname returns the node's hostname. Optional: os.Hostname.
	Hostname func() (string, error)
	// ConfigVersion is the gateway's config_version; nil sends 0.
	ConfigVersion func() uint32
	// Route points the default route at a gateway. Optional:
	// network.ReplaceDefaultRoute.
	Route func(gw net.IP, iface string) error
	// DNS sets the mesh interface's DNS servers. Optional: UCIDNS on the
	// interface's UCI section.
	DNS func(servers []netip.Addr) error
	// GatewayMode reports whether batman-adv is in gw_mode server
	// (batmanadv.GetMeshConfig(...).IsGatewayMode()). Required.
	GatewayMode func(ctx context.Context) (bool, error)
	// Keys is the group keyring; nil means an empty one (no group, mesh
	// scope). The group key store fills it (wired in a later piece).
	Keys *Keyring
	// Listen opens the MIND transport on an interface. Optional: Listen
	// (the packet socket).
	Listen func(ifname string) (Transport, error)
	// Subnet is the mesh /16 the slots map into.
	Subnet Subnet
	// Interface is the mesh bridge the socket binds and the default route
	// goes on (mind.interface, br-ahwlan).
	Interface string
	// Boot is this run's boot ID; zero draws one from Rand.
	Boot BootID
	// Self is this node's bat0 MAC, already pinned to the primary hard
	// interface's address (PinBatMAC).
	Self MAC
	// NoJitter turns off the 0-2 s gateway ask jitter, for tests.
	NoJitter bool
}

// Manager runs MIND's roles: the responder on the packet socket and,
// on the gateway poll, the gateway responder's gates and the gateway
// follower. Claims and node info join it in later pieces.
type Manager struct {
	log       zerolog.Logger
	requester *Requester
	responder *Responder
	gwResp    *GatewayResponder
	follower  *GatewayFollower
	seen      *SeenSet
	// ready is closed once serve has handed the requester its first
	// transport, so the first gateway round does not run before a socket
	// is open.
	ready     chan struct{}
	deps      Deps
	readyOnce sync.Once
}

// New builds the manager. It returns nil, nil when MIND is disabled; a nil
// *Manager's Run returns at once.
func New(enabled bool, deps Deps) (*Manager, error) {
	if !enabled {
		return nil, nil //nolint:nilnil // a nil manager is the documented "disabled" value
	}

	if err := deps.fill(); err != nil {
		return nil, err
	}

	codec, err := NewBodyCodec()
	if err != nil {
		return nil, err
	}

	m := &Manager{deps: deps, log: deps.Log, seen: NewSeenSet(), ready: make(chan struct{})}

	m.requester, err = NewRequester(RequesterConfig{
		Keys: deps.Keys, Codec: codec, Rand: deps.Rand, Clock: deps.Clock, Self: deps.Self, Boot: deps.Boot,
	})
	if err != nil {
		return nil, err
	}

	m.gwResp, err = NewGatewayResponder(GatewayResponderDeps{
		Claims:         deps.Claims,
		DHCPConfigured: deps.DHCPConfigured,
		Addrs:          deps.Addrs,
		Hostname:       deps.Hostname,
		ConfigVersion:  deps.ConfigVersion,
		Interface:      deps.Interface,
		Subnet:         deps.Subnet,
	})
	if err != nil {
		return nil, err
	}

	m.responder, err = NewResponder(ResponderConfig{
		Keys:     deps.Keys,
		Seen:     m.seen,
		Codec:    codec,
		Rand:     deps.Rand,
		Now:      deps.Clock.Now,
		Handlers: map[MessageType]HandlerFunc{TypeGatewayRequest: m.gwResp.Handle},
		Self:     deps.Self,
		Boot:     deps.Boot,
	})
	if err != nil {
		return nil, err
	}

	jitterRand := deps.Rand
	if deps.NoJitter {
		jitterRand = nil
	}

	m.follower, err = NewGatewayFollower(FollowerDeps{
		Gateways:  deps.Gateways,
		Ask:       RequesterAsker{R: m.requester},
		Route:     deps.Route,
		DNS:       deps.DNS,
		Clock:     deps.Clock,
		Rand:      jitterRand,
		Group:     deps.Keys.Group,
		Log:       deps.Log,
		Interface: deps.Interface,
	})
	if err != nil {
		return nil, err
	}

	return m, nil
}

// fill checks the required fields and fills the optional ones.
func (d *Deps) fill() error {
	if d.Self.IsZero() || d.Self.IsMulticast() {
		return fmt.Errorf("mind: manager: %w", ErrSourceMAC)
	}

	if !d.Subnet.Prefix().IsValid() {
		return fmt.Errorf("mind: manager: %w", ErrMeshSubnet)
	}

	if d.Interface == "" {
		return errors.New("mind: manager: no interface")
	}

	if d.GatewayMode == nil || d.Gateways == nil {
		return errors.New("mind: manager: GatewayMode and Gateways are required")
	}

	if d.Keys == nil {
		d.Keys = &Keyring{}
	}

	if d.Clock == nil {
		d.Clock = SystemClock{}
	}

	if d.Rand == nil {
		d.Rand = rand.Reader
	}

	if d.Boot == (BootID{}) {
		boot, err := NewBootID(d.Rand)
		if err != nil {
			return err
		}

		d.Boot = boot
	}

	d.fillSystem()

	return nil
}

// fillSystem fills the optional node dependencies.
func (d *Deps) fillSystem() {
	if d.Listen == nil {
		d.Listen = func(ifname string) (Transport, error) { return Listen(ifname) }
	}

	if d.IfIndex == nil {
		d.IfIndex = interfaceIndex
	}

	if d.DHCPConfigured == nil {
		d.DHCPConfigured = func() (bool, error) {
			return network.IsDHCPConfiguredWithReader(network.NewUCIOpenMANETConfigReader())
		}
	}

	if d.Addrs == nil {
		d.Addrs = interfaceAddrs
	}

	if d.Hostname == nil {
		d.Hostname = os.Hostname
	}

	if d.Route == nil {
		d.Route = network.ReplaceDefaultRoute
	}

	if d.DNS == nil {
		section, err := util.InterfaceWithoutBridge(d.Interface)
		if err != nil {
			section = d.Interface // not a bridge: the UCI section has the interface's own name
		}

		d.DNS = UCIDNS{Reader: network.NewUCINetworkConfigReader(), Section: section}.Set
	}
}

func interfaceIndex(ifname string) (int, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return 0, fmt.Errorf("mind: interface %s: %w", ifname, err)
	}

	return ifi.Index, nil
}

func interfaceAddrs(ifname string) ([]netip.Addr, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("mind: interface %s: %w", ifname, err)
	}

	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, fmt.Errorf("mind: addresses of %s: %w", ifname, err)
	}

	out := make([]netip.Addr, 0, len(addrs))

	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ipOK := netip.AddrFromSlice(ipn.IP); ipOK {
				out = append(out, ip.Unmap())
			}
		}
	}

	return out, nil
}

// Follower returns the gateway follower, for status.
func (m *Manager) Follower() *GatewayFollower { return m.follower }

// GatewayResponder returns the gateway responder, for status.
func (m *Manager) GatewayResponder() *GatewayResponder { return m.gwResp }

// Responder returns the responder, for its counters.
func (m *Manager) Responder() *Responder { return m.responder }

// Run runs MIND until ctx is canceled: the socket and responder on one
// goroutine (re-opened with backoff when it fails or its interface is
// recreated), and the gateway poll every GatewayPoll on the caller's. The
// first gateway round waits until a socket is open, so a boot does not
// spend its first round on ErrNoTransport and wait a whole poll. It
// returns once both have stopped. A nil manager returns at once.
func (m *Manager) Run(ctx context.Context) {
	if m == nil {
		return
	}

	ctx, cancel := context.WithCancel(ctx)

	var wg sync.WaitGroup

	wg.Go(func() { m.serveLoop(ctx) })

	defer wg.Wait()
	defer cancel()

	select {
	case <-ctx.Done():
		return
	case <-m.ready:
	}

	for {
		m.gatewayTick(ctx)

		if !m.wait(ctx, GatewayPoll) {
			return
		}
	}
}

// gatewayTick reads gw_mode once for both gateway roles, refreshes the
// responder's gates, prunes the replay set, and runs a follower round.
func (m *Manager) gatewayTick(ctx context.Context) {
	m.seen.Prune(m.deps.Clock.Now())

	gateway, err := m.deps.GatewayMode(ctx)
	if err != nil {
		m.log.Warn().Err(err).Msg("mind: read batman-adv mesh config")

		if refreshErr := m.gwResp.Refresh(false); refreshErr != nil {
			m.log.Warn().Err(refreshErr).Msg("mind: gateway gates")
		}

		return
	}

	if err := m.gwResp.Refresh(gateway); err != nil {
		m.log.Warn().Err(err).Msg("mind: gateway gates")
	}

	switch err := m.follower.Poll(ctx, gateway); {
	case err == nil, ctx.Err() != nil:
	case errors.Is(err, ErrNoTransport):
		// The socket is being re-opened; serveLoop logs why.
		m.log.Debug().Err(err).Msg("mind: gateway follower")
	default:
		m.log.Warn().Err(err).Msg("mind: gateway follower")
	}
}

// serveLoop keeps a transport open and served until ctx ends.
func (m *Manager) serveLoop(ctx context.Context) {
	backoff := listenBackoffMin

	for ctx.Err() == nil {
		t, err := m.deps.Listen(m.deps.Interface)
		if err != nil {
			m.log.Warn().Err(err).Dur("retry", backoff).Msg("mind: open socket")

			if !m.wait(ctx, backoff) {
				return
			}

			backoff = min(2*backoff, listenBackoffMax)

			continue
		}

		backoff = listenBackoffMin

		recreated, serveErr := m.serve(ctx, t)

		switch {
		case ctx.Err() != nil:
			return
		case recreated:
			m.log.Info().Str("interface", m.deps.Interface).Msg("mind: interface recreated, re-opening socket")
		default:
			m.log.Warn().Err(serveErr).Dur("retry", backoff).Msg("mind: socket failed")

			if !m.wait(ctx, backoff) {
				return
			}

			backoff = min(2*backoff, listenBackoffMax)
		}
	}
}

// serve runs the responder on t until ctx ends, t fails, or t's interface
// gets a new ifindex (recreated is then true). Serve closes t.
func (m *Manager) serve(ctx context.Context, t Transport) (bool, error) {
	m.requester.SetTransport(t)
	defer m.requester.SetTransport(nil)

	m.readyOnce.Do(func() { close(m.ready) })

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg        sync.WaitGroup
		recreated bool
	)

	if ix, ok := t.(interface{ Index() int }); ok {
		wg.Go(func() {
			if m.watchIndex(sessCtx, ix.Index()) {
				recreated = true

				cancel()
			}
		})
	}

	err := m.responder.Serve(sessCtx, t, m.requester.Deliver)

	cancel()
	wg.Wait()

	return recreated, err
}

// watchIndex reports true when the interface's ifindex stops being want,
// checking every indexCheck until ctx ends. A failed lookup (the bridge is
// briefly gone) is not a change; the socket read fails on its own then.
func (m *Manager) watchIndex(ctx context.Context, want int) bool {
	for m.wait(ctx, indexCheck) {
		if got, err := m.deps.IfIndex(m.deps.Interface); err == nil && got != want {
			return true
		}
	}

	return false
}

// wait waits d on the manager's clock and reports false if ctx ended.
func (m *Manager) wait(ctx context.Context, d time.Duration) bool {
	t := m.deps.Clock.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-t.C():
		return true
	}
}
