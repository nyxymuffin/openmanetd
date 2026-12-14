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
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/system"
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
	// Claims reports the held slot for the gateway responder's gate when
	// the claims role is off (Originators nil); nil keeps the responder
	// closed. With the claims role on, its claimant is the holder.
	Claims ClaimHolder
	// Originators reads the originators in batctl oj. It turns on the
	// claims role (claimant and rendezvous); nil leaves it off, which only
	// tests of the other roles do: production wiring must set it.
	Originators func(ctx context.Context) ([]MAC, error)
	// Renumber applies a slot and reboots. Optional: UCIRenumber on the
	// real UCI readers, network reload and reboot.
	Renumber Renumberer
	// RenumberMark keeps the renumber hold across the reboot. Optional:
	// FileMark at DefaultRenumberMarkPath.
	RenumberMark RenumberMark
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
	// OnGateway is told, after each gateway round whose gw_mode read
	// succeeded, whether this node is a gateway and, if not, the gateway
	// its default route points at (invalid until one has answered). The
	// ESP daemon tunnels to it. Optional.
	OnGateway func(self bool, via netip.Addr)
	// Keys is the group keyring; nil means an empty one (no group, mesh
	// scope). The group key store fills it (wired in a later piece).
	Keys *Keyring
	// Listen opens the MIND transport on an interface. Optional: Listen
	// (the packet socket).
	Listen func(ifname string) (Transport, error)
	// Links reads batman-adv's neighbour and originator tables for node
	// info. It turns on the node info role (LINK_REQ and NODE_REQ answers,
	// viewer and neighbour pulls); nil leaves it off, which only tests of
	// the other roles do: production wiring must set it.
	Links func(ctx context.Context) (LocalLinks, error)
	// Interfaces lists the node's interfaces for NODE_RESP. Optional:
	// SystemInterfaces.
	Interfaces func(batIface string, prefer []string) ([]LocalInterface, error)
	// Position returns the GNSS fix; nil means none (no gnss).
	Position func() (Position, bool)
	// Topology receives node info for the topology providers. Optional: a
	// new one, which only tests use.
	Topology *Topology
	// Watch is told by the mesh handlers that a client is watching.
	// Optional: a new one, which nothing watches.
	Watch *WatchTracker
	// Nodes is mesh_nodes; nil writes nothing and sweeps nothing.
	Nodes NodeStore
	// WriteBatHosts writes /tmp/bat-hosts; nil writes nothing.
	WriteBatHosts func(data []byte) error
	// BatInterface is batman-adv's soft interface (batman.interface).
	BatInterface string
	// Subnet is the mesh /16 the slots map into.
	Subnet Subnet
	// Interface is the mesh bridge the socket binds and the default route
	// goes on (mind.interface, br-ahwlan).
	Interface string
	// NodeExpiry is mind.nodeExpiry: mesh_nodes rows older than this are
	// swept every NodeSweep. Zero disables the sweep.
	NodeExpiry time.Duration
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
// follower; and the claims role (claimant and rendezvous store) on its own
// loop; node info (the viewer) on another; and the mesh_nodes sweep.
type Manager struct {
	log       zerolog.Logger
	codec     *BodyCodec
	store     *ClaimStore
	claimant  *Claimant
	requester *Requester
	responder *Responder
	gwResp    *GatewayResponder
	follower  *GatewayFollower
	seen      *SeenSet
	viewer    *Viewer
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

	m := &Manager{deps: deps, log: deps.Log, codec: codec, seen: NewSeenSet(), ready: make(chan struct{})}

	m.requester, err = NewRequester(RequesterConfig{
		Keys: deps.Keys, Codec: codec, Rand: deps.Rand, Clock: deps.Clock, Self: deps.Self, Boot: deps.Boot,
		Observe: m.observeBoot,
	})
	if err != nil {
		return nil, err
	}

	holder, handlers, err := m.newClaims()
	if err != nil {
		return nil, err
	}

	m.gwResp, err = NewGatewayResponder(GatewayResponderDeps{
		Claims:         holder,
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

	handlers[TypeGatewayRequest] = m.gwResp.Handle

	if viewerErr := m.newViewer(holder, handlers); viewerErr != nil {
		return nil, viewerErr
	}

	m.responder, err = NewResponder(ResponderConfig{
		Keys:     deps.Keys,
		Seen:     m.seen,
		Codec:    codec,
		Rand:     deps.Rand,
		Now:      deps.Clock.Now,
		Handlers: handlers,
		Observe:  m.observeBoot,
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

	if d.Topology == nil {
		d.Topology = NewTopology(d.Clock)
	}

	if d.Watch == nil {
		d.Watch = NewWatchTracker(d.Clock)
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

	if d.Renumber == nil {
		d.Renumber = UCIRenumber{
			Network:       network.NewUCINetworkConfigReader(),
			DHCP:          network.NewUCIDHCPConfigReader(),
			OpenMANET:     network.NewUCIOpenMANETConfigReader(),
			ReloadNetwork: network.ReloadNetwork,
			Reboot:        system.Reboot,
			Log:           d.Log,
			Interface:     d.Interface,
			Subnet:        d.Subnet,
		}
	}

	if d.RenumberMark == nil {
		d.RenumberMark = FileMark{Path: DefaultRenumberMarkPath}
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

	if m.claimant != nil {
		wg.Go(func() { m.claimLoop(ctx) })
	}

	if m.viewer != nil {
		wg.Go(func() { m.viewLoop(ctx) })
	}

	if m.deps.Nodes != nil && m.deps.NodeExpiry > 0 {
		wg.Go(func() { m.sweepLoop(ctx) })
	}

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

	if m.deps.OnGateway != nil {
		var via netip.Addr

		if st := m.follower.Status(); !gateway && st.Following {
			via = st.Answer.IPv4
		}

		m.deps.OnGateway(gateway, via)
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

	err := m.responder.Serve(sessCtx, t, m.sink)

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

// newClaims builds the claims role when Originators is set and returns the
// gateway responder's claim holder and the request handlers so far.
func (m *Manager) newClaims() (ClaimHolder, map[MessageType]HandlerFunc, error) {
	handlers := make(map[MessageType]HandlerFunc, 4) // GW_REQ, CLAIM, LINK_REQ, NODE_REQ

	if m.deps.Originators == nil {
		return m.deps.Claims, handlers, nil
	}

	jitterRand := m.deps.Rand
	if m.deps.NoJitter {
		jitterRand = nil
	}

	m.store = NewClaimStore(m.deps.Self, m.deps.Subnet, m.deps.Clock.Now, m.notify)

	claimant, err := NewClaimant(ClaimantDeps{
		Input:    m.claimInput,
		Sender:   RequesterClaims{R: m.requester},
		Store:    m.store,
		Renumber: m.deps.Renumber,
		Mark:     m.deps.RenumberMark,
		Clock:    m.deps.Clock,
		Rand:     jitterRand,
		Log:      m.deps.Log,
		Subnet:   m.deps.Subnet,
		Self:     m.deps.Self,
		Boot:     m.deps.Boot,
	})
	if err != nil {
		return nil, nil, err
	}

	m.claimant = claimant
	handlers[TypeClaim] = m.store.Handle
	handlers[TypeLinkRequest] = claimant.HandleLink

	return claimant, handlers, nil
}

// Claimant returns the claimant, or nil when the claims role is off.
func (m *Manager) Claimant() *Claimant { return m.claimant }

// ClaimStore returns the rendezvous store, or nil when the claims role is
// off.
func (m *Manager) ClaimStore() *ClaimStore { return m.store }

// errNoAddress is returned while a configured node's mesh interface has
// no IPv4 address (netifd is bringing it up). The check is skipped rather
// than read as "no address", which would make an established node claim
// its first choice and renumber.
var errNoAddress = errors.New("mind: configured, but the mesh interface has no IPv4 address yet")

// claimInput reads the node state for a claim check.
func (m *Manager) claimInput(ctx context.Context) (ClaimInput, error) {
	origs, err := m.deps.Originators(ctx)
	if err != nil {
		return ClaimInput{}, err
	}

	// Past this point a failure still hands back the originators, so the
	// rendezvous store's table stays fresh (ClaimInput.OriginatorsRead).
	partial := ClaimInput{Originators: origs, OriginatorsRead: true}

	gateway, err := m.deps.GatewayMode(ctx)
	if err != nil {
		return partial, err
	}

	configured, err := m.deps.DHCPConfigured()
	if err != nil {
		return partial, fmt.Errorf("mind: dhcpconfigured: %w", err)
	}

	addrs, err := m.deps.Addrs(m.deps.Interface)
	if err != nil {
		return partial, err
	}

	in := ClaimInput{Originators: origs, Gateway: gateway, Configured: configured}

	if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }); i >= 0 {
		in.Address = addrs[i].Unmap()
	} else if configured {
		return partial, errNoAddress
	}

	return in, nil
}

// observeBoot hands the claimant the boot ID of a frame that matched a
// pending request or passed the responder's checks. m.claimant is set
// before Serve starts and never changes, so the read needs no lock.
func (m *Manager) observeBoot(h Header) {
	if m.claimant != nil {
		m.claimant.ObserveBoot(h.Src, h.Boot)
	}
}

// notify sends a rendezvous store's CLAIM_NOTICE; one for this node goes
// straight to its claimant.
func (m *Manager) notify(dst MAC, n *mindv1.ClaimNotice) {
	if dst == m.deps.Self {
		if m.claimant != nil {
			m.claimant.OnNotice(dst, n)
		}

		return
	}

	if err := m.requester.Notify(dst, n); err != nil {
		m.log.Debug().Err(err).Str("claimant", dst.String()).Msg("mind: send claim notice")
	}
}

// sink takes the frames addressed to this node that are not requests:
// notices go to the claimant, replies to the requester.
func (m *Manager) sink(h Header, frame []byte) {
	if h.Type != TypeClaimNotice {
		m.requester.Deliver(h, frame)

		return
	}

	if m.claimant == nil || len(frame) < BodyOffset {
		return
	}

	msg, err := m.codec.DecodeReceived(&h, frame[BodyOffset:])
	if err != nil {
		return
	}

	if n, ok := msg.(*mindv1.ClaimNotice); ok {
		m.claimant.OnNotice(h.Src, n)
	}
}

// claimLoop runs the claimant once a socket is open.
func (m *Manager) claimLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-m.ready:
	}

	m.claimant.Run(ctx)
}

// newViewer builds the node info role when Links is set: the viewer, and
// its LINK_REQ and NODE_REQ handlers, which replace the claimant's
// slot-only LINK_REQ answer. holder reports the held slot.
func (m *Manager) newViewer(holder ClaimHolder, handlers map[MessageType]HandlerFunc) error {
	if m.deps.Links == nil {
		return nil
	}

	viewer, err := NewViewer(ViewerDeps{
		Log:           m.deps.Log,
		Links:         m.deps.Links,
		Interfaces:    m.deps.Interfaces,
		Hostname:      m.deps.Hostname,
		Addrs:         m.deps.Addrs,
		ConfigVersion: m.deps.ConfigVersion,
		Position:      m.deps.Position,
		Asker:         RequesterInfo{R: m.requester},
		Holder:        holder,
		Topology:      m.deps.Topology,
		Watch:         m.deps.Watch,
		Nodes:         m.deps.Nodes,
		WriteBatHosts: m.deps.WriteBatHosts,
		Group:         m.deps.Keys.Group,
		Clock:         m.deps.Clock,
		Subnet:        m.deps.Subnet,
		Interface:     m.deps.Interface,
		BatInterface:  m.deps.BatInterface,
		Self:          m.deps.Self,
	})
	if err != nil {
		return err
	}

	m.viewer = viewer
	handlers[TypeLinkRequest] = viewer.HandleLink
	handlers[TypeNodeRequest] = viewer.HandleNode

	return nil
}

// Viewer returns the node info role, or nil when it is off.
func (m *Manager) Viewer() *Viewer { return m.viewer }

// viewLoop runs the viewer once a socket is open.
func (m *Manager) viewLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-m.ready:
	}

	m.viewer.Run(ctx)
}

// sweepLoop deletes mesh_nodes rows older than NodeExpiry every NodeSweep,
// whether or not anyone is watching. Rows are refreshed only by pulls, so
// a node nobody watched for NodeExpiry loses every peer's row, as ALFRED's
// alfred.nodeExpiry did for silent peers.
func (m *Manager) sweepLoop(ctx context.Context) {
	for {
		if err := m.deps.Nodes.ExpireNodes(ctx, m.deps.NodeExpiry); err != nil && ctx.Err() == nil {
			m.log.Warn().Err(err).Msg("mind: sweep mesh_nodes")
		}

		if !m.wait(ctx, NodeSweep) {
			return
		}
	}
}
