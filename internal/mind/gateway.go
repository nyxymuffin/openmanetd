package mind

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/network"
)

const (
	// GatewayPoll is how often the follower reads batctl gwj (local, no
	// airtime) and the responder refreshes its gates.
	GatewayPoll = 10 * time.Second
	// GatewayAnswerLifetime is how long a gateway's answer is used before
	// it is asked again.
	GatewayAnswerLifetime = 600 * time.Second
	// GatewayJitter is the most the follower waits before asking a gateway
	// it has just switched to, to spread first contact after a change.
	GatewayJitter = 2 * time.Second
	// SilentGatewaySkip is how long a gateway that did not answer
	// RequestTries tries is skipped.
	SilentGatewaySkip = 60 * time.Second
	// NotMyGroup is how long an originator that answered GROUP_MISMATCH is
	// not asked again.
	NotMyGroup = 600 * time.Second
	// GatewayStale is how long batman-adv may go without an OGM from a
	// gateway before the follower treats it as gone. A gateway that dies
	// stays in batctl gwj, with its old link quality and even as Best,
	// until batman-adv purges it about 200 s later; its originator's
	// last-seen time in batctl oj grows from the moment it stops. At the
	// default 1 s OGM interval 30 s is 30 missed OGMs in a row. The check
	// reads local state only and sends nothing.
	GatewayStale = 30 * time.Second

	// maxHostnameLen is GatewayResponse.hostname's limit in mind.proto
	// (string.max_len, which counts characters). The responder cuts to 63
	// bytes on a rune boundary, which is within it either way.
	maxHostnameLen = 63
)

// ErrBadGatewayAnswer is returned for a GW_RESP whose IPv4 address cannot
// be a next hop.
var ErrBadGatewayAnswer = errors.New("mind: unusable gateway answer")

// BatmanGateway is one row of batctl gwj, as batmanadv.Gateway parses it.
// The package keeps its own copy so it does not import internal/batman-adv,
// which pulls in the CGO-only go-alfred client until ALFRED is removed
// (piece 6); without it this package cross-checks for arm64 and mipsle
// with CGO off. The manager's wiring converts batmanadv.GetMeshGateways
// output to it.
type BatmanGateway struct {
	// OrigAddress is the gateway's originator (hard-interface) MAC, which
	// MIND pins bat0 to, so it is also the MIND address.
	OrigAddress string
	// Throughput is the BATMAN_V path throughput; 0 under BATMAN_IV.
	Throughput int
	// TQ is the BATMAN_IV link quality; 0 under BATMAN_V.
	TQ int
	// Best marks batman-adv's selected gateway.
	Best bool
	// LastSeen is how long ago batman-adv last heard an OGM from the
	// gateway's originator (batctl oj last_seen_msecs, the shortest over
	// its rows); 0 when unknown.
	LastSeen time.Duration
}

// RankGateways orders the gateways in batctl gwj output for the follower:
// batman-adv's own best gateway (which follows gw_sel_class) first, then
// the rest by betterGateway, the rule from feat/macsec-group-keys'
// pickGateway: throughput under BATMAN_V, TQ under BATMAN_IV (where
// throughput is 0). Equal links fall back to the lower MAC so the order is
// stable. Entries whose originator is not a valid unicast MAC, or that
// batman-adv has not heard from for more than GatewayStale, are left out;
// a MAC listed twice counts once.
//
// Putting batman-adv's choice first is a reading of the spec, which says
// both "sorts the gateways with the betterGateway rule" and that a node
// asks "when batman's choice changes": pickGateway did the same.
func RankGateways(gws []BatmanGateway) []MAC {
	type ranked struct {
		gw  *BatmanGateway
		mac MAC
	}

	all := make([]ranked, 0, len(gws))

	for i := range gws {
		mac, err := ParseMAC(gws[i].OrigAddress)
		if err != nil || mac.IsZero() || mac.IsMulticast() || gws[i].LastSeen > GatewayStale {
			continue
		}

		if j := slices.IndexFunc(all, func(r ranked) bool { return r.mac == mac }); j >= 0 {
			if gws[i].Best {
				all[j].gw = &gws[i]
			}

			continue
		}

		all = append(all, ranked{gw: &gws[i], mac: mac})
	}

	slices.SortFunc(all, func(a, b ranked) int {
		switch {
		case a.gw.Best != b.gw.Best:
			if a.gw.Best {
				return -1
			}

			return 1
		case betterGateway(a.gw, b.gw):
			return -1
		case betterGateway(b.gw, a.gw):
			return 1
		default:
			return bytes.Compare(a.mac[:], b.mac[:])
		}
	})

	out := make([]MAC, len(all))
	for i := range all {
		out[i] = all[i].mac
	}

	return out
}

// betterGateway reports whether a has a better link than b. Throughput
// decides first (BATMAN_V); TQ breaks ties and decides under BATMAN_IV,
// where throughput is zero.
func betterGateway(a, b *BatmanGateway) bool {
	if a.Throughput != b.Throughput {
		return a.Throughput > b.Throughput
	}

	return a.TQ > b.TQ
}

// GatewayAsker sends GW_REQ to a gateway and returns its answer.
// *Requester satisfies it through RequesterAsker.
type GatewayAsker interface {
	AskGateway(ctx context.Context, gw MAC) (*mindv1.GatewayResponse, error)
}

// RequesterAsker asks gateways through a Requester.
type RequesterAsker struct{ R *Requester }

// AskGateway sends GW_REQ to gw. It returns ErrGroupMismatch or ErrNoReply
// as Requester.Do does.
func (a RequesterAsker) AskGateway(ctx context.Context, gw MAC) (*mindv1.GatewayResponse, error) {
	resp, err := a.R.Do(ctx, gw, TypeGatewayRequest, &mindv1.GatewayRequest{})
	if err != nil {
		return nil, err
	}

	body, ok := resp.Body.(*mindv1.GatewayResponse)
	if !ok {
		return nil, ErrBodyType
	}

	return body, nil
}

// GatewayAnswer is a gateway's answer as the follower uses it.
type GatewayAnswer struct {
	// At is when the answer arrived, on the local monotonic clock.
	At       time.Time
	IPv4     netip.Addr
	Hostname string
	// DNS are the servers to use; the gateway's own address when it named
	// none.
	DNS           []netip.Addr
	ConfigVersion uint32
}

// FollowerDeps are the gateway follower's side effects.
type FollowerDeps struct {
	// Gateways reads batctl gwj.
	Gateways func(ctx context.Context) ([]BatmanGateway, error)
	// Ask sends GW_REQ.
	Ask GatewayAsker
	// Route points the default route on iface at gw (network.ReplaceDefaultRoute,
	// which writes nothing when the route is already in place).
	Route func(gw net.IP, iface string) error
	// DNS sets the mesh interface's DNS servers (see UCIDNS.Set).
	DNS func(servers []netip.Addr) error
	// Clock times the caches and the jitter; nil means SystemClock.
	Clock Clock
	// Rand draws the 0-2 s jitter; nil means no jitter (tests).
	Rand io.Reader
	// Group returns the node's current group (Keyring.Group); nil means no
	// group. When it changes, the follower forgets every answer and skip
	// mark, which were learned in the old scope.
	Group func() meshgroup.GroupID
	// Log reports route and DNS failures.
	Log zerolog.Logger
	// Interface is the interface the default route goes on (br-ahwlan).
	Interface string
}

// FollowerStatus is the follower's current choice.
type FollowerStatus struct {
	Answer  GatewayAnswer
	Gateway MAC
	// Following is false until a gateway has answered.
	Following bool
}

// GatewayFollower keeps a non-gateway node's default route and DNS on the
// best gateway of its own group (spec section 3, Gateway lookup). Poll
// runs on one goroutine; Status may be read from any.
type GatewayFollower struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	deps FollowerDeps

	// Poll state, touched only by Poll's goroutine.
	notMine map[MAC]time.Time // until when a GROUP_MISMATCH gateway is skipped
	silent  map[MAC]time.Time // until when a silent gateway is skipped
	cache   map[MAC]GatewayAnswer
	routeIP netip.Addr        // next hop last given to Route
	dnsSet  []netip.Addr      // servers last applied through DNS
	group   meshgroup.GroupID // group the state above was learned in

	mu      sync.Mutex // protects the fields below
	current MAC
	answer  GatewayAnswer
	follows bool
}

// NewGatewayFollower builds a follower.
func NewGatewayFollower(deps FollowerDeps) (*GatewayFollower, error) {
	if deps.Gateways == nil || deps.Ask == nil || deps.Route == nil || deps.DNS == nil {
		return nil, errors.New("mind: gateway follower: missing dependency")
	}

	if deps.Interface == "" {
		return nil, errors.New("mind: gateway follower: no interface")
	}

	if deps.Clock == nil {
		deps.Clock = SystemClock{}
	}

	return &GatewayFollower{
		deps:    deps,
		notMine: make(map[MAC]time.Time),
		silent:  make(map[MAC]time.Time),
		cache:   make(map[MAC]GatewayAnswer),
	}, nil
}

// Status returns the gateway being followed.
func (f *GatewayFollower) Status() FollowerStatus {
	f.mu.Lock()
	defer f.mu.Unlock()

	return FollowerStatus{Gateway: f.current, Answer: f.answer, Following: f.follows}
}

// Poll runs one round. A gateway (self is true when this node is in
// gw_mode server) routes itself and does nothing. Otherwise it reads gwj,
// forgets answers from gateways that left it, and walks the gateways in
// RankGateways order, skipping those marked not-my-group or silent:
//
//   - The first with an answer younger than GatewayAnswerLifetime is
//     applied at once. If it is the gateway already followed, that is all;
//     if the follower has just switched to it, the answer is refreshed
//     after the jitter, right after being applied.
//   - Without a fresh answer, the gateway is asked (after the jitter when
//     the follower is switching to it). An answer is cached and applied.
//   - GROUP_MISMATCH marks the gateway not-my-group for NotMyGroup and
//     moves to the next one at once; no reply marks it silent for
//     SilentGatewaySkip and moves on. Either drops its cached answer.
//
// With no gateway of its own group reachable, the node keeps its last
// route and DNS. A send failure (no socket) ends the round with the error,
// changing nothing.
func (f *GatewayFollower) Poll(ctx context.Context, self bool) error {
	if self {
		return nil
	}

	gws, err := f.deps.Gateways(ctx)
	if err != nil {
		return fmt.Errorf("mind: read gateways: %w", err)
	}

	f.regroup()

	order := RankGateways(gws)
	f.prune(f.deps.Clock.Now(), order)

	current := f.Status().Gateway

	for _, gw := range order {
		if f.skipped(gw) {
			continue
		}

		switching := gw != current
		ans, fresh := f.fresh(gw)

		if fresh {
			f.apply(gw, ans)

			if !switching {
				return nil
			}
		}

		if switching {
			if err := f.jitter(ctx); err != nil {
				return err
			}
		}

		next, askErr := f.ask(ctx, gw)

		switch {
		case askErr == nil:
			f.apply(gw, next)

			return nil
		case ctx.Err() != nil:
			return fmt.Errorf("mind: gateway follower: %w", ctx.Err())
		case errors.Is(askErr, ErrGroupMismatch):
			f.notMine[gw] = f.deps.Clock.Now().Add(NotMyGroup)
		case errors.Is(askErr, ErrNoReply), errors.Is(askErr, ErrBadGatewayAnswer):
			f.silent[gw] = f.deps.Clock.Now().Add(SilentGatewaySkip)
		default:
			return askErr
		}
	}

	return nil
}

// ask sends GW_REQ and caches a usable answer. On any failure the cached
// answer from gw is dropped: it stopped answering, or is not in our group.
func (f *GatewayFollower) ask(ctx context.Context, gw MAC) (GatewayAnswer, error) {
	resp, err := f.deps.Ask.AskGateway(ctx, gw)
	if err == nil {
		var ans GatewayAnswer

		ans, err = answerFrom(resp, f.deps.Clock.Now())
		if err == nil {
			// A different address or config_version simply replaces the
			// old answer.
			f.cache[gw] = ans

			return ans, nil
		}
	}

	delete(f.cache, gw)

	return GatewayAnswer{}, err
}

func answerFrom(resp *mindv1.GatewayResponse, now time.Time) (GatewayAnswer, error) {
	ip, ok := netip.AddrFromSlice(resp.GetIpv4())
	if !ok || !ip.Is4() || !usableHop(ip) {
		return GatewayAnswer{}, ErrBadGatewayAnswer
	}

	ans := GatewayAnswer{At: now, IPv4: ip, Hostname: resp.GetHostname(), ConfigVersion: resp.GetConfigVersion()}

	for _, b := range resp.GetDnsServers() {
		if d, dnsOK := netip.AddrFromSlice(b); dnsOK && usableHop(d) {
			ans.DNS = append(ans.DNS, d)
		}
	}

	if len(ans.DNS) == 0 {
		ans.DNS = []netip.Addr{ip}
	}

	return ans, nil
}

func usableHop(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// apply follows gw with ans. The default route is re-asserted every round
// through Route, which writes nothing when the kernel route is already in
// place, so a route lost to a netifd reload comes back within one poll.
// DNS goes to UCI only when the servers change.
func (f *GatewayFollower) apply(gw MAC, ans GatewayAnswer) {
	if err := f.deps.Route(net.IP(ans.IPv4.AsSlice()), f.deps.Interface); err != nil {
		f.deps.Log.Error().Err(err).Str("gateway", gw.String()).Str("via", ans.IPv4.String()).Msg("mind: set default route")
	} else if f.routeIP != ans.IPv4 {
		f.routeIP = ans.IPv4
		f.deps.Log.Info().Str("gateway", gw.String()).Str("via", ans.IPv4.String()).Str("hostname", ans.Hostname).
			Msg("mind: default route follows gateway")
	}

	if !slices.Equal(f.dnsSet, ans.DNS) {
		if err := f.deps.DNS(ans.DNS); err != nil {
			f.deps.Log.Error().Err(err).Str("gateway", gw.String()).Msg("mind: set DNS")
		} else {
			f.dnsSet = slices.Clone(ans.DNS)
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.current, f.answer, f.follows = gw, ans, true
}

// regroup drops the cached answers and skip marks when the node's group
// has changed since the last round. An answer or GROUP_MISMATCH from the
// old scope says nothing about the new one: without this a node that has
// just joined a group would keep routing through another group's gateway
// until its answer aged out, and skip its own group's gateways for
// NotMyGroup. The gateway being followed is then asked again, in the new
// scope, this round.
func (f *GatewayFollower) regroup() {
	var g meshgroup.GroupID
	if f.deps.Group != nil {
		g = f.deps.Group()
	}

	if g == f.group {
		return
	}

	f.group = g
	clear(f.cache)
	clear(f.notMine)
	clear(f.silent)
}

func (f *GatewayFollower) skipped(gw MAC) bool {
	_, notMine := f.notMine[gw]
	_, silent := f.silent[gw]

	return notMine || silent
}

func (f *GatewayFollower) fresh(gw MAC) (GatewayAnswer, bool) {
	ans, ok := f.cache[gw]
	if !ok {
		return GatewayAnswer{}, false
	}

	return ans, f.deps.Clock.Now().Sub(ans.At) < GatewayAnswerLifetime
}

// prune expires the skip marks and drops the answers of gateways no
// longer in gwj, which also bounds the maps by the gwj size.
func (f *GatewayFollower) prune(now time.Time, inGWJ []MAC) {
	for _, m := range []map[MAC]time.Time{f.notMine, f.silent} {
		var expired []MAC

		for gw, until := range m {
			if !now.Before(until) {
				expired = append(expired, gw)
			}
		}

		for _, gw := range expired {
			delete(m, gw)
		}
	}

	var gone []MAC

	for gw := range f.cache {
		if !slices.Contains(inGWJ, gw) {
			gone = append(gone, gw)
		}
	}

	for _, gw := range gone {
		delete(f.cache, gw)
	}
}

// jitter waits a random 0-GatewayJitter, drawn from deps.Rand.
func (f *GatewayFollower) jitter(ctx context.Context) error {
	if f.deps.Rand == nil {
		return nil
	}

	var b [8]byte
	if _, err := io.ReadFull(f.deps.Rand, b[:]); err != nil {
		return fmt.Errorf("mind: jitter: %w", err)
	}

	d := time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(GatewayJitter+1)) //nolint:gosec // bounded by GatewayJitter
	if d == 0 {
		return nil
	}

	t := f.deps.Clock.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("mind: jitter: %w", ctx.Err())
	case <-t.C():
		return nil
	}
}

// UCIDNS writes the mesh interface's DNS servers to UCI network.<section>.dns,
// committing only when the value changes.
type UCIDNS struct {
	Reader  network.ConfigReader
	Section string
}

// Set writes servers as a space-separated network.<section>.dns option
// (netifd accepts a list there), unless UCI already holds that value.
//
// The reader is reloaded from disk first. A go-uci tree caches each config
// it has loaded and Commit writes the whole cached file back, so without
// the reload a long-lived reader would compare against stale values and
// revert whatever another writer (the setup wizard, the address claimant)
// changed in /etc/config/network since.
func (u UCIDNS) Set(servers []netip.Addr) error {
	if err := u.Reader.ReloadConfig(); err != nil {
		return fmt.Errorf("mind: reload network config: %w", err)
	}

	parts := make([]string, len(servers))
	for i, s := range servers {
		parts[i] = s.String()
	}

	want := strings.Join(parts, " ")

	if cur, ok := u.Reader.Get("network", u.Section, "dns"); ok && strings.Join(cur, " ") == want {
		return nil
	}

	if err := network.SetNetworkDNSWithReader(u.Section, want, u.Reader); err != nil {
		return fmt.Errorf("mind: set DNS: %w", err)
	}

	return nil
}

// ClaimHolder reports the address slot this node holds with an
// acknowledged claim. The claims role (piece 4) satisfies it.
type ClaimHolder interface {
	HeldClaim() (space Space, slot uint32, ok bool)
}

// GatewayResponderDeps are what the gateway responder reads.
type GatewayResponderDeps struct {
	// Claims reports the held slot; nil means none is held, so the gate
	// stays closed.
	Claims ClaimHolder
	// DHCPConfigured reads openmanetd.config.dhcpconfigured.
	DHCPConfigured func() (bool, error)
	// Addrs lists the interface's addresses in kernel order.
	Addrs func(ifname string) ([]netip.Addr, error)
	// Hostname returns the node's hostname.
	Hostname func() (string, error)
	// ConfigVersion is sent as config_version; nil sends 0. A change makes
	// followers drop their cached answer.
	ConfigVersion func() uint32
	// Interface is the mesh bridge (br-ahwlan).
	Interface string
	// Subnet maps slots to addresses.
	Subnet Subnet
}

// GatewayResponder answers GW_REQ on a gateway. It answers only when every
// gate is open: gw_mode server, an acknowledged claim, dhcpconfigured set,
// and the interface's first IPv4 address equal to the held slot's address
// (today's ALFRED publish gates plus the claim). A gateway still on its
// wizard bootstrap address therefore never hands it out; a closed gate
// sends nothing, so followers treat the gateway as silent.
//
// The gates are read by Refresh on the manager's poll, not per request,
// so Handle does no I/O. It is safe for concurrent use.
type GatewayResponder struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	deps GatewayResponderDeps

	mu     sync.Mutex // protects the fields below
	answer *mindv1.GatewayResponse
	closed string
}

// NewGatewayResponder builds a gateway responder with every gate closed.
func NewGatewayResponder(deps GatewayResponderDeps) (*GatewayResponder, error) {
	if deps.DHCPConfigured == nil || deps.Addrs == nil || deps.Hostname == nil || deps.Interface == "" {
		return nil, errors.New("mind: gateway responder: missing dependency")
	}

	return &GatewayResponder{deps: deps, closed: "not refreshed"}, nil
}

// Closed returns why the responder is not answering, or "" when it is.
func (g *GatewayResponder) Closed() string {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.closed
}

// Refresh re-reads the gates; gateway is whether batman-adv is in gw_mode
// server. It returns an error only when a gate could not be read, and the
// responder then stops answering until a refresh succeeds.
func (g *GatewayResponder) Refresh(gateway bool) error {
	answer, closed, err := g.build(gateway)

	g.mu.Lock()
	defer g.mu.Unlock()

	g.answer, g.closed = answer, closed

	return err
}

func (g *GatewayResponder) build(gateway bool) (*mindv1.GatewayResponse, string, error) {
	if !gateway {
		return nil, "not in gw_mode server", nil
	}

	if g.deps.Claims == nil {
		return nil, "no claim held", nil
	}

	space, slot, held := g.deps.Claims.HeldClaim()
	if !held {
		return nil, "no claim held", nil
	}

	// Gateways keep their own G0-G127 range (spec, Address slots). A node
	// slot held when gw_mode turned to server is renumbered by the claims
	// role; until then the gateway does not hand out its node address.
	if space != SpaceGateway {
		return nil, "held slot is not a gateway slot", nil
	}

	configured, err := g.deps.DHCPConfigured()
	if err != nil {
		return nil, "dhcpconfigured unreadable", fmt.Errorf("mind: gateway gate: %w", err)
	}

	if !configured {
		return nil, "dhcpconfigured not set", nil
	}

	want, err := g.deps.Subnet.Address(space, slot)
	if err != nil {
		return nil, "held slot has no address", fmt.Errorf("mind: gateway gate: %w", err)
	}

	addrs, err := g.deps.Addrs(g.deps.Interface)
	if err != nil {
		return nil, "interface addresses unreadable", fmt.Errorf("mind: gateway gate: %w", err)
	}

	// "First address" is the first IPv4 address: the kernel may list an
	// IPv6 address first, which ALFRED's gate then refused outright.
	i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() })
	if i < 0 || addrs[i].Unmap() != want {
		return nil, g.deps.Interface + " first IPv4 address is not the slot address", nil
	}

	hostname, err := g.deps.Hostname()
	if err != nil {
		hostname = ""
	}

	hostname = trimHostname(hostname)

	var version uint32
	if g.deps.ConfigVersion != nil {
		version = g.deps.ConfigVersion()
	}

	ip := want.As4()

	return &mindv1.GatewayResponse{
		Hostname:      hostname,
		Ipv4:          ip[:],
		DnsServers:    [][]byte{ip[:]}, // the gateway runs dnsmasq, as ALFRED clients assumed
		ConfigVersion: version,
	}, "", nil
}

// trimHostname makes a hostname fit GatewayResponse.hostname: valid UTF-8
// (proto3 strings must be, or encoding the answer fails on every request)
// and at most maxHostnameLen bytes, cut on a rune boundary.
func trimHostname(h string) string {
	h = strings.ToValidUTF8(h, "")
	if len(h) <= maxHostnameLen {
		return h
	}

	n := maxHostnameLen
	for n > 0 && !utf8.RuneStart(h[n]) {
		n--
	}

	return h[:n]
}

// Handle answers GW_REQ with the refreshed answer, or sends nothing while
// a gate is closed. It is a HandlerFunc.
func (g *GatewayResponder) Handle(_ context.Context, _ Request) (Reply, error) {
	g.mu.Lock()
	answer := g.answer
	g.mu.Unlock()

	if answer == nil {
		return Reply{}, nil
	}

	// answer is never mutated after Refresh stores it, so workers may
	// encode it concurrently.
	return Reply{Type: TypeGatewayResponse, Body: answer}, nil
}
