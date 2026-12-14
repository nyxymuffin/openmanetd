package mind_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

// claimEnv is a mesh of claimants and rendezvous stores on one fake clock
// and one in-memory claim network.
type claimEnv struct {
	clock  *fakeClock
	net    *fakeClaimNet
	subnet mind.Subnet
	log    zerolog.Logger // the claimants' logger
}

func newClaimEnv(t *testing.T) *claimEnv {
	t.Helper()

	return &claimEnv{clock: newFakeClock(), net: newFakeClaimNet(), subnet: testSubnet(t), log: zerolog.Nop()}
}

// testClaimer is one node with a claimant.
type testClaimer struct {
	input    *fakeClaimInput
	ren      *fakeRenumberer
	mark     *fakeRenumberMark
	store    *mind.ClaimStore
	claimant *mind.Claimant
	mac      mind.MAC
}

func (n *testClaimer) check(t *testing.T) {
	t.Helper()

	require.NoError(t, n.claimant.Check(t.Context()))
}

// node adds a node with a claimant; marked starts it inside a renumber
// hold.
func (e *claimEnv) node(t *testing.T, mac mind.MAC, in mind.ClaimInput, marked bool) *testClaimer {
	t.Helper()

	store := mind.NewClaimStore(mac, e.subnet, e.clock.Now, e.net.Notify)
	store.SetOriginators(in.Originators)

	n := &testClaimer{
		mac:   mac,
		input: &fakeClaimInput{in: in},
		ren:   &fakeRenumberer{},
		mark:  &fakeRenumberMark{marked: marked},
		store: store,
	}

	c, err := mind.NewClaimant(mind.ClaimantDeps{
		Input:    n.input.Input,
		Sender:   e.net.Sender(mac),
		Store:    store,
		Renumber: n.ren,
		Mark:     n.mark,
		Clock:    e.clock,
		Log:      e.log,
		Subnet:   e.subnet,
		Self:     mac,
		Boot:     mind.BootID{mac[5]},
	})
	require.NoError(t, err)

	n.claimant = c
	e.net.Add(mac, &fakeClaimNode{store: store, claimant: c, boot: mind.BootID{mac[5]}})

	return n
}

// rendezvous adds a node that only answers claims.
func (e *claimEnv) rendezvous(mac mind.MAC, origs ...mind.MAC) *mind.ClaimStore {
	store := mind.NewClaimStore(mac, e.subnet, e.clock.Now, e.net.Notify)
	store.SetOriginators(origs)
	e.net.Add(mac, &fakeClaimNode{store: store, boot: mind.BootID{mac[5]}})

	return store
}

func slotAddr(t *testing.T, s mind.Subnet, space mind.Space, slot uint32) netip.Addr {
	t.Helper()

	a, err := s.Address(space, slot)
	require.NoError(t, err)

	return a
}

func firstChoice(t *testing.T, space mind.Space, mac mind.MAC) uint32 {
	t.Helper()

	s, err := mind.FirstChoice(space, mac)
	require.NoError(t, err)

	return s
}

func nextChoice(t *testing.T, space mind.Space, lost uint32, mac mind.MAC) uint32 {
	t.Helper()

	s, err := mind.NextChoice(space, lost, mac)
	require.NoError(t, err)

	return s
}

func claimFor(t *testing.T, s mind.Subnet, space mind.Space, slot uint32, established bool, counter uint64) *mindv1.Claim {
	t.Helper()

	ip := slotAddr(t, s, space, slot).As4()

	return &mindv1.Claim{Space: mindv1.SlotSpace(space), Slot: slot, Ipv4: ip[:], Established: established, Counter: counter}
}

// Test node MACs: P1-P3 sort below A.
func macA() mind.MAC  { return mind.MAC{2, 0, 0, 0, 0, 0x0a} }
func macP1() mind.MAC { return mind.MAC{2, 0, 0, 0, 0, 0x01} }
func macP2() mind.MAC { return mind.MAC{2, 0, 0, 0, 0, 0x02} }
func macP3() mind.MAC { return mind.MAC{2, 0, 0, 0, 0, 0x03} }

func TestClaimStore_winnerRules(t *testing.T) {
	e := newClaimEnv(t)
	low, high, est := macP1(), macP2(), macA()
	store := e.rendezvous(macP3(), low, high, est)

	ack, err := store.Record(high, mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 7, false, 1))
	require.NoError(t, err)
	assert.Equal(t, mindv1.ClaimStatus_CLAIM_STATUS_OK, ack.GetStatus())

	// A lower joining MAC takes the slot; the earlier winner gets a notice.
	ack, err = store.Record(low, mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 7, false, 1))
	require.NoError(t, err)
	assert.Equal(t, mindv1.ClaimStatus_CLAIM_STATUS_OK, ack.GetStatus())
	require.Len(t, e.net.Notices(high), 1)
	assert.Equal(t, low[:], e.net.Notices(high)[0].GetWinnerMac())
	assert.Equal(t, uint32(7), e.net.Notices(high)[0].GetSlot())

	// The loser re-claims and is told who won.
	ack, err = store.Record(high, mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 7, false, 2))
	require.NoError(t, err)
	assert.Equal(t, mindv1.ClaimStatus_CLAIM_STATUS_CONFLICT, ack.GetStatus())
	assert.Equal(t, low[:], ack.GetWinnerMac())
	assert.Len(t, e.net.Notices(high), 1, "no notice for a claimant answered CONFLICT")

	// An established claimant beats a joining one whatever the MACs.
	ack, err = store.Record(est, mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 7, true, 1))
	require.NoError(t, err)
	assert.Equal(t, mindv1.ClaimStatus_CLAIM_STATUS_OK, ack.GetStatus())
	assert.Len(t, e.net.Notices(low), 1)
	assert.Equal(t, []mind.MAC{est, low, high}, store.Claimants(mind.SpaceNode, 7))
}

func TestClaimStore_drops(t *testing.T) {
	e := newClaimEnv(t)
	store := e.rendezvous(macP3(), macP1())

	t.Run("not an originator", func(t *testing.T) {
		_, err := store.Record(macP2(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 1))
		require.ErrorIs(t, err, mind.ErrClaimNotOriginator)
	})

	t.Run("own claim needs no originator entry", func(t *testing.T) {
		_, err := store.Record(macP3(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 9, false, 1))
		require.NoError(t, err)
	})

	t.Run("wrong address", func(t *testing.T) {
		c := claimFor(t, e.subnet, mind.SpaceNode, 1, false, 1)
		c.Ipv4 = []byte{10, 41, 254, 9}
		_, err := store.Record(macP1(), mind.BootID{1}, c)
		require.ErrorIs(t, err, mind.ErrClaimAddress)
	})

	t.Run("lower counter from the same boot", func(t *testing.T) {
		_, err := store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 5))
		require.NoError(t, err)
		_, err = store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 2, false, 4))
		require.ErrorIs(t, err, mind.ErrClaimStale)
		_, err = store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 5))
		require.NoError(t, err, "a retry repeats the counter")
	})

	t.Run("replaced boot", func(t *testing.T) {
		_, err := store.Record(macP1(), mind.BootID{2}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 1))
		require.NoError(t, err, "a new boot starts its counter again")
		_, err = store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 99))
		require.ErrorIs(t, err, mind.ErrClaimStale)

		e.clock.Advance(mind.ClaimantExpiry)
		_, err = store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 99))
		require.NoError(t, err, "a replaced boot is forgotten after ClaimantExpiry")
	})

	assert.Equal(t, uint64(4), store.Dropped())
}

func TestClaimStore_oneSlotPerMACAndExpiry(t *testing.T) {
	e := newClaimEnv(t)
	store := e.rendezvous(macP3(), macP1(), macP2())

	_, err := store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 1, false, 1))
	require.NoError(t, err)
	_, err = store.Record(macP1(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 2, false, 2))
	require.NoError(t, err)
	assert.Empty(t, store.Claimants(mind.SpaceNode, 1), "a new claim replaces the old one")
	assert.Equal(t, []mind.MAC{macP1()}, store.Claimants(mind.SpaceNode, 2))

	_, err = store.Record(macP2(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 2, false, 1))
	require.NoError(t, err)

	e.clock.Advance(mind.ClaimantExpiry - time.Second)
	ack, err := store.Record(macP2(), mind.BootID{1}, claimFor(t, e.subnet, mind.SpaceNode, 2, false, 2))
	require.NoError(t, err)
	assert.Equal(t, mindv1.ClaimStatus_CLAIM_STATUS_CONFLICT, ack.GetStatus())

	e.clock.Advance(time.Second)
	store.Prune()
	assert.Equal(t, []mind.MAC{macP2()}, store.Claimants(mind.SpaceNode, 2), "the silent winner is forgotten")
}

func TestClaimStore_handle(t *testing.T) {
	e := newClaimEnv(t)
	store := e.rendezvous(macP3(), macP1())

	reply, err := store.Handle(t.Context(), mind.Request{
		Header: mind.Header{Src: macP1(), Boot: mind.BootID{1}},
		Body:   claimFor(t, e.subnet, mind.SpaceGateway, 3, false, 1),
	})
	require.NoError(t, err)
	assert.Equal(t, mind.TypeClaimAck, reply.Type)
	ack, ok := reply.Body.(*mindv1.ClaimAck)
	require.True(t, ok)
	assert.Equal(t, mindv1.SlotSpace_SLOT_SPACE_GATEWAY, ack.GetSpace())

	_, err = store.Handle(t.Context(), mind.Request{Header: mind.Header{Src: macP1()}, Body: &mindv1.LinkRequest{}})
	require.ErrorIs(t, err, mind.ErrBodyType)
}

// TestClaimant_joinsAndRenumbers covers the three ways a node renumbers
// once: from the wizard's bootstrap address, from an out-of-range ALFRED
// address, and from a node address after turning gateway.
func TestClaimant_joinsAndRenumbers(t *testing.T) {
	cases := []struct {
		name  string
		in    mind.ClaimInput
		space mind.Space
	}{
		{name: "wizard bootstrap", in: mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.9")}, space: mind.SpaceNode},
		{name: "out of range", in: mind.ClaimInput{Address: netip.MustParseAddr("10.41.200.7"), Configured: true}, space: mind.SpaceNode},
		{name: "gateway on a node address", in: mind.ClaimInput{Address: netip.MustParseAddr("10.41.1.5"), Configured: true, Gateway: true}, space: mind.SpaceGateway},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newClaimEnv(t)
			e.rendezvous(macP1(), macA(), macP2())
			e.rendezvous(macP2(), macA(), macP1())

			tc.in.Originators = []mind.MAC{macP1(), macP2()}
			a := e.node(t, macA(), tc.in, false)
			want := firstChoice(t, tc.space, macA())

			a.check(t)
			assert.Empty(t, e.net.Claims(macA()), "a joining node waits for the join settle")

			e.clock.Advance(mind.JoinSettleUp)
			a.check(t)

			first := e.net.Claims(macA())
			require.Len(t, first, 2, "claims at both other nodes")

			for _, c := range first {
				assert.Equal(t, mindv1.SlotSpace(tc.space), c.claim.GetSpace())
				assert.Equal(t, want, c.claim.GetSlot())
				assert.False(t, c.claim.GetEstablished())
			}

			space, slot, held := a.claimant.HeldClaim()
			assert.True(t, held)
			assert.Equal(t, tc.space, space)
			assert.Equal(t, want, slot)
			assert.Empty(t, a.ren.Calls(), "no renumber before the confirm round")

			e.clock.Advance(mind.ConfirmDelayMin - time.Second)
			a.check(t)
			assert.Len(t, e.net.Claims(macA()), 2, "the confirm round waits 5-15 s")

			e.clock.Advance(time.Second)
			a.check(t)
			assert.Len(t, e.net.Claims(macA()), 4)
			assert.Equal(t, []slotCall{{space: tc.space, slot: want}}, a.ren.Calls())

			sets, _ := a.mark.Counts()
			assert.Zero(t, sets, "a join or a space switch is not a lost address: no renumber hold")

			e.clock.Advance(mind.ClaimCheck)
			a.check(t)
			assert.Len(t, e.net.Claims(macA()), 4, "nothing more once the slot is applied")
		})
	}
}

func TestClaimant_settleWaitsForQuietTable(t *testing.T) {
	e := newClaimEnv(t)
	e.rendezvous(macP1(), macA(), macP2(), macP3())
	e.rendezvous(macP2(), macA(), macP1(), macP3())
	e.rendezvous(macP3(), macA(), macP1(), macP2())

	a := e.node(t, macA(), mind.ClaimInput{Originators: []mind.MAC{macP1()}}, false)

	e.clock.Advance(mind.JoinSettleUp - mind.ClaimCheck)
	a.check(t) // P1 first seen now
	e.clock.Advance(mind.ClaimCheck)
	a.input.Set(mind.ClaimInput{Originators: []mind.MAC{macP1(), macP2()}})
	a.check(t) // up 60 s, but P2 is new
	assert.Empty(t, e.net.Claims(macA()))

	e.clock.Advance(mind.JoinSettleQuiet - time.Second)
	a.check(t)
	assert.Empty(t, e.net.Claims(macA()))

	e.clock.Advance(time.Second)
	a.check(t)
	assert.NotEmpty(t, e.net.Claims(macA()))
}

func TestClaimant_establishedKeepsItsAddress(t *testing.T) {
	e := newClaimEnv(t)
	e.rendezvous(macP1(), macA(), macP2())
	e.rendezvous(macP2(), macA(), macP1())

	a := e.node(t, macA(), mind.ClaimInput{
		Address: netip.MustParseAddr("10.41.1.5"), Configured: true, Originators: []mind.MAC{macP1(), macP2()},
	}, false)

	a.check(t) // no join settle for an established node

	claims := e.net.Claims(macA())
	require.Len(t, claims, 2)
	assert.Equal(t, uint32(4), claims[0].claim.GetSlot())
	assert.True(t, claims[0].claim.GetEstablished())

	space, slot, held := a.claimant.HeldClaim()
	assert.True(t, held)
	assert.Equal(t, mind.SpaceNode, space)
	assert.Equal(t, uint32(4), slot)

	e.clock.Advance(mind.ClaimCheck)
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 2, "no claim between refreshes")

	e.clock.Advance(mind.ClaimRefresh)
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 4, "re-claims at both on the refresh")
	assert.Empty(t, a.ren.Calls())

	reply, err := a.claimant.HandleLink(t.Context(), mind.Request{})
	require.NoError(t, err)

	link, ok := reply.Body.(*mindv1.LinkResponse)
	require.True(t, ok)
	assert.Equal(t, uint32(4), link.GetSlot().GetNumber())
	assert.Equal(t, mindv1.SlotSpace_SLOT_SPACE_NODE, link.GetSlot().GetSpace())
}

func TestClaimant_joiningYieldsToEstablished(t *testing.T) {
	e := newClaimEnv(t)
	x, y := macP1(), macA() // X holds Y's first choice
	f := firstChoice(t, mind.SpaceNode, y)

	all := []mind.MAC{x, y, macP3()}
	others := func(self mind.MAC) []mind.MAC {
		var out []mind.MAC

		for _, m := range all {
			if m != self {
				out = append(out, m)
			}
		}

		return out
	}

	e.rendezvous(macP3(), others(macP3())...)
	xn := e.node(t, x, mind.ClaimInput{
		Address: slotAddr(t, e.subnet, mind.SpaceNode, f), Configured: true, Originators: others(x),
	}, false)
	yn := e.node(t, y, mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: others(y)}, false)

	xn.check(t)
	yn.check(t) // starts the join settle
	e.clock.Advance(mind.JoinSettleUp)
	yn.check(t)

	assert.Equal(t, []mind.MAC{x}, e.net.LinkRequests(), "the yield is confirmed with the winner")

	space, slot, held := yn.claimant.HeldClaim()
	assert.True(t, held)
	assert.Equal(t, mind.SpaceNode, space)
	assert.Equal(t, nextChoice(t, mind.SpaceNode, f, y), slot, "a joining node moves to its next choice")

	_, xSlot, xHeld := xn.claimant.HeldClaim()
	assert.True(t, xHeld)
	assert.Equal(t, f, xSlot)
}

// TestClaimant_thirdTargetDoesNotBlockYield covers a joining claimant
// ranked in the pair of its slot while the holder ranks outside it. The
// holder claims only at the pair, so the third-ranked target, which the
// claimant also claims at, never learns of the holder and answers OK for
// ever. That OK must not hold the yield back: the pair members agree on
// the winner, and the winner confirms the slot.
func TestClaimant_thirdTargetDoesNotBlockYield(t *testing.T) {
	e := newClaimEnv(t)

	pool := make([]mind.MAC, 0, 16)
	for i := range byte(16) {
		pool = append(pool, mind.MAC{2, 0, 0, 0, 1, i})
	}

	// Find a claimant ranked in the pair of its first choice among the
	// pool; the rest of the order picks the roles.
	var (
		c      mind.MAC
		slot   uint32
		ranked []mind.MAC
	)

	for i := range byte(64) {
		c = mind.MAC{2, 0, 0, 0, 2, i}
		slot = firstChoice(t, mind.SpaceNode, c)
		ranked = mind.Rank(mind.SpaceNode, slot, c, pool)

		if ranked[0] == c || ranked[1] == c {
			break
		}
	}

	require.Contains(t, ranked[:2], c, "no claimant in the pair of its first choice")

	var others []mind.MAC

	for _, m := range ranked {
		if m != c {
			others = append(others, m)
		}
	}

	// x is the other pair member, third is the third-ranked target, h
	// the holder ranked fourth: its pair is {c, x}.
	x, third, h := others[0], others[1], others[2]
	all := []mind.MAC{c, x, third, h}
	without := func(self mind.MAC) []mind.MAC {
		out := make([]mind.MAC, 0, len(all)-1)

		for _, m := range all {
			if m != self {
				out = append(out, m)
			}
		}

		return out
	}

	e.rendezvous(x, without(x)...)
	thirdStore := e.rendezvous(third, without(third)...)
	cn := e.node(t, c, mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: without(c)}, false)
	hn := e.node(t, h, mind.ClaimInput{
		Address: slotAddr(t, e.subnet, mind.SpaceNode, slot), Configured: true, Originators: without(h),
	}, false)

	hn.check(t)
	cn.check(t) // starts the join settle
	e.clock.Advance(mind.JoinSettleUp)
	cn.check(t)

	assert.NotContains(t, thirdStore.Claimants(mind.SpaceNode, slot), h, "the holder never claims at the third target")

	assert.Equal(t, []mind.MAC{h}, e.net.LinkRequests(), "the yield is confirmed with the winner")

	_, cSlot, _ := cn.claimant.HeldClaim()
	assert.Equal(t, nextChoice(t, mind.SpaceNode, slot, cn.mac), cSlot, "the claimant moves on despite the third target's OK")

	_, hSlot, hHeld := hn.claimant.HeldClaim()
	assert.True(t, hHeld)
	assert.Equal(t, slot, hSlot)
}

// establishedPair sets up X and Y both established on one slot, X with
// the lower MAC, and a third node.
func establishedPair(t *testing.T, e *claimEnv, yMarked bool) (*testClaimer, *testClaimer, uint32) {
	t.Helper()

	const slot = 40

	x, y := macP1(), macA()
	addr := slotAddr(t, e.subnet, mind.SpaceNode, slot)

	e.rendezvous(macP3(), x, y)
	xn := e.node(t, x, mind.ClaimInput{Address: addr, Configured: true, Originators: []mind.MAC{y, macP3()}}, false)
	yn := e.node(t, y, mind.ClaimInput{Address: addr, Configured: true, Originators: []mind.MAC{x, macP3()}}, yMarked)

	return xn, yn, slot
}

func TestClaimant_establishedLoserRenumbers(t *testing.T) {
	e := newClaimEnv(t)
	xn, yn, _ := establishedPair(t, e, false)

	xn.check(t)
	yn.check(t)

	_, _, xHeld := xn.claimant.HeldClaim()
	assert.True(t, xHeld, "the lower MAC keeps the slot")

	_, ySlot, _ := yn.claimant.HeldClaim()
	assert.Equal(t, firstChoice(t, mind.SpaceNode, yn.mac), ySlot, "the loser claims its first choice")

	e.clock.Advance(mind.ConfirmDelayMin)
	yn.check(t)
	assert.Equal(t, []slotCall{{space: mind.SpaceNode, slot: firstChoice(t, mind.SpaceNode, yn.mac)}}, yn.ren.Calls())
	assert.Empty(t, xn.ren.Calls())

	sets, clears := yn.mark.Counts()
	assert.Equal(t, 1, sets, "a yield marks the renumber hold before the reboot")
	assert.Zero(t, clears)
}

// TestClaimant_establishedLoserOnFirstChoiceMovesOn covers an established
// node whose configured slot is its own first choice: jumping there would
// claim the slot it just lost, so it moves to its next choice.
func TestClaimant_establishedLoserOnFirstChoiceMovesOn(t *testing.T) {
	e := newClaimEnv(t)
	x, y := macP1(), macA()
	slot := firstChoice(t, mind.SpaceNode, y)
	addr := slotAddr(t, e.subnet, mind.SpaceNode, slot)

	e.rendezvous(macP3(), x, y)
	xn := e.node(t, x, mind.ClaimInput{Address: addr, Configured: true, Originators: []mind.MAC{y, macP3()}}, false)
	yn := e.node(t, y, mind.ClaimInput{Address: addr, Configured: true, Originators: []mind.MAC{x, macP3()}}, false)

	xn.check(t)
	yn.check(t)

	_, ySlot, _ := yn.claimant.HeldClaim()
	assert.Equal(t, nextChoice(t, mind.SpaceNode, slot, y), ySlot)
}

func TestClaimant_failedYieldRenumberClearsMark(t *testing.T) {
	e := newClaimEnv(t)
	xn, yn, _ := establishedPair(t, e, false)
	yn.ren.SetErr(errors.New("uci locked"))

	xn.check(t)
	yn.check(t)
	e.clock.Advance(mind.ConfirmDelayMin)
	require.Error(t, yn.claimant.Check(t.Context()))
	require.Len(t, yn.ren.Calls(), 1)

	sets, clears := yn.mark.Counts()
	assert.Equal(t, 1, sets)
	assert.Equal(t, 1, clears, "the mark does not outlive a renumber that failed")
}

// alertLog collects a claimant's log entries.
type alertLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *alertLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.buf.Write(p) //nolint:wrapcheck // an io.Writer passes its buffer's result through
}

// Alerts counts the error entries with alert=true.
func (l *alertLog) Alerts(t *testing.T) int {
	t.Helper()

	l.mu.Lock()
	defer l.mu.Unlock()

	n := 0

	for line := range strings.Lines(l.buf.String()) {
		var entry struct {
			Level string `json:"level"`
			Alert bool   `json:"alert"`
		}

		require.NoError(t, json.Unmarshal([]byte(line), &entry))

		if entry.Level == "error" && entry.Alert {
			n++
		}
	}

	return n
}

func TestClaimant_renumberHoldRaisesAlertAndWaits(t *testing.T) {
	e := newClaimEnv(t)
	logs := &alertLog{}
	e.log = zerolog.New(logs)
	xn, yn, slot := establishedPair(t, e, true)

	xn.check(t)
	yn.check(t)

	_, ySlot, yHeld := yn.claimant.HeldClaim()
	assert.False(t, yHeld)
	assert.Equal(t, slot, ySlot, "inside the hold the loser keeps its address")
	assert.Equal(t, 1, logs.Alerts(t), "a loss inside the hold raises an operator alert")

	asked := len(e.net.LinkRequests())

	e.clock.Advance(mind.ClaimCheck)
	yn.check(t)
	e.clock.Advance(mind.ClaimRefresh)
	xn.check(t)
	yn.check(t)

	_, ySlot, _ = yn.claimant.HeldClaim()
	assert.Equal(t, slot, ySlot)
	assert.Empty(t, yn.ren.Calls())
	assert.Equal(t, 1, logs.Alerts(t), "the alert is raised once per hold, not at every check")
	assert.Len(t, e.net.LinkRequests(), asked, "the winner is not asked again inside the hold once alerted")

	e.clock.Advance(mind.RenumberHold - mind.ClaimRefresh - mind.ClaimCheck)
	xn.check(t)
	yn.check(t)

	_, clears := yn.mark.Counts()
	assert.Equal(t, 1, clears, "the mark is cleared when the hold ends")

	_, ySlot, _ = yn.claimant.HeldClaim()
	assert.Equal(t, firstChoice(t, mind.SpaceNode, yn.mac), ySlot, "after the hold the loser renumbers")
	assert.Equal(t, 1, logs.Alerts(t))
}

func TestClaimant_noAlertOutsideHold(t *testing.T) {
	e := newClaimEnv(t)
	logs := &alertLog{}
	e.log = zerolog.New(logs)
	xn, yn, _ := establishedPair(t, e, false)

	xn.check(t)
	yn.check(t)
	assert.Zero(t, logs.Alerts(t), "a first loss renumbers without an alert")
}

func TestClaimant_noYieldWithoutWinnerConfirmation(t *testing.T) {
	e := newClaimEnv(t)
	xn, yn, slot := establishedPair(t, e, false)
	e.net.SetLink(xn.mac, &mindv1.LinkResponse{}) // the named winner holds nothing (yet)

	xn.check(t)
	yn.check(t)

	_, ySlot, _ := yn.claimant.HeldClaim()
	assert.Equal(t, slot, ySlot)
	assert.Len(t, e.net.LinkRequests(), 1)

	e.clock.Advance(mind.ClaimCheck - time.Second)
	yn.check(t)
	assert.Len(t, e.net.LinkRequests(), 1, "the winner is asked at most once per claim check")

	e.clock.Advance(time.Second)
	yn.check(t)
	assert.Len(t, e.net.LinkRequests(), 2, "the winner is asked again while the conflict lasts, not only on new answers")
	assert.Empty(t, yn.ren.Calls())

	_, ySlot, _ = yn.claimant.HeldClaim()
	assert.Equal(t, slot, ySlot, "still not yielding")

	// The winner finishes its first round and now reports the slot: the
	// next check yields, well before the refresh.
	e.net.SetLink(xn.mac, nil)
	e.clock.Advance(mind.ClaimCheck)
	yn.check(t)

	_, ySlot, _ = yn.claimant.HeldClaim()
	assert.Equal(t, firstChoice(t, mind.SpaceNode, yn.mac), ySlot)
}

// TestClaimant_conflictRestartsConfirm covers a non-OK answer between the
// two rounds: the renumber then needs two fresh consecutive all-OK rounds.
func TestClaimant_conflictRestartsConfirm(t *testing.T) {
	e := newClaimEnv(t)
	e.rendezvous(macP1(), macA(), macP2())
	p2 := e.rendezvous(macP2(), macA(), macP1(), macP3())

	a := e.node(t, macA(), mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.9"), Originators: []mind.MAC{macP1(), macP2()}}, false)
	want := firstChoice(t, mind.SpaceNode, macA())

	a.check(t)
	e.clock.Advance(mind.JoinSettleUp)
	a.check(t) // first round: OK at both

	// A lower joining MAC claims the slot at P2 only: the confirm round
	// comes back OK at P1 and CONFLICT at P2.
	_, err := p2.Record(macP3(), mind.BootID{3}, claimFor(t, e.subnet, mind.SpaceNode, want, false, 1))
	require.NoError(t, err)

	e.clock.Advance(mind.ConfirmDelayMin)
	a.check(t)
	assert.Empty(t, a.ren.Calls(), "a mixed confirm round does not renumber")

	// The rival moves on; the refresh round is all OK, but it is only a
	// first round again.
	_, err = p2.Record(macP3(), mind.BootID{3}, claimFor(t, e.subnet, mind.SpaceNode, want+1, false, 2))
	require.NoError(t, err)

	e.clock.Advance(mind.ClaimRefresh)
	a.check(t)
	assert.Empty(t, a.ren.Calls(), "one OK round after a conflict is not enough")

	e.clock.Advance(mind.ConfirmDelayMin)
	a.check(t)
	assert.Equal(t, []slotCall{{space: mind.SpaceNode, slot: want}}, a.ren.Calls())
}

func TestClaimant_silentRendezvousIsReplaced(t *testing.T) {
	e := newClaimEnv(t)
	origs := []mind.MAC{macP1(), macP2(), macP3()}

	for _, m := range origs {
		e.rendezvous(m, macA(), macP1(), macP2(), macP3())
	}

	const slot = 4

	rv := mind.RendezvousFor(mind.SpaceNode, slot, macA(), origs)
	dead := rv.Targets[0]
	e.net.SetSilent(dead)

	var live []mind.MAC

	for _, m := range origs {
		if m != dead {
			live = append(live, m)
		}
	}

	replaced := mind.RendezvousFor(mind.SpaceNode, slot, macA(), live)

	a := e.node(t, macA(), mind.ClaimInput{
		Address: slotAddr(t, e.subnet, mind.SpaceNode, slot), Configured: true, Originators: origs,
	}, false)
	a.check(t)

	sent := map[mind.MAC]int{}
	for _, c := range e.net.Claims(macA()) {
		sent[c.dst]++
	}

	for _, m := range replaced.Targets {
		assert.Equal(t, 1, sent[m], "claimed at %s", m)
	}

	assert.Equal(t, 1, sent[dead])

	_, _, held := a.claimant.HeldClaim()
	assert.True(t, held)

	e.clock.Advance(mind.ClaimCheck)
	a.check(t)
	assert.Equal(t, 1, countTo(e.net.Claims(macA()), dead), "a silent node stays out for SilentRetry")
}

// TestClaimant_silentRendezvousComesBack covers a pair member that did not
// answer, such as a store that drops claims from a node it does not list
// yet: it is claimed at again after SilentRetry, long before the refresh,
// so two rivals that each missed it cannot both hold the slot until then.
func TestClaimant_silentRendezvousComesBack(t *testing.T) {
	e := newClaimEnv(t)
	origs := []mind.MAC{macP1(), macP2(), macP3()}

	for _, m := range origs {
		e.rendezvous(m, macA(), macP1(), macP2(), macP3())
	}

	const slot = 4

	dead := mind.RendezvousFor(mind.SpaceNode, slot, macA(), origs).Targets[0]
	e.net.SetSilent(dead)

	a := e.node(t, macA(), mind.ClaimInput{
		Address: slotAddr(t, e.subnet, mind.SpaceNode, slot), Configured: true, Originators: origs,
	}, false)
	a.check(t)
	require.Equal(t, 1, countTo(e.net.Claims(macA()), dead))

	e.clock.Advance(mind.SilentRetry - mind.ClaimCheck)
	a.check(t)
	assert.Equal(t, 1, countTo(e.net.Claims(macA()), dead), "still out inside SilentRetry")

	for elapsed := mind.SilentRetry - mind.ClaimCheck; elapsed < mind.SilentRetry+mind.ClaimJitter+mind.ClaimCheck; elapsed += mind.ClaimCheck {
		e.clock.Advance(mind.ClaimCheck)
		a.check(t)
	}

	assert.Equal(t, 2, countTo(e.net.Claims(macA()), dead), "claimed at again after SilentRetry, before the refresh")
}

func countTo(calls []claimCall, dst mind.MAC) int {
	n := 0

	for _, c := range calls {
		if c.dst == dst {
			n++
		}
	}

	return n
}

func TestClaimant_reclaimsOnBootChangeAndNotice(t *testing.T) {
	e := newClaimEnv(t)
	e.rendezvous(macP1(), macA(), macP2())
	e.rendezvous(macP2(), macA(), macP1())

	a := e.node(t, macA(), mind.ClaimInput{
		Address: netip.MustParseAddr("10.41.1.5"), Configured: true, Originators: []mind.MAC{macP1(), macP2()},
	}, false)
	a.check(t)
	require.Len(t, e.net.Claims(macA()), 2)

	a.claimant.ObserveBoot(macP1(), mind.BootID{1}) // first sighting
	a.claimant.ObserveBoot(macP3(), mind.BootID{1}) // not a rendezvous member
	a.claimant.ObserveBoot(macP3(), mind.BootID{2})
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 2)

	a.claimant.ObserveBoot(macP1(), mind.BootID{2}) // P1 restarted and lost its records
	a.check(t)
	assert.Equal(t, 2, countTo(e.net.Claims(macA()), macP1()))
	assert.Equal(t, 1, countTo(e.net.Claims(macA()), macP2()))

	a.claimant.ObserveBoot(macP1(), mind.BootID{1}) // a replayed or forged header flips it back
	a.check(t)
	assert.Equal(t, 2, countTo(e.net.Claims(macA()), macP1()), "boot-change re-claims are coalesced per claim check")

	e.clock.Advance(mind.ClaimCheck)
	a.check(t)
	assert.Equal(t, 3, countTo(e.net.Claims(macA()), macP1()), "the pending boot change is acted on at the next check")

	p2 := macP2()
	other := &mindv1.ClaimNotice{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 5, WinnerMac: p2[:]}
	a.claimant.OnNotice(macP2(), other)
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 4, "a notice for another slot is ignored")

	mine := &mindv1.ClaimNotice{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 4, WinnerMac: p2[:]}
	a.claimant.OnNotice(macP2(), mine)
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 6, "a notice re-claims at both")

	a.claimant.OnNotice(macP2(), mine)
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 6, "notices within a claim check are coalesced")

	e.clock.Advance(mind.ClaimCheck)
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 8, "the pending notice is acted on at the next check")
}

func TestClaimant_provisionalWhenAlone(t *testing.T) {
	e := newClaimEnv(t)
	a := e.node(t, macA(), mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3")}, false)
	want := firstChoice(t, mind.SpaceNode, macA())

	e.clock.Advance(mind.JoinSettleUp)
	a.check(t)

	assert.Empty(t, e.net.Claims(macA()))

	_, _, held := a.claimant.HeldClaim()
	assert.False(t, held, "a provisional choice is not held")
	assert.Equal(t, []mind.MAC{macA()}, a.store.Claimants(mind.SpaceNode, want), "recorded locally")

	e.rendezvous(macP1(), macA())
	a.input.Set(mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: []mind.MAC{macP1()}})
	a.check(t)
	assert.Len(t, e.net.Claims(macA()), 1, "claims as soon as a peer appears")
}

func TestClaimant_gatewayModeSwitchesSpace(t *testing.T) {
	e := newClaimEnv(t)
	e.rendezvous(macP1(), macA(), macP2())
	e.rendezvous(macP2(), macA(), macP1())

	in := mind.ClaimInput{Address: netip.MustParseAddr("10.41.1.5"), Configured: true, Originators: []mind.MAC{macP1(), macP2()}}
	a := e.node(t, macA(), in, false)

	a.check(t)
	e.clock.Advance(mind.JoinSettleUp)

	in.Gateway = true
	a.input.Set(in)
	a.check(t)

	space, slot, _ := a.claimant.HeldClaim()
	assert.Equal(t, mind.SpaceGateway, space)
	assert.Equal(t, firstChoice(t, mind.SpaceGateway, macA()), slot)

	last := e.net.Claims(macA())
	assert.Equal(t, mindv1.SlotSpace_SLOT_SPACE_GATEWAY, last[len(last)-1].claim.GetSpace())
}

func TestClaimant_renumberFailureRetries(t *testing.T) {
	e := newClaimEnv(t)
	e.rendezvous(macP1(), macA())

	a := e.node(t, macA(), mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: []mind.MAC{macP1()}}, false)
	a.ren.SetErr(errors.New("uci locked"))

	a.check(t)
	e.clock.Advance(mind.JoinSettleUp)
	a.check(t)
	e.clock.Advance(mind.ConfirmDelayMin)
	require.Error(t, a.claimant.Check(t.Context()))
	require.Len(t, a.ren.Calls(), 1)

	a.ren.SetErr(nil)
	e.clock.Advance(time.Minute - time.Second)
	a.check(t)
	assert.Len(t, a.ren.Calls(), 1)

	e.clock.Advance(time.Second)
	a.check(t)
	assert.Len(t, a.ren.Calls(), 2)
}

func TestClaimant_inputErrorSkipsCheck(t *testing.T) {
	e := newClaimEnv(t)
	a := e.node(t, macA(), mind.ClaimInput{}, false)
	a.input.err = errors.New("batctl")

	require.Error(t, a.claimant.Check(t.Context()))
}

// TestClaimant_inputErrorStillRefreshesOriginators covers the rendezvous
// role while this node's own claim input cannot be read: the store's
// originator table still follows batctl oj.
func TestClaimant_inputErrorStillRefreshesOriginators(t *testing.T) {
	e := newClaimEnv(t)
	a := e.node(t, macA(), mind.ClaimInput{Originators: []mind.MAC{macP1()}}, false)

	claim := claimFor(t, e.subnet, mind.SpaceNode, 9, false, 1)
	_, err := a.store.Record(macP2(), mind.BootID{2}, claim)
	require.ErrorIs(t, err, mind.ErrClaimNotOriginator)

	a.input.Set(mind.ClaimInput{Originators: []mind.MAC{macP1(), macP2()}, OriginatorsRead: true})
	a.input.SetErr(errors.New("no IPv4 on br-ahwlan yet"))
	require.Error(t, a.claimant.Check(t.Context()))

	_, err = a.store.Record(macP2(), mind.BootID{2}, claim)
	require.NoError(t, err, "P2 joined the table though the claim input failed")
}

// runClaimant runs n's claimant until the test ends.
func runClaimant(t *testing.T, n *testClaimer) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())

	var wg sync.WaitGroup

	wg.Go(func() { n.claimant.Run(ctx) })

	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
}

// waitChecks waits until n's claimant has read its input calls times and
// armed its next timer.
func waitChecks(t *testing.T, e *claimEnv, n *testClaimer, calls int) {
	t.Helper()

	require.Eventually(t, func() bool { return n.input.Calls() >= calls }, 5*time.Second, time.Millisecond)
	e.clock.BlockUntil(t, 1)
	assert.Equal(t, calls, n.input.Calls(), "no check ran without its timer")
}

// TestClaimant_runWakeScheduling drives Run on the fake clock: a check
// that stops early sleeps ClaimCheck however stale its deadlines are, and
// one that planned sleeps until its next deadline.
func TestClaimant_runWakeScheduling(t *testing.T) {
	t.Run("input error", func(t *testing.T) {
		e := newClaimEnv(t)
		e.rendezvous(macP1(), macA())
		a := e.node(t, macA(), mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: []mind.MAC{macP1()}}, false)
		a.input.SetErr(errors.New("batctl"))

		runClaimant(t, a)
		waitChecks(t, e, a, 1)
		assert.Equal(t, []time.Duration{mind.ClaimCheck}, e.clock.Deadlines())

		e.clock.Advance(mind.ClaimCheck)
		waitChecks(t, e, a, 2)
		assert.Equal(t, []time.Duration{mind.ClaimCheck}, e.clock.Deadlines())
	})

	t.Run("peers vanish with the confirm round overdue", func(t *testing.T) {
		e := newClaimEnv(t)
		e.rendezvous(macP1(), macA())
		in := mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: []mind.MAC{macP1()}}
		a := e.node(t, macA(), in, false)

		a.check(t)
		e.clock.Advance(mind.JoinSettleUp)
		a.check(t) // first round OK: the confirm round is due in 5 s

		e.clock.Advance(mind.ConfirmDelayMax)

		in.Originators = nil
		a.input.Set(in)

		runClaimant(t, a)
		waitChecks(t, e, a, 3)
		assert.Equal(t, []time.Duration{mind.ClaimCheck}, e.clock.Deadlines())
		assert.Empty(t, a.ren.Calls())
	})

	t.Run("input error with the confirm round overdue", func(t *testing.T) {
		e := newClaimEnv(t)
		e.rendezvous(macP1(), macA())
		a := e.node(t, macA(), mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: []mind.MAC{macP1()}}, false)

		a.check(t)
		e.clock.Advance(mind.JoinSettleUp)
		a.check(t) // first round OK: the confirm round is due in 5 s

		e.clock.Advance(mind.ConfirmDelayMax)
		a.input.SetErr(errors.New("no IPv4 on br-ahwlan yet"))

		runClaimant(t, a)
		waitChecks(t, e, a, 3)
		assert.Equal(t, []time.Duration{mind.ClaimCheck}, e.clock.Deadlines(), "an overdue deadline the check could not act on does not spin")
	})

	t.Run("planned check sleeps to its deadline", func(t *testing.T) {
		e := newClaimEnv(t)
		e.rendezvous(macP1(), macA())
		a := e.node(t, macA(), mind.ClaimInput{Address: netip.MustParseAddr("10.41.254.3"), Originators: []mind.MAC{macP1()}}, false)

		a.check(t)
		e.clock.Advance(mind.JoinSettleUp)

		runClaimant(t, a)
		waitChecks(t, e, a, 2)
		assert.Equal(t, []time.Duration{mind.ConfirmDelayMin}, e.clock.Deadlines(), "wakes for the confirm round")

		e.clock.Advance(mind.ConfirmDelayMin)
		waitChecks(t, e, a, 3)
		assert.Len(t, a.ren.Calls(), 1)
		assert.Equal(t, []time.Duration{mind.ClaimCheck}, e.clock.Deadlines(), "an applied slot sleeps a whole claim check")
	})
}

func TestNewClaimant_validates(t *testing.T) {
	_, err := mind.NewClaimant(mind.ClaimantDeps{})
	require.Error(t, err)
}
