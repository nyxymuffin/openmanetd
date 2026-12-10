package mind_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/mind"
)

// claimDeps returns manager deps for an established node with the claims
// role on. checks receives a value at the start of every claim check.
func claimDeps(t *testing.T, self mind.MAC, addr string, peers []mind.MAC, hub *fakeHub, checks chan<- struct{}) mind.Deps {
	t.Helper()

	deps := baseDeps(t, self, newFakeClock(), newFakeNode())
	tr := hub.Open(self)
	deps.Listen = func(string) (mind.Transport, error) { return tr, nil }
	deps.Addrs = func(string) ([]netip.Addr, error) { return addrs(addr), nil }
	deps.Renumber = &fakeRenumberer{}
	deps.RenumberMark = &fakeRenumberMark{}
	deps.Originators = func(context.Context) ([]mind.MAC, error) {
		select {
		case checks <- struct{}{}:
		default:
		}

		return peers, nil
	}

	return deps
}

// peerPort is a bare MIND node on the hub: a requester whose replies are
// delivered by a reader goroutine.
func peerPort(t *testing.T, hub *fakeHub, self mind.MAC) *mind.Requester {
	t.Helper()

	req, err := mind.NewRequester(mind.RequesterConfig{
		Keys: &mind.Keyring{}, Rand: &counterReader{n: 0x40}, Clock: newFakeClock(), Self: self, Boot: mind.BootID{4},
	})
	require.NoError(t, err)

	tr := hub.Open(self)
	req.SetTransport(tr)

	var wg sync.WaitGroup

	wg.Go(func() {
		buf := make([]byte, mind.MaxFrameLen)

		for {
			n, readErr := tr.ReadFrame(buf)
			if readErr != nil {
				return
			}

			if h, _, parseErr := mind.ParseHeader(buf[:n]); parseErr == nil {
				req.Deliver(h, append([]byte(nil), buf[:n]...))
			}
		}
	})

	t.Cleanup(func() {
		_ = tr.Close() // stops the reader

		wg.Wait()
	})

	return req
}

// TestManager_claimsEndToEnd runs two established nodes' managers over an
// in-memory bridge: each claims its slot at the other, both hold their
// slots, LINK_REQ reports the held slot, and a CLAIM_NOTICE arriving on
// the socket makes the claimant re-check at once.
func TestManager_claimsEndToEnd(t *testing.T) {
	hub := newFakeHub()
	a, b, x := mustMAC(t, "02:00:00:00:00:0a"), mustMAC(t, "02:00:00:00:00:0b"), mustMAC(t, "02:00:00:00:00:0c")

	aChecks := make(chan struct{}, 1) // the latest claim check; earlier ones are dropped
	bChecks := make(chan struct{}, 1)

	am, err := mind.New(true, claimDeps(t, a, "10.41.1.1", []mind.MAC{b}, hub, aChecks))
	require.NoError(t, err)
	bm, err := mind.New(true, claimDeps(t, b, "10.41.1.2", []mind.MAC{a}, hub, bChecks))
	require.NoError(t, err)
	require.NotNil(t, am.Claimant())
	require.NotNil(t, am.ClaimStore())

	runManager(t, am)
	runManager(t, bm)

	held := func(m *mind.Manager, want uint32) func() bool {
		return func() bool {
			space, slot, ok := m.Claimant().HeldClaim()

			return ok && space == mind.SpaceNode && slot == want
		}
	}

	assert.Eventually(t, held(am, 0), 5*time.Second, time.Millisecond)
	assert.Eventually(t, held(bm, 1), 5*time.Second, time.Millisecond)
	assert.Eventually(t, func() bool {
		got := bm.ClaimStore().Claimants(mind.SpaceNode, 0)

		return len(got) == 1 && got[0] == a
	}, 5*time.Second, time.Millisecond, "B records A's claim")

	peer := peerPort(t, hub, x)

	resp, err := peer.Do(t.Context(), a, mind.TypeLinkRequest, &mindv1.LinkRequest{})
	require.NoError(t, err)

	link, ok := resp.Body.(*mindv1.LinkResponse)
	require.True(t, ok)
	assert.Equal(t, uint32(0), link.GetSlot().GetNumber())

	// Drain the check signals, then send A a notice for its slot: A
	// re-checks without its clock moving.
	select {
	case <-aChecks:
	default:
	}

	require.NoError(t, peer.Notify(a, &mindv1.ClaimNotice{
		Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 0, WinnerMac: x[:],
	}))

	select {
	case <-aChecks:
	case <-time.After(5 * time.Second): // a safety net, not a test delay
		t.Fatal("no claim check after the notice")
	}
}

func TestManager_claimsRoleOffWithoutOriginators(t *testing.T) {
	m, err := mind.New(true, baseDeps(t, mustMAC(t, "02:00:00:00:00:01"), newFakeClock(), newFakeNode()))
	require.NoError(t, err)
	assert.Nil(t, m.Claimant())
	assert.Nil(t, m.ClaimStore())
}

func TestRequester_notify(t *testing.T) {
	f := newRequesterFixture(t, nil, nil)

	require.ErrorIs(t, f.req.Notify(f.self, &mindv1.ClaimNotice{}), mind.ErrBadTarget)

	n := &mindv1.ClaimNotice{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 3, WinnerMac: f.gw[:]}
	require.NoError(t, f.req.Notify(f.gw, n))

	written := f.tr.Written()
	require.Len(t, written, 1)

	h, body, err := mind.ParseHeader(written[0])
	require.NoError(t, err)
	assert.Equal(t, mind.TypeClaimNotice, h.Type)
	assert.Equal(t, mind.ScopeMesh, h.Scope)
	assert.Equal(t, f.gw, h.Dst)

	got := &mindv1.ClaimNotice{}
	require.NoError(t, got.UnmarshalVT(body))
	assert.Equal(t, uint32(3), got.GetSlot())

	f.req.SetTransport(nil)
	require.ErrorIs(t, f.req.Notify(f.gw, n), mind.ErrNoTransport)
}

// TestManager_claimInputErrorKeepsOriginators covers a configured node
// whose mesh interface has no IPv4 yet: its claim check is skipped, but
// its rendezvous store still learns the originators, so it answers other
// nodes' claims rather than dropping them all.
func TestManager_claimInputErrorKeepsOriginators(t *testing.T) {
	hub := newFakeHub()
	a, b := mustMAC(t, "02:00:00:00:00:0a"), mustMAC(t, "02:00:00:00:00:0b")

	checks := make(chan struct{}, 1) // the latest claim check
	deps := claimDeps(t, a, "10.41.1.1", []mind.MAC{b}, hub, checks)
	deps.Addrs = func(string) ([]netip.Addr, error) { return nil, nil } // dhcpconfigured, no IPv4 yet

	m, err := mind.New(true, deps)
	require.NoError(t, err)

	runManager(t, m)

	subnet := testSubnet(t)
	counter := uint64(0)

	assert.Eventually(t, func() bool {
		counter++
		_, recErr := m.ClaimStore().Record(b, mind.BootID{2}, claimFor(t, subnet, mind.SpaceNode, 9, false, counter))

		return recErr == nil
	}, 5*time.Second, time.Millisecond, "B is in the store's originator table")

	_, _, held := m.Claimant().HeldClaim()
	assert.False(t, held, "the claim check itself was skipped")
}
