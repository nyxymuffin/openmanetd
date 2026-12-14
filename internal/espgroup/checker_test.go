package espgroup_test

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

func nodeA() netip.Addr  { return netip.MustParseAddr("10.41.0.1") }
func nodeB() netip.Addr  { return netip.MustParseAddr("10.41.3.7") }
func nodeC() netip.Addr  { return netip.MustParseAddr("10.41.9.9") }
func group1() netip.Addr { return netip.MustParseAddr("239.192.41.1") }
func t0() time.Time      { return time.UnixMilli(1765281600000) }

func announce(src, dst netip.Addr, spi uint32, at time.Time) espgroup.Message {
	return espgroup.Message{
		Kind: espgroup.KindAnnounce, Group: testGID(),
		Src: src, Dst: dst, SPI: spi, TimeMs: espgroup.UnixMs(at),
	}
}

func request(src, dst netip.Addr, spi uint32, at time.Time) espgroup.Message {
	m := announce(src, dst, spi, at)
	m.Kind = espgroup.KindRequest

	return m
}

func TestChecker_announceRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		msg  espgroup.Message
		from netip.Addr
		want error
	}{
		"request kind":      {msg: request(nodeA(), nodeB(), 0x100, t0()), from: nodeA(), want: espgroup.ErrWrongKind},
		"source mismatch":   {msg: announce(nodeA(), nodeB(), 0x100, t0()), from: nodeC(), want: espgroup.ErrSourceMismatch},
		"own announce":      {msg: announce(nodeB(), group1(), 0x100, t0()), from: nodeB(), want: espgroup.ErrOwnFrame},
		"other unicast dst": {msg: announce(nodeA(), nodeC(), 0x100, t0()), from: nodeA(), want: espgroup.ErrNotForUs},
		"stale past":        {msg: announce(nodeA(), nodeB(), 0x100, t0().Add(-espgroup.FreshnessWindow-time.Millisecond)), from: nodeA(), want: espgroup.ErrStale},
		"reserved SPI":      {msg: announce(nodeA(), nodeB(), 0xff, t0()), from: nodeA(), want: espgroup.ErrReservedSPI},
		"stale future":      {msg: announce(nodeA(), nodeB(), 0x100, t0().Add(espgroup.FreshnessWindow+time.Millisecond)), from: nodeA(), want: espgroup.ErrStale},
		"absurd timestamp": {
			msg:  espgroup.Message{Kind: espgroup.KindAnnounce, Src: nodeA(), Dst: nodeB(), SPI: 0x100, TimeMs: ^uint64(0)},
			from: nodeA(), want: espgroup.ErrStale,
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := espgroup.NewChecker(nodeB(), 16)
			_, err := c.Announce(tc.msg, tc.from, t0())
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestChecker_announceEdgeOfWindow(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	got, err := c.Announce(announce(nodeA(), nodeB(), 0x100, t0().Add(-espgroup.FreshnessWindow)), nodeA(), t0())
	require.NoError(t, err)
	assert.Equal(t, espgroup.Install, got.Verdict)
}

func TestChecker_announceLifecycle(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	got, err := c.Announce(announce(nodeA(), group1(), 0x100, t0()), nodeA(), t0())
	require.NoError(t, err)
	assert.Equal(t, espgroup.Accepted{Verdict: espgroup.Install}, got)

	_, err = c.Announce(announce(nodeA(), group1(), 0x100, t0()), nodeA(), t0())
	require.ErrorIs(t, err, espgroup.ErrOldTimestamp, "replayed announce")

	_, err = c.Announce(announce(nodeA(), group1(), 0x200, t0().Add(-time.Second)), nodeA(), t0())
	require.ErrorIs(t, err, espgroup.ErrOldTimestamp, "older announce with a new SPI")

	got, err = c.Announce(announce(nodeA(), group1(), 0x100, t0().Add(5*time.Second)), nodeA(), t0().Add(5*time.Second))
	require.NoError(t, err)
	assert.Equal(t, espgroup.Accepted{Verdict: espgroup.Refresh}, got)

	got, err = c.Announce(announce(nodeA(), group1(), 0x300, t0().Add(6*time.Second)), nodeA(), t0().Add(6*time.Second))
	require.NoError(t, err)
	assert.Equal(t, espgroup.Accepted{Verdict: espgroup.Replace, OldSPI: 0x100}, got)

	spi, ok := c.Inbound(nodeA(), group1())
	assert.True(t, ok)
	assert.Equal(t, uint32(0x300), spi)

	// The replaced SPI is free again for another sender to the same group.
	got, err = c.Announce(announce(nodeC(), group1(), 0x100, t0().Add(6*time.Second)), nodeC(), t0().Add(6*time.Second))
	require.NoError(t, err)
	assert.Equal(t, espgroup.Install, got.Verdict)
}

func TestChecker_spiCollision(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	_, err := c.Announce(announce(nodeA(), group1(), 0x100, t0()), nodeA(), t0())
	require.NoError(t, err)

	_, err = c.Announce(announce(nodeC(), group1(), 0x100, t0()), nodeC(), t0())
	require.ErrorIs(t, err, espgroup.ErrSPICollision)

	// The same SPI to another destination is a different SA.
	_, err = c.Announce(announce(nodeC(), nodeB(), 0x100, t0()), nodeC(), t0())
	require.NoError(t, err)

	// Once the first sender's SA is forgotten the SPI can be taken.
	c.Forget(nodeA(), group1())

	_, ok := c.Inbound(nodeA(), group1())
	assert.False(t, ok)

	_, err = c.Announce(announce(nodeC(), group1(), 0x100, t0()), nodeC(), t0())
	assert.NoError(t, err)
}

func TestChecker_tableFull(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 1)

	_, err := c.Announce(announce(nodeA(), group1(), 0x100, t0()), nodeA(), t0())
	require.NoError(t, err)

	_, err = c.Announce(announce(nodeC(), group1(), 0x200, t0()), nodeC(), t0())
	require.ErrorIs(t, err, espgroup.ErrTableFull)

	// A known flow can still be refreshed and replaced.
	got, err := c.Announce(announce(nodeA(), group1(), 0x300, t0().Add(time.Second)), nodeA(), t0().Add(time.Second))
	require.NoError(t, err)
	assert.Equal(t, espgroup.Replace, got.Verdict)
}

func TestChecker_requestRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		msg  espgroup.Message
		from netip.Addr
		want error
	}{
		"announce kind":   {msg: announce(nodeA(), nodeB(), 0x100, t0()), from: nodeA(), want: espgroup.ErrWrongKind},
		"source mismatch": {msg: request(nodeA(), nodeB(), 0x100, t0()), from: nodeC(), want: espgroup.ErrSourceMismatch},
		"own request":     {msg: request(nodeB(), group1(), 0x100, t0()), from: nodeB(), want: espgroup.ErrOwnFrame},
		"stale":           {msg: request(nodeA(), nodeB(), 0x100, t0().Add(-time.Minute)), from: nodeA(), want: espgroup.ErrStale},
	} {
		t.Run(name, func(t *testing.T) {
			c := espgroup.NewChecker(nodeB(), 16)
			assert.ErrorIs(t, c.Request(tc.msg, tc.from, t0()), tc.want)
		})
	}
}

func TestChecker_answerRate(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	require.NoError(t, c.AllowAnswer(nodeA(), group1(), t0()))
	require.ErrorIs(t, c.AllowAnswer(nodeA(), group1(), t0().Add(espgroup.AnswerGap-time.Millisecond)), espgroup.ErrRateLimited)

	// Another requester or destination has its own gap.
	require.NoError(t, c.AllowAnswer(nodeC(), group1(), t0()))
	require.NoError(t, c.AllowAnswer(nodeA(), nodeB(), t0()))

	assert.NoError(t, c.AllowAnswer(nodeA(), group1(), t0().Add(espgroup.AnswerGap)))
}

func TestChecker_requestDoesNotTakeAnswerSlot(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 1)

	// Requests the caller then finds no SA for must not use up the table.
	for range 5 {
		require.NoError(t, c.Request(request(nodeA(), group1(), 0x100, t0()), nodeA(), t0()))
	}

	assert.NoError(t, c.AllowAnswer(nodeC(), group1(), t0()))
}

func TestChecker_answerTableBounded(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 1)

	require.NoError(t, c.AllowAnswer(nodeA(), group1(), t0()))
	require.ErrorIs(t, c.AllowAnswer(nodeC(), group1(), t0()), espgroup.ErrRateLimited)

	// Expired entries are pruned to make room.
	assert.NoError(t, c.AllowAnswer(nodeC(), group1(), t0().Add(espgroup.AnswerGap)))
}

func TestChecker_sameSPINewNonce(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	m := announce(nodeA(), group1(), 0x100, t0())
	_, err := c.Announce(m, nodeA(), t0())
	require.NoError(t, err)

	m.TimeMs++
	m.Nonce[0] = 0x42
	got, err := c.Announce(m, nodeA(), t0())
	require.NoError(t, err)
	assert.Equal(t, espgroup.Accepted{Verdict: espgroup.Replace, OldSPI: 0x100}, got)

	m.TimeMs++
	got, err = c.Announce(m, nodeA(), t0())
	require.NoError(t, err)
	assert.Equal(t, espgroup.Refresh, got.Verdict, "same nonce again is a refresh")
}

func TestChecker_forgetReturnsSPI(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	_, err := c.Announce(announce(nodeA(), group1(), 0x1234, t0()), nodeA(), t0())
	require.NoError(t, err)

	spi, ok := c.Forget(nodeA(), group1())
	assert.True(t, ok)
	assert.Equal(t, uint32(0x1234), spi)

	_, ok = c.Forget(nodeA(), group1())
	assert.False(t, ok)
}

func TestChecker_concurrent(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 1024)

	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)

	for i := range 8 {
		wg.Go(func() {
			src := netip.AddrFrom4([4]byte{10, 41, 1, byte(i + 1)})

			for j := range 50 {
				at := t0().Add(time.Duration(j) * time.Millisecond)
				_, _ = c.Announce(announce(src, group1(), 0x1000+uint32(i), at), src, at) // outcome irrelevant: exercising the lock
				_ = c.Request(request(src, group1(), 0x100, at), src, at)                 // as above
				_ = c.AllowAnswer(src, group1(), at)                                      // as above
				c.Inbound(src, group1())
			}

			c.Forget(src, group1())
		})
	}

	wg.Wait()
}

func TestUnixMs(t *testing.T) {
	assert.Equal(t, uint64(1765281600000), espgroup.UnixMs(t0()))
	assert.Equal(t, uint64(0), espgroup.UnixMs(time.UnixMilli(-5)), "before 1970 clamps to zero")
}

func tunnelAnnounce(src, dst netip.Addr, spi uint32, at time.Time) espgroup.Message {
	m := announce(src, dst, spi, at)
	m.Kind = espgroup.KindAnnounceTunnel

	return m
}

// A node holds a transport SA and a gateway tunnel SA from the same sender
// side by side: neither replaces the other.
func TestChecker_tunnelIsItsOwnFlow(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	got, err := c.Announce(announce(nodeA(), nodeB(), 0x100, t0()), nodeA(), t0())
	require.NoError(t, err)
	assert.Equal(t, espgroup.Install, got.Verdict)

	got, err = c.Announce(tunnelAnnounce(nodeA(), nodeB(), 0x200, t0()), nodeA(), t0())
	require.NoError(t, err)
	assert.Equal(t, espgroup.Accepted{Verdict: espgroup.Install}, got, "not a Replace of the transport SA")

	spi, ok := c.Inbound(nodeA(), nodeB())
	assert.True(t, ok)
	assert.Equal(t, uint32(0x100), spi, "the transport SA is untouched")

	got, err = c.Announce(tunnelAnnounce(nodeA(), nodeB(), 0x300, t0().Add(time.Second)), nodeA(), t0().Add(time.Second))
	require.NoError(t, err)
	assert.Equal(t, espgroup.Accepted{Verdict: espgroup.Replace, OldSPI: 0x200}, got)

	// One SPI names one SA at a destination, whatever its mode.
	_, err = c.Announce(tunnelAnnounce(nodeC(), nodeB(), 0x100, t0()), nodeC(), t0())
	require.ErrorIs(t, err, espgroup.ErrSPICollision)
}

func TestChecker_tunnelUnicastOnly(t *testing.T) {
	c := espgroup.NewChecker(nodeB(), 16)

	_, err := c.Announce(tunnelAnnounce(nodeA(), group1(), 0x100, t0()), nodeA(), t0())
	require.ErrorIs(t, err, espgroup.ErrNotForUs, "a tunnel is never a group SA")

	_, err = c.Announce(tunnelAnnounce(nodeA(), nodeC(), 0x100, t0()), nodeA(), t0())
	require.ErrorIs(t, err, espgroup.ErrNotForUs)
}
