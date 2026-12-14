package espgroup

import (
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func newIdleRun(t *testing.T) *run {
	t.Helper()

	local := netip.MustParseAddr("10.41.0.1")

	return &run{
		log:     zerolog.Nop(),
		local:   local,
		checker: NewChecker(local, maxTx),
		tx:      make(map[txKey]*txSA),
		inbound: make(map[flow]uint32),
		rxIdle:  make(map[flow]idleMark),
	}
}

// TestIdleLimits pins the ordering the replay argument rests on (see
// evictMinIdle): an inbound SA is removed only after every announce that
// could reinstall it has gone stale.
func TestIdleLimits(t *testing.T) {
	if floor := 2*FreshnessWindow + idleSweep; evictMinIdle <= floor || rxIdle <= floor {
		t.Errorf("evictMinIdle %v and rxIdle %v must exceed %v", evictMinIdle, rxIdle, floor)
	}

	if rxIdle <= txIdle+refreshMax {
		t.Errorf("rxIdle %v must exceed txIdle+refreshMax %v", rxIdle, txIdle+refreshMax)
	}
}

func TestIdleMarkTouch(t *testing.T) {
	t0 := time.Unix(1000, 0)

	var m idleMark

	if d := m.touch(1, 5, t0); d != 0 {
		t.Errorf("first touch idle %v, want 0", d)
	}

	if d := m.touch(1, 5, t0.Add(time.Minute)); d != time.Minute {
		t.Errorf("unchanged seq idle %v, want 1m", d)
	}

	if d := m.touch(1, 6, t0.Add(2*time.Minute)); d != 0 {
		t.Errorf("moved seq idle %v, want 0", d)
	}

	if d := m.touch(2, 6, t0.Add(3*time.Minute)); d != 0 {
		t.Errorf("new SPI idle %v, want 0", d)
	}
}

func TestMarkIdle_outbound(t *testing.T) {
	r := newIdleRun(t)
	t0 := time.Unix(1000, 0)
	quiet := netip.MustParseAddr("10.41.0.2")
	busy := netip.MustParseAddr("10.41.0.3")
	gone := netip.MustParseAddr("10.41.0.4")
	pending := netip.MustParseAddr("10.41.0.5")

	r.tx[txKey{dst: quiet}] = &txSA{spi: 0x100, installed: true}
	r.tx[txKey{dst: busy}] = &txSA{spi: 0x200, installed: true}
	r.tx[txKey{dst: gone}] = &txSA{spi: 0x300, installed: true}
	r.tx[txKey{dst: pending}] = &txSA{spi: 0x400, busy: true}

	seqs := map[uint32]uint64{0x100: 7, 0x200: 1, 0x400: 0}

	for i := range 21 { // ten and a half minutes of sweeps
		now := t0.Add(time.Duration(i) * idleSweep)
		seqs[0x200]++

		tx, rx := r.markIdle(now, seqs, nil)
		if len(rx) != 0 {
			t.Fatalf("inbound expired with no inbound SAs: %v", rx)
		}

		if now.Sub(t0) < txIdle && len(tx) != 0 {
			t.Fatalf("expired at %v, before txIdle: %v", now.Sub(t0), tx)
		}

		if now.Sub(t0) >= txIdle {
			if len(tx) != 1 || tx[0] != (txGone{dst: quiet, spi: 0x100}) {
				t.Fatalf("at %v expired %v, want only the quiet SA", now.Sub(t0), tx)
			}

			break
		}
	}

	if _, ok := r.tx[txKey{dst: quiet}]; ok {
		t.Error("the expired SA is still in the table")
	}

	for _, dst := range []netip.Addr{busy, gone, pending} {
		if _, ok := r.tx[txKey{dst: dst}]; !ok {
			t.Errorf("%s was removed: busy, unlisted and installing SAs stay", dst)
		}
	}

	if r.counters.Expired != 1 {
		t.Errorf("Expired = %d, want 1", r.counters.Expired)
	}
}

func TestMarkIdle_inbound(t *testing.T) {
	r := newIdleRun(t)
	t0 := time.Unix(1000, 0)
	quiet := flow{src: netip.MustParseAddr("10.41.0.2"), dst: r.local}
	busy := flow{src: netip.MustParseAddr("10.41.0.3"), dst: r.local}
	stale := flow{src: netip.MustParseAddr("10.41.0.9"), dst: r.local}

	r.inbound[quiet] = 0x100
	r.inbound[busy] = 0x200
	r.rxIdle[stale] = idleMark{active: t0, spi: 0x900} // its SA went another way

	in := map[SAID]uint64{
		{Src: quiet.src, Dst: quiet.dst, SPI: 0x100}: 3,
		{Src: busy.src, Dst: busy.dst, SPI: 0x200}:   3,
	}

	if _, rx := r.markIdle(t0, nil, in); len(rx) != 0 {
		t.Fatalf("first sweep expired %v", rx)
	}

	if _, ok := r.rxIdle[stale]; ok {
		t.Error("an idle mark without an inbound SA was kept")
	}

	in[SAID{Src: busy.src, Dst: busy.dst, SPI: 0x200}] = 4

	_, rx := r.markIdle(t0.Add(rxIdle), nil, in)
	if len(rx) != 1 || rx[0] != (rxGone{f: quiet, spi: 0x100}) {
		t.Fatalf("expired %v, want only the quiet flow", rx)
	}

	if _, ok := r.inbound[quiet]; ok {
		t.Error("the expired flow is still in the inbound table")
	}

	if _, ok := r.inbound[busy]; !ok {
		t.Error("the busy flow was removed")
	}

	if !r.filterDirt {
		t.Error("the unknown-SPI filter was not marked for rebuild")
	}
}

func TestEvictTxLocked(t *testing.T) {
	r := newIdleRun(t)
	now := time.Unix(10000, 0)
	a := netip.MustParseAddr("10.41.0.2")
	b := netip.MustParseAddr("10.41.0.3")
	c := netip.MustParseAddr("10.41.0.4")

	r.tx[txKey{dst: a}] = &txSA{spi: 1, installed: true, idle: idleMark{active: now.Add(-5 * time.Minute), spi: 1}}
	r.tx[txKey{dst: b}] = &txSA{spi: 2, installed: true, idle: idleMark{active: now.Add(-9 * time.Minute), spi: 2}}
	r.tx[txKey{dst: c}] = &txSA{spi: 3, busy: true, made: now.Add(-time.Hour)}

	got, ok := r.evictTxLocked(now)
	if !ok || got != (txGone{dst: b, spi: 2}) {
		t.Fatalf("evicted %v, %v; want the longest idle (b)", got, ok)
	}

	if _, still := r.tx[txKey{dst: b}]; still || r.counters.Evicted != 1 {
		t.Errorf("b still in table %v, Evicted %d", still, r.counters.Evicted)
	}

	// None idle long enough: refuse.
	r.tx[txKey{dst: a}].idle.active = now.Add(-evictMinIdle / 2)
	if got, ok := r.evictTxLocked(now); ok {
		t.Errorf("evicted %v with nothing idle for evictMinIdle", got)
	}

	// Never swept: idleness counts from when it was made.
	d := netip.MustParseAddr("10.41.0.5")
	r.tx[txKey{dst: d}] = &txSA{spi: 4, installed: true, made: now.Add(-time.Hour)}

	if got, ok := r.evictTxLocked(now); !ok || got.dst != d {
		t.Errorf("evicted %v, %v; want the unswept old SA", got, ok)
	}
}

func TestEvictRxLocked(t *testing.T) {
	r := newIdleRun(t)
	now := time.Unix(10000, 0)
	a := flow{src: netip.MustParseAddr("10.41.0.2"), dst: r.local}
	b := flow{src: netip.MustParseAddr("10.41.0.3"), dst: r.local}
	c := flow{src: netip.MustParseAddr("10.41.0.4"), dst: r.local}

	r.inbound[a] = 1
	r.inbound[b] = 2
	r.inbound[c] = 3
	r.rxIdle[a] = idleMark{active: now.Add(-3 * time.Minute), spi: 1}
	r.rxIdle[b] = idleMark{active: now.Add(-10 * time.Minute), spi: 99} // mark of a replaced SA
	// c was never swept.

	got, ok := r.evictRxLocked(now)
	if !ok || got != (rxGone{f: a, spi: 1}) {
		t.Fatalf("evicted %v, %v; want a (b's mark is for another SPI, c unswept)", got, ok)
	}

	if _, still := r.inbound[a]; still {
		t.Error("a still in the inbound table")
	}

	if got, ok := r.evictRxLocked(now); ok {
		t.Errorf("evicted %v with no eligible flow", got)
	}
}

func TestCheckerForgetSPI(t *testing.T) {
	local := netip.MustParseAddr("10.41.0.1")
	src := netip.MustParseAddr("10.41.0.2")
	c := NewChecker(local, 4)
	c.rx[flow{src: src, dst: local}] = inbound{spi: 0x200}
	c.owner[spiKey{dst: local, spi: 0x200}] = src

	if c.ForgetSPI(src, local, 0x100) {
		t.Error("forgot a newer SA under an old SPI")
	}

	if _, ok := c.Inbound(src, local); !ok {
		t.Fatal("record dropped by a non-matching ForgetSPI")
	}

	if !c.ForgetSPI(src, local, 0x200) {
		t.Error("matching ForgetSPI dropped nothing")
	}

	if _, ok := c.owner[spiKey{dst: local, spi: 0x200}]; ok {
		t.Error("SPI owner kept")
	}
}
