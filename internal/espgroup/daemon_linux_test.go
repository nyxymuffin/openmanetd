package espgroup

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestRunFail_closedSocketWhileStopping(t *testing.T) {
	t.Parallel()

	closed := fmt.Errorf("espgroup: send: %w", net.ErrClosed)

	tests := []struct {
		name     string
		stopping bool
		err      error
		wantLog  bool
	}{
		{name: "closed socket while stopping", stopping: true, err: closed, wantLog: false},
		{name: "closed socket while running", stopping: false, err: closed, wantLog: true},
		{name: "other error while stopping", stopping: true, err: fmt.Errorf("espgroup: send: boom"), wantLog: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer

			r := &run{log: zerolog.New(&buf)}
			r.stopping.Store(tt.stopping)

			r.fail("send request", tt.err)

			if got := buf.Len() > 0; got != tt.wantLog {
				t.Errorf("logged = %v, want %v (log %q)", got, tt.wantLog, buf.String())
			}

			if got := r.lastErr != ""; got != tt.wantLog {
				t.Errorf("lastErr set = %v, want %v", got, tt.wantLog)
			}
		})
	}
}

func TestRefreshAfter(t *testing.T) {
	want := []time.Duration{
		5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
		time.Minute, time.Minute,
	}
	for n, w := range want {
		if got := refreshAfter(n); got != w {
			t.Errorf("refreshAfter(%d) = %v, want %v", n, got, w)
		}
	}

	if got := refreshAfter(1000); got != refreshMax {
		t.Errorf("refreshAfter(1000) = %v, want %v", got, refreshMax)
	}
}

func TestAnswerTo(t *testing.T) {
	requester := netip.MustParseAddr("10.41.0.9")

	group := netip.MustParseAddr("239.192.41.1")
	if got := answerTo(Message{Dst: group}, requester); got != group {
		t.Errorf("multicast SA answered to %v, want the group %v", got, group)
	}

	if got := answerTo(Message{Dst: requester}, requester); got != requester {
		t.Errorf("unicast SA answered to %v, want the requester %v", got, requester)
	}
}

// TestOnUnknownSPI_silentSenderNotAsked: a sender that answered none of an
// SPI's key requests is not asked about its next SPI; the SPI is skipped
// until the silence ends, and asking resumes after it.
func TestOnUnknownSPI_silentSenderNotAsked(t *testing.T) {
	t.Parallel()

	local := netip.MustParseAddr("10.41.0.1")
	sender := netip.MustParseAddr("10.41.0.2")
	now := time.Now()

	r := &run{
		log:     zerolog.Nop(),
		local:   local,
		checker: NewChecker(local, maxTx),
		asks:    make(map[spiKey]ask),
		ignore:  make(map[uint32]time.Time),
		silent:  map[netip.Addr]time.Time{sender: now.Add(time.Minute)},
	}

	r.onUnknownSPI(ESPPacket{Src: sender, Dst: local, SPI: 0x100}, now)

	if until, ok := r.ignore[0x100]; !ok || !until.Equal(now.Add(time.Minute)) {
		t.Errorf("SPI from a silent sender: ignore = %v, %v; want until the silence ends", until, ok)
	}

	if len(r.asks) != 0 || r.counters.RequestsSent != 0 {
		t.Errorf("silent sender was asked: asks %v, sent %d", r.asks, r.counters.RequestsSent)
	}

	// Past the silence the SPI reaches the ask schedule. An ask already
	// pending stops it there, before anything is sent.
	later := now.Add(2 * time.Minute)
	r.asks[spiKey{dst: local, spi: 0x200}] = ask{at: later.Add(time.Second), try: 1}

	r.onUnknownSPI(ESPPacket{Src: sender, Dst: local, SPI: 0x200}, later)

	if _, still := r.silent[sender]; still {
		t.Error("an ended silence was kept")
	}

	if _, ignored := r.ignore[0x200]; ignored {
		t.Error("SPI skipped after the sender's silence ended")
	}
}

// TestOnUnknownSPI_unansweredSPIMakesSenderSilent: when an SPI's asks run
// out, its sender goes silent for ignoreUnanswered.
func TestOnUnknownSPI_unansweredSPIMakesSenderSilent(t *testing.T) {
	t.Parallel()

	local := netip.MustParseAddr("10.41.0.1")
	sender := netip.MustParseAddr("10.41.0.2")
	now := time.Now()
	k := spiKey{dst: local, spi: 0x300}

	r := &run{
		log:     zerolog.Nop(),
		local:   local,
		checker: NewChecker(local, maxTx),
		asks:    map[spiKey]ask{k: {at: now, try: 10}},
		ignore:  make(map[uint32]time.Time),
		silent:  make(map[netip.Addr]time.Time),
	}

	r.onUnknownSPI(ESPPacket{Src: sender, Dst: local, SPI: 0x300}, now)

	if until := r.silent[sender]; !until.Equal(now.Add(ignoreUnanswered)) {
		t.Errorf("silent until %v, want %v", until, now.Add(ignoreUnanswered))
	}
}

func TestRunIsPeer_cover(t *testing.T) {
	r := &run{
		cover: []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")},
		peers: map[netip.Addr]struct{}{netip.MustParseAddr("10.41.200.9"): {}},
	}

	for addr, want := range map[string]bool{
		"10.41.0.1":    true,  // gateway slot, never pulled
		"10.41.14.254": true,  // last node slot, never pulled
		"10.41.200.9":  true,  // known peer outside the block
		"10.41.16.0":   false, // first DHCP window: a client
		"10.42.0.1":    false, // another subnet
	} {
		if got := r.isPeer(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isPeer(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestNewRun_refusesNonIPv4Cover(t *testing.T) {
	for _, p := range []netip.Prefix{{}, netip.MustParsePrefix("fd00::/64")} {
		_, err := newRun(t.Context(), Config{
			CAK:   make([]byte, CAKLen),
			Local: netip.MustParseAddr("10.41.0.1"),
			Cover: []netip.Prefix{p},
		}, GatewayRole{})
		if !errors.Is(err, ErrNotIPv4) {
			t.Errorf("Cover %v: err = %v, want ErrNotIPv4", p, err)
		}
	}
}
