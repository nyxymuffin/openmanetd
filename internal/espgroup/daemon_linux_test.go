package espgroup

import (
	"bytes"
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
