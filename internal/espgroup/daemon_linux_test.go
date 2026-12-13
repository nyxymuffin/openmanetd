package espgroup

import (
	"bytes"
	"fmt"
	"net"
	"testing"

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
