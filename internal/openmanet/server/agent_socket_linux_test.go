//go:build linux

package server_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/openmanet/openmanetd/internal/api/openmanet/timesync/v1/timesyncv1connect"
	"github.com/openmanet/openmanetd/internal/auth"
	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/openmanet/server"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewAPIServer_agentSocket serves NewAPIServer's AgentServer on a real
// agent socket, with auth on and no session, and checks that a service call
// reaches its handler while the browser endpoints stay out of reach.
func TestNewAPIServer_agentSocket(t *testing.T) {
	api := server.NewAPIServer(server.APIServer{
		Cfg:          config.NewWithoutWatch(viper.New()),
		Log:          zerolog.Nop(),
		SessionStore: auth.NewSessionStore(0, 1),
		AuthEnabled:  true,
	})

	path := filepath.Join(t.TempDir(), "run", "agent.sock")
	ln, err := auth.ListenAgentSocket(t.Context(), path)
	require.NoError(t, err)

	var wg sync.WaitGroup

	wg.Add(1)

	go func() {
		defer wg.Done()

		_ = api.AgentServer.Serve(ln) // returns ErrServerClosed on Stop
	}()

	t.Cleanup(func() {
		require.NoError(t, api.Stop(context.Background()))

		wg.Wait()
	})

	var dialer net.Dialer

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		},
	}}
	t.Cleanup(client.CloseIdleConnections)

	call := func(urlPath string) int {
		t.Helper()

		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://agent"+urlPath, strings.NewReader("{}"))
		require.NoError(t, reqErr)
		req.Header.Set("Content-Type", "application/json")

		res, doErr := client.Do(req)
		require.NoError(t, doErr)

		_, _ = io.Copy(io.Discard, res.Body) // draining only so the connection is reused
		require.NoError(t, res.Body.Close())

		return res.StatusCode
	}

	// Time sync is off (nil manager), so the handler answers with a
	// ConnectRPC error rather than data; what matters is that it ran.
	code := call(timesyncv1connect.TimeSyncServiceGetTimeSyncStatusProcedure)
	assert.NotContains(t, []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound}, code)

	assert.Equal(t, http.StatusNotFound, call("/auth/check"))
	assert.Equal(t, http.StatusNotFound, call("/auth/change-password"))
	assert.Equal(t, http.StatusNotFound, call("/api/sysupgrade/upload"))
}
