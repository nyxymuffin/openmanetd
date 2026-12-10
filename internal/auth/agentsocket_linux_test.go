//go:build linux

package auth_test

import (
	"context"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/internal/auth"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveAgentSocket opens the agent socket at path and serves a mux with one
// fake service on it, as the daemon does; it returns a client that dials it.
func serveAgentSocket(t *testing.T, path string) *http.Client {
	t.Helper()

	ln, err := auth.ListenAgentSocket(t.Context(), path)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.HandleFunc(testServicePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-User", auth.UsernameFromContext(r.Context()))
	})

	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Handler:           auth.AgentSocketHandler(zerolog.Nop(), mux),
		Protocols:         protocols,
		ConnContext:       auth.NewAgentConnContext(zerolog.Nop()),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var wg sync.WaitGroup

	wg.Add(1)

	go func() {
		defer wg.Done()

		_ = srv.Serve(ln) // returns ErrServerClosed at cleanup
	}()

	t.Cleanup(func() {
		_ = srv.Close() // closing the test server; nothing to report

		wg.Wait()
	})

	var dialer net.Dialer

	client := &http.Client{Transport: &http.Transport{
		Protocols: protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		},
	}}
	t.Cleanup(client.CloseIdleConnections)

	return client
}

func post(t *testing.T, client *http.Client, path string) (int, http.Header) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://agent"+path, strings.NewReader("{}"))
	require.NoError(t, err)

	res, err := client.Do(req)
	require.NoError(t, err)

	_, err = io.Copy(io.Discard, res.Body)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())

	return res.StatusCode, res.Header
}

func TestListenAgentSocket_servesServiceCalls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "agent.sock")
	client := serveAgentSocket(t, path)

	code, header := post(t, client, testServicePath)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "HTTP/2.0", header.Get("X-Proto"))
	assert.Equal(t, auth.AgentUsername, header.Get("X-User"))

	code, _ = post(t, client, "/auth/login")
	assert.Equal(t, http.StatusNotFound, code)
}

func TestListenAgentSocket_symlinkedAncestor(t *testing.T) {
	// OpenWrt's /var/run is a symlink to /tmp/run; a private chain behind a
	// symlink is accepted.
	base := t.TempDir()
	target := filepath.Join(base, "tmp-run")
	require.NoError(t, os.Mkdir(target, 0o700))
	require.NoError(t, os.Symlink(target, filepath.Join(base, "var-run")))

	client := serveAgentSocket(t, filepath.Join(base, "var-run", "openmanetd", "agent.sock"))

	code, _ := post(t, client, testServicePath)
	assert.Equal(t, http.StatusOK, code)

	sock, err := os.Lstat(filepath.Join(target, "openmanetd", "agent.sock"))
	require.NoError(t, err)
	assert.Equal(t, fs.ModeSocket, sock.Mode().Type())
}

func TestListenAgentSocket_private(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "agent.sock")
	serveAgentSocket(t, path)

	dir, err := os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o700), dir.Mode().Perm())

	sock, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, fs.ModeSocket, sock.Mode().Type())
	assert.Equal(t, fs.FileMode(0o600), sock.Mode().Perm())
}

func TestListenAgentSocket_replacesStaleSocket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	require.NoError(t, os.Mkdir(dir, 0o700))

	path := filepath.Join(dir, "agent.sock")

	var lc net.ListenConfig

	old, err := lc.Listen(t.Context(), "unix", path)
	require.NoError(t, err)

	// A crashed daemon leaves its socket file behind.
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	require.NoError(t, old.Close())

	client := serveAgentSocket(t, path)

	code, _ := post(t, client, testServicePath)
	assert.Equal(t, http.StatusOK, code)
}

func TestListenAgentSocket_refusesUnsafePaths(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{
			name:  "relative path",
			setup: func(*testing.T) string { return filepath.Join("run", "agent.sock") },
		},
		{
			name: "directory open to others",
			setup: func(t *testing.T) string {
				t.Helper()

				dir := filepath.Join(t.TempDir(), "run")
				require.NoError(t, os.Mkdir(dir, 0o700))
				require.NoError(t, os.Chmod(dir, 0o755))

				return filepath.Join(dir, "agent.sock")
			},
		},
		{
			name: "directory is a symlink",
			setup: func(t *testing.T) string {
				t.Helper()

				base := t.TempDir()
				target := filepath.Join(base, "real")
				require.NoError(t, os.Mkdir(target, 0o700))
				require.NoError(t, os.Symlink(target, filepath.Join(base, "run")))

				return filepath.Join(base, "run", "agent.sock")
			},
		},
		{
			name: "ancestor writable by others",
			setup: func(t *testing.T) string {
				t.Helper()

				open := filepath.Join(t.TempDir(), "open")
				require.NoError(t, os.Mkdir(open, 0o700))
				require.NoError(t, os.Chmod(open, 0o777))

				return filepath.Join(open, "run", "agent.sock")
			},
		},
		{
			name: "live socket in the way",
			setup: func(t *testing.T) string {
				t.Helper()

				path := filepath.Join(t.TempDir(), "run", "agent.sock")
				serveAgentSocket(t, path)

				return path
			},
		},
		{
			name: "regular file in the way",
			setup: func(t *testing.T) string {
				t.Helper()

				dir := filepath.Join(t.TempDir(), "run")
				require.NoError(t, os.Mkdir(dir, 0o700))

				path := filepath.Join(dir, "agent.sock")
				require.NoError(t, os.WriteFile(path, []byte("keep"), 0o600))

				return path
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.setup(t)

			ln, err := auth.ListenAgentSocket(t.Context(), path)
			if ln != nil {
				_ = ln.Close() // only reached when the test is already failing
			}

			require.ErrorIs(t, err, auth.ErrAgentSocketUnsafe)
		})
	}

	t.Run("file in the way is kept", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "run")
		require.NoError(t, os.Mkdir(dir, 0o700))

		path := filepath.Join(dir, "agent.sock")
		require.NoError(t, os.WriteFile(path, []byte("keep"), 0o600))

		_, err := auth.ListenAgentSocket(t.Context(), path)
		require.Error(t, err)

		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(data))
	})
}
