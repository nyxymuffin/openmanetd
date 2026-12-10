package auth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog"
)

// AgentUsername is the username attached to requests that arrive over the
// agent socket, for logs; no session or password stands behind it.
const AgentUsername = "local-agent"

// ErrAgentSocketUnsafe means the agent socket's directory or path could let
// a user other than the daemon's own reach or replace the socket.
var ErrAgentSocketUnsafe = errors.New("agent socket path is not private to the daemon's user")

// errAgentSocketPlatform means the agent socket is unavailable on this OS.
var errAgentSocketPlatform = errors.New("the agent socket is supported on Linux only")

// agentServicePrefix is the path prefix every ConnectRPC service of this
// daemon shares; the agent socket serves those and nothing else.
const agentServicePrefix = "/openmanet."

// ListenAgentSocket opens the local agent socket: a Unix socket for an
// on-box agent (such as an MDM agent) that runs as the daemon's own user,
// normally root, and needs the API without the admin password.
//
// The socket's access control is the filesystem plus the peer's
// credentials: path's directory is created 0700 (an existing one must
// already be owned by the daemon's user, closed to group and others, and
// not a symlink); every directory above it, symlinks resolved, must be
// owned by root or the daemon's user and either closed to writes by others
// or sticky, so nobody else can swap the directory out; the socket is
// chmod 0600; and AgentSocketHandler refuses any peer whose uid differs
// from the daemon's. A stale socket left at path is replaced; a live one,
// or anything else there, is refused.
func ListenAgentSocket(ctx context.Context, path string) (net.Listener, error) {
	if !agentSocketSupported {
		return nil, fmt.Errorf("agent socket %q: %w", path, errAgentSocketPlatform)
	}

	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("agent socket %q: %w: path must be absolute", path, ErrAgentSocketUnsafe)
	}

	dir := filepath.Dir(filepath.Clean(path))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("agent socket directory: %w", err)
	}

	// Resolve the parent's symlinks once (OpenWrt's /var/run is one), check
	// that chain, then work only on the resolved path.
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return nil, fmt.Errorf("agent socket directory: %w", err)
	}

	if err = checkAncestors(parent); err != nil {
		return nil, err
	}

	dir = filepath.Join(parent, filepath.Base(dir))
	path = filepath.Join(dir, filepath.Base(path))

	if err = checkPrivateDir(dir); err != nil {
		return nil, err
	}

	if err = removeStaleSocket(ctx, path); err != nil {
		return nil, err
	}

	var lc net.ListenConfig

	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("agent socket listen: %w", err)
	}

	// The directory is already private; this keeps the socket private even
	// if the directory's mode is later loosened.
	if err = os.Chmod(path, 0o600); err != nil {
		_ = ln.Close() // the chmod error is the one worth returning

		return nil, fmt.Errorf("agent socket chmod: %w", err)
	}

	return ln, nil
}

// removeStaleSocket deletes a socket left at path by an earlier run. A
// missing path is fine; a socket something still answers on (another
// daemon instance) and any other kind of file are refused rather than
// deleted.
func removeStaleSocket(ctx context.Context, path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("agent socket stat: %w", err)
	}

	if info.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("agent socket %q: %w: a non-socket file is in the way", path, ErrAgentSocketUnsafe)
	}

	var d net.Dialer

	if conn, dialErr := d.DialContext(ctx, "unix", path); dialErr == nil {
		_ = conn.Close() // only probing whether the socket is live

		return fmt.Errorf("agent socket %q: %w: another process is listening on it", path, ErrAgentSocketUnsafe)
	}

	if err := os.Remove(path); err != nil {
		return fmt.Errorf("agent socket remove stale: %w", err)
	}

	return nil
}

// AgentSocketHandler wraps the API mux for the agent socket. It serves only
// ConnectRPC service calls (POST /openmanet.*), never the browser auth
// endpoints or the firmware upload, and only to a peer running as the
// daemon's own user. The connections must come from a server whose
// ConnContext comes from NewAgentConnContext. Each call is logged at debug
// level; refusals at warn.
func AgentSocketHandler(log zerolog.Logger, next http.Handler) http.Handler {
	self := os.Geteuid()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, ok := peerFromContext(r.Context())
		if !ok || peer.uid != self {
			log.Warn().Bool("credentials", ok).Int("uid", peer.uid).Int("pid", peer.pid).
				Msg("Agent socket refused a peer")
			http.Error(w, "forbidden", http.StatusForbidden)

			return
		}

		// A path that is not already clean would only earn a ServeMux
		// redirect; refuse it outright.
		p := r.URL.Path
		if r.Method != http.MethodPost || !strings.HasPrefix(p, agentServicePrefix) || pathpkg.Clean(p) != p {
			http.NotFound(w, r)

			return
		}

		log.Debug().Str("procedure", p).Int("pid", peer.pid).Msg("Agent socket call")
		next.ServeHTTP(w, r.WithContext(ContextWithUsername(r.Context(), AgentUsername)))
	})
}

// agentPeer is the kernel's account of who opened an agent socket
// connection.
type agentPeer struct {
	uid int
	pid int
}

// NewAgentConnContext returns the agent server's ConnContext: it records the
// peer's credentials on each connection for AgentSocketHandler and logs the
// connection, giving agent activity a trail.
func NewAgentConnContext(log zerolog.Logger) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		uc, ok := c.(*net.UnixConn)
		if !ok {
			log.Warn().Msg("Agent socket connection is not a Unix socket")

			return ctx
		}

		peer, err := peerCredentials(uc)
		if err != nil {
			log.Warn().Err(err).Msg("Agent socket could not read peer credentials")

			return ctx
		}

		log.Info().Int("uid", peer.uid).Int("pid", peer.pid).Msg("Agent socket connection")

		return context.WithValue(ctx, ctxKeyPeerUID, peer)
	}
}

func peerFromContext(ctx context.Context) (agentPeer, bool) {
	peer, ok := ctx.Value(ctxKeyPeerUID).(agentPeer)

	return peer, ok
}
