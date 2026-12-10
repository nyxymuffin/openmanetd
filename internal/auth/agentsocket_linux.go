package auth

import (
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// checkPrivateDir refuses a directory that is a symlink, is owned by
// another user, or is open to group or others.
func checkPrivateDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("agent socket directory stat: %w", err)
	}

	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("agent socket directory %q: %w: not a directory", dir, ErrAgentSocketUnsafe)
	}

	if int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		return fmt.Errorf("agent socket directory %q: %w: must be owned by uid %d with mode 0700", dir, ErrAgentSocketUnsafe, os.Geteuid())
	}

	return nil
}

// checkAncestors refuses a resolved directory chain in which any directory,
// from / down to dir, is owned by someone other than root or the daemon's
// user, or is writable by group or others without the sticky bit: such a
// directory would let another user rename the socket's directory away and
// plant their own.
func checkAncestors(dir string) error {
	self := uint32(os.Geteuid()) //nolint:gosec // uids fit in uint32 on Linux

	for d := dir; ; d = filepath.Dir(d) {
		var st unix.Stat_t
		if err := unix.Lstat(d, &st); err != nil {
			return fmt.Errorf("agent socket ancestor stat: %w", err)
		}

		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return fmt.Errorf("agent socket ancestor %q: %w: not a directory", d, ErrAgentSocketUnsafe)
		}

		if st.Uid != 0 && st.Uid != self {
			return fmt.Errorf("agent socket ancestor %q: %w: owned by uid %d", d, ErrAgentSocketUnsafe, st.Uid)
		}

		if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return fmt.Errorf("agent socket ancestor %q: %w: writable by others and not sticky", d, ErrAgentSocketUnsafe)
		}

		if d == filepath.Dir(d) {
			return nil
		}
	}
}

// agentSocketSupported is true where the kernel reports peer credentials.
const agentSocketSupported = true

// peerCredentials reads the connecting process's uid and pid from the kernel
// (SO_PEERCRED).
func peerCredentials(c *net.UnixConn) (agentPeer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return agentPeer{}, fmt.Errorf("agent socket conn: %w", err)
	}

	var (
		cred    *unix.Ucred
		credErr error
	)

	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return agentPeer{}, fmt.Errorf("agent socket control: %w", err)
	}

	if credErr != nil {
		return agentPeer{}, fmt.Errorf("agent socket peer credentials: %w", credErr)
	}

	return agentPeer{uid: int(cred.Uid), pid: int(cred.Pid)}, nil
}
