package timesync

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// FileStore writes generated files, reporting whether anything changed so
// ntpd is restarted only when its inputs did.
type FileStore interface {
	WriteIfChanged(path string, data []byte, perm fs.FileMode, gid int) (bool, error)
	Remove(path string) (bool, error)
}

// DiskFiles writes files atomically on the local filesystem.
type DiskFiles struct {
	// ServiceUIDs are directory owners trusted besides the calling user: the
	// ntp user, which owns /var/lib/ntp where ntpd keeps its drift file.
	ServiceUIDs []int
}

// WriteIfChanged writes data to path with perm unless the file already holds
// exactly that content with that mode. gid >= 0 sets the file's group (the
// owner stays the calling user, root on a node); gid < 0 leaves it alone.
// The file is written to a temporary name in the same directory and renamed
// into place, so readers never see a partial file.
func (d DiskFiles) WriteIfChanged(path string, data []byte, perm fs.FileMode, gid int) (bool, error) {
	if same, err := unchanged(path, data, perm, gid); err != nil || same {
		return false, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: /tmp/ntpd.d and /var/etc must stay readable by ntpd
		return false, fmt.Errorf("timesync: create %s: %w", dir, err)
	}

	if err := checkDir(dir, d.ServiceUIDs); err != nil {
		return false, err
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return false, fmt.Errorf("timesync: create temp for %s: %w", path, err)
	}

	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

	if err := writeTemp(tmp, data, perm, gid); err != nil {
		return false, fmt.Errorf("timesync: write %s: %w", path, err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		return false, fmt.Errorf("timesync: rename into %s: %w", path, err)
	}

	return true, nil
}

// Remove deletes path, reporting whether it existed.
func (DiskFiles) Remove(path string) (bool, error) {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("timesync: remove %s: %w", path, err)
	}

	return true, nil
}

// ErrUnsafeDir is returned when a directory openmanetd writes into as root
// could be controlled by another user.
var ErrUnsafeDir = errors.New("timesync: unsafe directory")

// checkDir refuses a directory that is a symlink, is owned by anyone but the
// calling user or a trusted service user, or is writable by group or others:
// /tmp/ntpd.d sits in world-writable /tmp, and whoever controls it controls
// what ntpd, running as root, reads. The ntp user may own a directory because
// ntpd already runs as that user; the write itself is a rename of a new file,
// which never follows a symlink planted in the directory.
func checkDir(dir string, serviceUIDs []int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("timesync: stat %s: %w", dir, err)
	}

	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 || !trustedOwner(fileUID(info), os.Geteuid(), serviceUIDs) {
		return fmt.Errorf("%w: %s must be a directory owned by uid %d or a service user and not group or world writable",
			ErrUnsafeDir, dir, os.Geteuid())
	}

	return nil
}

func trustedOwner(uid, euid int, serviceUIDs []int) bool {
	return uid >= 0 && (uid == euid || slices.Contains(serviceUIDs, uid))
}

func unchanged(path string, data []byte, perm fs.FileMode, gid int) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("timesync: stat %s: %w", path, err)
	}

	// A symlink or other non-regular file is replaced by the rename.
	if !info.Mode().IsRegular() || info.Mode().Perm() != perm || (gid >= 0 && fileGID(info) != gid) {
		return false, nil
	}

	current, err := os.ReadFile(path) //nolint:gosec // G304: path is one of this package's fixed output paths
	if err != nil {
		return false, fmt.Errorf("timesync: read %s: %w", path, err)
	}

	return bytes.Equal(current, data), nil
}

// writeTemp sets mode and group before writing, so the key never sits in a
// file with looser permissions.
func writeTemp(tmp *os.File, data []byte, perm fs.FileMode, gid int) error {
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close() // the chmod error is the one worth returning

		return fmt.Errorf("chmod: %w", err)
	}

	if gid >= 0 {
		if err := tmp.Chown(-1, gid); err != nil {
			_ = tmp.Close() // the chown error is the one worth returning

			return fmt.Errorf("chown: %w", err)
		}
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // the write error is the one worth returning

		return fmt.Errorf("write: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // the sync error is the one worth returning

		return fmt.Errorf("sync: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}

	return nil
}
