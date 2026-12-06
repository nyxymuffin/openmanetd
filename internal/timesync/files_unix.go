//go:build unix

package timesync

import (
	"io/fs"
	"syscall"
)

// fileUID returns the file's owner ID, or -1 when the platform does not say.
func fileUID(info fs.FileInfo) int {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}

	return int(st.Uid)
}

// fileGID returns the file's group ID, or -1 when the platform does not say.
func fileGID(info fs.FileInfo) int {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}

	return int(st.Gid)
}
