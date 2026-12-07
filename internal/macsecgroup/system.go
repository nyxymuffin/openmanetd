package macsecgroup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

const (
	// DefaultConfDir is where supplicant configs are written. It is on
	// tmpfs, so keys never reach flash outside the store; the daemon
	// rewrites it on start. The openmanet-macsec init script starts one
	// procd instance per <name>.conf found here, on the interface named
	// in the matching <name>.ifname. The group's files are named grp.
	DefaultConfDir = "/var/run/openmanet-macsec"

	// SupplicantService is the init.d script that runs the supplicants.
	SupplicantService = "openmanet-macsec"

	confDirMode  os.FileMode = 0o700
	confFileMode os.FileMode = 0o600

	defaultIPPath     = "ip"
	defaultWPACLIPath = "/usr/sbin/wpa_cli_macsec"
)

// System is every side effect outside UCI that a group needs.
type System interface {
	// CreateVLAN creates 802.1Q link name on parent with id vid. An
	// existing link of that name is left as it is.
	CreateVLAN(ctx context.Context, parent, name string, vid int) error
	// CreateLink creates MACsec link name on parent with SCI port and
	// cipher. An existing link of that name is left as it is.
	CreateLink(ctx context.Context, parent, name string, port int, c Cipher) error
	// DeleteLink removes a link; a missing link is not an error.
	DeleteLink(ctx context.Context, name string) error
	// LinkExists reports whether a net device of that name exists.
	LinkExists(name string) bool
	// LinkMTU returns a net device's MTU.
	LinkMTU(name string) (int, error)
	// SetMTU sets a net device's MTU.
	SetMTU(ctx context.Context, name string, mtu int) error
	// SetUp sets a net device administratively up.
	SetUp(ctx context.Context, name string) error
	// MACsecShow returns `ip macsec show <link>`.
	MACsecShow(ctx context.Context, link string) (string, error)
	// WriteSupplicantConfig writes the config named name and the name of
	// the interface its supplicant runs on.
	WriteSupplicantConfig(name, iface string, data []byte) error
	// RemoveSupplicantConfig removes the config named name.
	RemoveSupplicantConfig(name string) error
	// SupplicantStatus returns `wpa_cli status` for the supplicant whose
	// files are named name.
	SupplicantStatus(ctx context.Context, name, iface string) (string, error)
}

// OSSystem is the production System. Zero values select the defaults.
type OSSystem struct {
	ConfDir    string
	IPPath     string
	WPACLIPath string
}

var _ System = (*OSSystem)(nil)

func (s *OSSystem) confDir() string {
	if s.ConfDir != "" {
		return s.ConfDir
	}

	return DefaultConfDir
}

func (s *OSSystem) ipPath() string {
	if s.IPPath != "" {
		return s.IPPath
	}

	return defaultIPPath
}

func (s *OSSystem) wpaCLIPath() string {
	if s.WPACLIPath != "" {
		return s.WPACLIPath
	}

	return defaultWPACLIPath
}

// CipherArg is the iproute2 spelling of c.
func CipherArg(c Cipher) string {
	if c == CipherGCMAES256 {
		return "gcm-aes-256"
	}

	return "gcm-aes-128"
}

// CreateVLAN implements System.
func (s *OSSystem) CreateVLAN(ctx context.Context, parent, name string, vid int) error {
	if _, err := net.InterfaceByName(name); err == nil {
		return nil
	}

	if err := s.run(ctx, s.ipPath(), "link", "add", "link", parent, "name", name,
		"type", "vlan", "id", strconv.Itoa(vid)); err != nil {
		return err
	}

	return s.run(ctx, s.ipPath(), "link", "set", name, "up")
}

// CreateLink implements System.
func (s *OSSystem) CreateLink(ctx context.Context, parent, name string, port int, c Cipher) error {
	if _, err := net.InterfaceByName(name); err == nil {
		return nil
	}

	return s.run(ctx, s.ipPath(), "link", "add", "link", parent, "name", name,
		"type", "macsec", "port", strconv.Itoa(port), "cipher", CipherArg(c), "encrypt", "on")
}

// DeleteLink implements System.
func (s *OSSystem) DeleteLink(ctx context.Context, name string) error {
	if _, err := net.InterfaceByName(name); err != nil {
		return nil //nolint:nilerr // a missing link is already deleted
	}

	return s.run(ctx, s.ipPath(), "link", "del", name)
}

// LinkExists implements System.
func (s *OSSystem) LinkExists(name string) bool {
	_, err := net.InterfaceByName(name)

	return err == nil
}

// LinkMTU implements System.
func (s *OSSystem) LinkMTU(name string) (int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}

	return iface.MTU, nil
}

// SetMTU implements System.
func (s *OSSystem) SetMTU(ctx context.Context, name string, mtu int) error {
	return s.run(ctx, s.ipPath(), "link", "set", name, "mtu", strconv.Itoa(mtu))
}

// SetUp implements System.
func (s *OSSystem) SetUp(ctx context.Context, name string) error {
	return s.run(ctx, s.ipPath(), "link", "set", name, "up")
}

// MACsecShow implements System.
func (s *OSSystem) MACsecShow(ctx context.Context, link string) (string, error) {
	var out bytes.Buffer

	cmd := exec.CommandContext(ctx, s.ipPath(), "macsec", "show", link)
	cmd.Stdout = &out

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("ip macsec show %s: %w", link, err)
	}

	return out.String(), nil
}

// WriteSupplicantConfig implements System.
func (s *OSSystem) WriteSupplicantConfig(name, iface string, data []byte) error {
	dir := s.confDir()
	if err := os.MkdirAll(dir, confDirMode); err != nil {
		return fmt.Errorf("create supplicant config dir: %w", err)
	}

	// The interface file goes first: the init script skips a .conf
	// whose .ifname is missing.
	base := filepath.Join(dir, name)
	if err := writeFileAtomic(base+".ifname", []byte(iface+"\n")); err != nil {
		return err
	}

	return writeFileAtomic(base+".conf", data)
}

// RemoveSupplicantConfig implements System.
func (s *OSSystem) RemoveSupplicantConfig(name string) error {
	base := filepath.Join(s.confDir(), name)
	for _, path := range []string{base + ".conf", base + ".ifname"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove supplicant config: %w", err)
		}
	}

	return nil
}

// SupplicantStatus implements System.
func (s *OSSystem) SupplicantStatus(ctx context.Context, name, iface string) (string, error) {
	var out bytes.Buffer

	cmd := exec.CommandContext(ctx, s.wpaCLIPath(), "-p", CtrlDir(name), "-i", iface, "status")
	cmd.Stdout = &out

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("wpa_cli status: %w", err)
	}

	return out.String(), nil
}

func (s *OSSystem) run(ctx context.Context, name string, args ...string) error {
	var stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, bytes.TrimSpace(stderr.Bytes()))
	}

	return nil
}

// writeFileAtomic writes data mode 0600 via a temp file and rename, so
// the supplicant (and procd's file watch) never sees a partial config.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}

	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

	if err := tmp.Chmod(confFileMode); err != nil {
		_ = tmp.Close() // the chmod error is the one worth reporting

		return fmt.Errorf("chmod temp file: %w", err)
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // the write error is the one worth reporting

		return fmt.Errorf("write temp file: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}
