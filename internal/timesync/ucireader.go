package timesync

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/digineo/go-uci/v2"
)

// reloadedConfigs are the UCI packages this package reads. go-uci loads a
// package on first access and keeps it, so every one of them is reloaded on
// each tick: the setup wizard, mesh join and wireless settings commit them
// through other trees without telling openmanetd.
var reloadedConfigs = [...]string{"wireless", "network", "system", "dhcp"} //nolint:gochecknoglobals // fixed list

// TreeReader is a network.ConfigReader over its own UCI tree whose
// ReloadConfig re-reads every package in reloadedConfigs.
type TreeReader struct {
	tree uci.Tree
}

// NewTreeReader returns a reader over the UCI files in dir (uci.DefaultTreePath on a node).
func NewTreeReader(dir string) *TreeReader {
	return &TreeReader{tree: uci.NewTree(dir)}
}

// Get returns an option's values.
func (r *TreeReader) Get(config, section, option string) ([]string, bool) {
	return r.tree.Get(config, section, option)
}

// GetSections lists the sections of a type.
func (r *TreeReader) GetSections(config, secType string) ([]string, error) {
	return r.tree.GetSections(config, secType) //nolint:wrapcheck // thin adapter
}

// SetType sets an option.
func (r *TreeReader) SetType(config, section, option string, typ uci.OptionType, values ...string) error {
	return r.tree.SetType(config, section, option, typ, values...) //nolint:wrapcheck // thin adapter
}

// Del deletes an option.
func (r *TreeReader) Del(config, section, option string) error {
	return r.tree.Del(config, section, option) //nolint:wrapcheck // thin adapter
}

// AddSection adds a named section.
func (r *TreeReader) AddSection(config, section, typ string) error {
	return r.tree.AddSection(config, section, typ) //nolint:wrapcheck // thin adapter
}

// DelSection deletes a section.
func (r *TreeReader) DelSection(config, section string) error {
	return r.tree.DelSection(config, section) //nolint:wrapcheck // thin adapter
}

// Commit writes changed packages.
func (r *TreeReader) Commit() error {
	return r.tree.Commit() //nolint:wrapcheck // thin adapter
}

// ReloadConfig discards the cached packages and reads them again from disk.
// A package file that does not exist is skipped.
func (r *TreeReader) ReloadConfig() error {
	for _, name := range reloadedConfigs {
		if err := r.tree.LoadConfig(name, true); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("timesync: reload uci %s: %w", name, err)
		}
	}

	return nil
}
