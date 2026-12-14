package openmanet

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/espgroup"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

// GroupRecordLoader reads the stored group (macsecgroup.Store).
type GroupRecordLoader interface {
	Load() (macsecgroup.Record, error)
}

// PlanESPGuard decides the boot guard (espgroup.GuardPolicies) from what
// is on disk before the network starts: the stored group, mind.enable and
// the mesh subnet in config.yml, and meshAddr, the mesh interface's
// configured address (UCI ipaddr, with or without a /bits suffix; empty
// when unset). It reports false, with no error, when there is nothing to
// guard: no group stored, or the group is off. With MIND the guard blocks
// the node block, which is what the ESP daemon will cover; without it, the
// whole mesh subnet. A meshAddr outside the mesh subnet, or unparsable, is
// ignored, so the node's traffic to itself is blocked until the daemon
// starts.
func PlanESPGuard(cfg *config.Config, groups GroupRecordLoader, meshAddr string) (espgroup.Guard, bool, error) {
	rec, err := groups.Load()
	if errors.Is(err, macsecgroup.ErrNotFound) {
		return espgroup.Guard{}, false, nil
	}

	if err != nil {
		return espgroup.Guard{}, false, fmt.Errorf("esp guard: read group: %w", err)
	}

	if !rec.Enabled {
		return espgroup.Guard{}, false, nil
	}

	mesh, err := netip.ParsePrefix(cfg.GetBLOSAdvertisedMeshSubnet())
	if err != nil || !mesh.Addr().Is4() {
		return espgroup.Guard{}, false, fmt.Errorf("esp guard: mesh subnet %q is not an IPv4 prefix", cfg.GetBLOSAdvertisedMeshSubnet())
	}

	mesh = mesh.Masked()
	g := espgroup.Guard{Mesh: mesh, Block: mesh}

	if cfg.GetMindEnable() {
		if subnet, subnetErr := mind.NewSubnet(mesh); subnetErr == nil {
			g.Block = subnet.NodeBlock()
		}
	}

	if local, ok := parseMeshAddr(meshAddr); ok && mesh.Contains(local) {
		g.Local = local
	}

	return g, true, nil
}

// parseMeshAddr parses a UCI ipaddr value: an address, optionally with a
// /bits suffix.
func parseMeshAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		s = p.Addr().String()
	}

	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}

	return a, true
}
