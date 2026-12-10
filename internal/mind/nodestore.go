package mind

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"

	"github.com/openmanet/openmanetd/internal/database/models"
)

// NodeRow is one mesh_nodes row as the viewer writes it from a NODE_RESP.
type NodeRow struct {
	IPv4     netip.Addr
	Position *Position
	Hostname string
	// DHCPStart and DHCPLimit are the node's DHCP window, derived from the
	// slot it holds; HasDHCP is false when it holds none.
	DHCPStart int
	DHCPLimit int
	// MAC is the node's bat0 MAC, its MIND identity.
	MAC     MAC
	HasDHCP bool
}

// NodeStore is the mesh_nodes table as MIND uses it.
type NodeStore interface {
	// UpsertNode creates or refreshes a node's row.
	UpsertNode(ctx context.Context, row NodeRow) error
	// ExpireNodes deletes rows not refreshed within olderThan.
	ExpireNodes(ctx context.Context, olderThan time.Duration) error
	// ClearNodes deletes every row.
	ClearNodes(ctx context.Context) error
}

// SQLNodeStore writes mesh_nodes through the existing sqlc queries
// (CreateMeshNode, DeleteDuplicateMeshNodes, DeleteMeshNodesUpdatedBefore,
// DeleteAllMeshNodes),
// as the ALFRED node worker did.
type SQLNodeStore struct {
	Q *models.Queries
	// Now is the wall clock for the expiry cutoff; nil means time.Now.
	// mesh_nodes timestamps are wall-clock text written by SQLite, so the
	// cutoff cannot come from MIND's monotonic clock.
	Now func() time.Time
}

// UpsertNode implements NodeStore.
func (s SQLNodeStore) UpsertNode(ctx context.Context, row NodeRow) error {
	ip := ""
	if row.IPv4.IsValid() {
		ip = row.IPv4.String()
	}

	var lat, lon, alt sql.NullFloat64

	if p := row.Position; p != nil {
		lat = sql.NullFloat64{Float64: p.Latitude, Valid: true}
		lon = sql.NullFloat64{Float64: p.Longitude, Valid: true}
		alt = sql.NullFloat64{Float64: p.Altitude, Valid: true}
	}

	_, err := s.Q.CreateMeshNode(ctx, models.CreateMeshNodeParams{
		MacAddr:      row.MAC.String(),
		Hostname:     row.Hostname,
		IpAddr:       ip,
		Latitude:     lat,
		Longitude:    lon,
		Altitude:     alt,
		UciDhcpStart: sql.NullInt64{Int64: int64(row.DHCPStart), Valid: row.HasDHCP},
		UciDhcpLimit: sql.NullInt64{Int64: int64(row.DHCPLimit), Valid: row.HasDHCP},
	})
	if err != nil {
		return fmt.Errorf("mind: upsert mesh node %s: %w", row.MAC, err)
	}

	if err := s.Q.DeleteDuplicateMeshNodes(ctx); err != nil {
		return fmt.Errorf("mind: delete duplicate mesh nodes: %w", err)
	}

	return nil
}

// ExpireNodes implements NodeStore. The cutoff is UTC: SQLite's
// CURRENT_TIMESTAMP writes UTC text and the comparison is lexicographic
// (see mgmt.expireStaleNodes).
func (s SQLNodeStore) ExpireNodes(ctx context.Context, olderThan time.Duration) error {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}

	if err := s.Q.DeleteMeshNodesUpdatedBefore(ctx, now().UTC().Add(-olderThan)); err != nil {
		return fmt.Errorf("mind: expire mesh nodes older than %s: %w", olderThan, err)
	}

	return nil
}

// ClearNodes implements NodeStore.
func (s SQLNodeStore) ClearNodes(ctx context.Context) error {
	if err := s.Q.DeleteAllMeshNodes(ctx); err != nil {
		return fmt.Errorf("mind: clear mesh nodes: %w", err)
	}

	return nil
}
