package mind_test

import (
	"context"
	"database/sql"
	"net/netip"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/database/models"
	"github.com/openmanet/openmanetd/internal/mind"
)

// schemaSQL is the mesh_nodes table of internal/database/schema.sql.
const schemaSQL = `CREATE TABLE IF NOT EXISTS mesh_nodes (
  mac_addr       text PRIMARY KEY NOT NULL,
  hostname       text NOT NULL,
  ip_addr        text NOT NULL,
  latitude       real,
  longitude      real,
  altitude       real,
  uci_dhcp_start integer,
  uci_dhcp_limit integer,
  created_at     timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at     timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP
);`

func newTestDB(t *testing.T) *models.Queries {
	t.Helper()

	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)

	db.SetMaxOpenConns(1) // one in-memory database per connection
	t.Cleanup(func() { _ = db.Close() })

	_, err = db.ExecContext(context.Background(), schemaSQL)
	require.NoError(t, err)

	return models.New(db)
}

func TestSQLNodeStore(t *testing.T) {
	ctx := context.Background()
	q := newTestDB(t)
	store := mind.SQLNodeStore{Q: q}

	require.NoError(t, store.UpsertNode(ctx, mind.NodeRow{
		MAC: nmac(1), Hostname: "node-b", IPv4: netip.MustParseAddr("10.41.1.2"),
		Position: &mind.Position{Latitude: 1, Longitude: 2, Altitude: 3},
		HasDHCP:  true, DHCPStart: 4112, DHCPLimit: 16,
	}))
	require.NoError(t, store.UpsertNode(ctx, mind.NodeRow{MAC: nmac(2), Hostname: "node-c"}))
	require.NoError(t, store.UpsertNode(ctx, mind.NodeRow{MAC: nmac(2), Hostname: "node-c2"}))

	rows, err := q.ListMeshNodes(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 2)

	byMAC := map[string]models.MeshNode{}
	for _, r := range rows {
		byMAC[r.MacAddr] = r
	}

	b := byMAC["02:00:00:00:01:01"]
	assert.Equal(t, "node-b", b.Hostname)
	assert.Equal(t, "10.41.1.2", b.IpAddr)
	assert.True(t, b.Latitude.Valid)
	assert.Equal(t, int64(4112), b.UciDhcpStart.Int64)
	assert.Equal(t, int64(16), b.UciDhcpLimit.Int64)

	c := byMAC["02:00:00:00:01:02"]
	assert.Equal(t, "node-c2", c.Hostname, "an upsert refreshes the row")
	assert.False(t, c.Latitude.Valid, "no fix: no position")
	assert.False(t, c.UciDhcpStart.Valid)

	require.NoError(t, store.ExpireNodes(ctx, time.Hour))

	rows, err = q.ListMeshNodes(ctx)
	require.NoError(t, err)
	assert.Len(t, rows, 2, "fresh rows stay")

	later := mind.SQLNodeStore{Q: q, Now: func() time.Time { return time.Now().Add(2 * time.Hour) }}
	require.NoError(t, later.ExpireNodes(ctx, time.Hour))

	rows, err = q.ListMeshNodes(ctx)
	require.NoError(t, err)
	assert.Empty(t, rows, "rows older than the expiry go")
}

func TestSQLNodeStore_clearNodes(t *testing.T) {
	ctx := context.Background()
	q := newTestDB(t)
	store := mind.SQLNodeStore{Q: q}

	// A row the ALFRED node worker wrote, keyed by the br-ahwlan MAC.
	_, err := q.CreateMeshNode(ctx, models.CreateMeshNodeParams{MacAddr: "02:00:00:00:01:a1", Hostname: "node-b", IpAddr: "10.41.1.2"})
	require.NoError(t, err)

	require.NoError(t, store.ClearNodes(ctx))

	rows, err := q.ListMeshNodes(ctx)
	require.NoError(t, err)
	assert.Empty(t, rows)
}
