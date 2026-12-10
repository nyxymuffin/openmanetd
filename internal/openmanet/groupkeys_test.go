package openmanet

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/openmanet/openmanetd/internal/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeMeshNodes struct {
	err   error
	nodes []models.MeshNode
}

func (f fakeMeshNodes) ListMeshNodes(context.Context) ([]models.MeshNode, error) {
	return f.nodes, f.err
}

func TestMeshNodeAddrs(t *testing.T) {
	got, err := meshNodeAddrs(context.Background(), fakeMeshNodes{nodes: []models.MeshNode{
		{IpAddr: "10.41.0.2"},
		{IpAddr: ""},
		{IpAddr: "not-an-ip"},
		{IpAddr: "fe80::1"},
		{IpAddr: "10.41.3.7"},
	}})
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.41.0.2"), netip.MustParseAddr("10.41.3.7")}, got)

	_, err = meshNodeAddrs(context.Background(), fakeMeshNodes{err: errors.New("db closed")})
	assert.ErrorContains(t, err, "db closed")
}
