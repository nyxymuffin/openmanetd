package openmanet

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/openmanet/openmanetd/internal/database/models"
	"github.com/openmanet/openmanetd/internal/mind"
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

func TestESPCover(t *testing.T) {
	assert.Nil(t, espCover(nil), "no MIND: no block, mesh_nodes only")

	subnet, err := mind.NewSubnet(netip.MustParsePrefix("10.41.0.0/16"))
	require.NoError(t, err)

	got := espCover(&mindPlan{subnet: subnet})
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.41.0.0/20")}, got, "MIND: the node block")
}

func TestESPMesh(t *testing.T) {
	assert.False(t, espMesh(nil).IsValid(), "no MIND: no gateway tunnel")

	subnet, err := mind.NewSubnet(netip.MustParsePrefix("10.41.0.0/16"))
	require.NoError(t, err)

	assert.Equal(t, netip.MustParsePrefix("10.41.0.0/16"), espMesh(&mindPlan{subnet: subnet}))
}
