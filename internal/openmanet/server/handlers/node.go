package handlers

import (
	"context"

	"connectrpc.com/connect"
	proto "github.com/openmanet/openmanetd/internal/api/openmanet/network/v1"
	serviceproto "github.com/openmanet/openmanetd/internal/api/openmanet/service/v1"
	"github.com/openmanet/openmanetd/internal/database/models"
	"github.com/rs/zerolog"
	"google.golang.org/protobuf/types/known/emptypb"
)

// MeshWatcher is told that a client is watching the mesh pages, so MIND
// keeps pulling node info while it does and for 300 s after (the viewer).
// *mind.WatchTracker implements it. ListNodes, GetNode, GetMeshSnapshot
// and GetMeshTopology call it.
type MeshWatcher interface {
	Watch()
}

type NodeService struct {
	DB  *models.Queries
	Log zerolog.Logger
	// Watcher is told when the node list is read; nil when MIND is off.
	Watcher MeshWatcher
}

func (n *NodeService) watch() {
	if n.Watcher != nil {
		n.Watcher.Watch()
	}
}

func (n *NodeService) ListNodes(ctx context.Context, _ *emptypb.Empty) (*serviceproto.ListNodesResponse, error) {
	n.Log.Debug().Msg("ListNodes Request Received")
	n.watch()

	nodes, err := n.DB.ListMeshNodes(ctx)
	if err != nil {
		n.Log.Error().Err(err).Msg("Failed to list mesh nodes")

		return nil, connect.NewError(connect.CodeInternal, err)
	}

	protoNodes := make([]*proto.Node, 0, len(nodes))
	for _, node := range nodes {
		protoNodes = append(protoNodes, &proto.Node{
			Mac:      node.MacAddr,
			Hostname: node.Hostname,
			Ipaddr:   node.IpAddr,
			Position: nodePosition(&node),
		})
	}

	return &serviceproto.ListNodesResponse{Nodes: protoNodes}, nil
}

// nodePosition returns a row's position, or nil when the node has no fix,
// rather than reporting it at 0,0.
func nodePosition(node *models.MeshNode) *proto.Position {
	if !node.Latitude.Valid || !node.Longitude.Valid {
		return nil
	}

	return &proto.Position{
		Latitude:  node.Latitude.Float64,
		Longitude: node.Longitude.Float64,
		Altitude:  float32(node.Altitude.Float64),
	}
}

func (n *NodeService) GetNode(ctx context.Context, req *serviceproto.GetNodeRequest) (*serviceproto.GetNodeResponse, error) {
	n.Log.Debug().Msgf("GetNode Request Received for hostname: %s", req.Hostname)
	n.watch()

	node, err := n.DB.GetMeshNodeByHostname(ctx, req.Hostname)
	if err != nil {
		n.Log.Error().Err(err).Msgf("Failed to get mesh node with hostname: %s", req.Hostname)

		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return &serviceproto.GetNodeResponse{
		Node: &proto.Node{
			Mac:      node.MacAddr,
			Hostname: node.Hostname,
			Ipaddr:   node.IpAddr,
		},
	}, nil
}
