package auth

import "context"

// ContextWithPeerUID lets black-box tests hand AgentSocketHandler a peer
// uid without a real socket.
func ContextWithPeerUID(ctx context.Context, uid int) context.Context {
	return context.WithValue(ctx, ctxKeyPeerUID, agentPeer{uid: uid})
}
