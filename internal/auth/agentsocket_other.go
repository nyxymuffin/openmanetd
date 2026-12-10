//go:build !linux

package auth

import "net"

// agentSocketSupported is false: the agent socket needs Linux's peer
// credentials (SO_PEERCRED).
const agentSocketSupported = false

func checkPrivateDir(string) error { return errAgentSocketPlatform }

func checkAncestors(string) error { return errAgentSocketPlatform }

func peerCredentials(*net.UnixConn) (agentPeer, error) { return agentPeer{}, errAgentSocketPlatform }
