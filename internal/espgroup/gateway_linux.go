package espgroup

import (
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
)

// The gateway tunnel: a follower sends what it routes into the mesh for
// addresses outside it through an ESP tunnel to its group's gateway, which
// forwards it and tunnels the replies back (FollowerPolicies,
// GatewayPolicies, FollowerTunnelPolicies). Tunnel SAs are keyed like
// transport ones (SAKey) and announced with KindAnnounceTunnel. A follower
// accepts them only from the gateway it follows; a gateway from any group
// member, the hello key's MAC having shown it holds the group key.

// txKey names an outbound SA: its destination, and whether it is the
// gateway tunnel (a node may hold both a transport and a tunnel SA to the
// same node).
type txKey struct {
	dst    netip.Addr
	tunnel bool
}

// rolePolicies is the run's gateway tunnel policies for its current role:
// none without a mesh subnet; a gateway's blocks and its followers'
// tunnels; or a follower's tunnel to Via, blocked with no Via.
func (r *run) rolePolicies() []netlink.XfrmPolicy {
	if !r.mesh.IsValid() {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.role.Self {
		return FollowerPolicies(r.local, r.mesh, r.meshIdx, r.role.Via, r.lan)
	}

	out := make([]netlink.XfrmPolicy, 0, 5*len(r.cover)+3*len(r.followers))
	for _, p := range r.cover {
		out = append(out, GatewayPolicies(p)...)
	}

	for f := range r.followers {
		out = append(out, FollowerTunnelPolicies(r.local, f)...)
	}

	return out
}

// setRole records role for the tick loop to apply (applyRole). It is
// called from MIND's goroutine; the kernel work and the prune it may need
// stay on the tick loop.
func (r *run) setRole(role GatewayRole) {
	r.mu.Lock()
	r.nextRole = role
	r.mu.Unlock()
}

// applyRole moves the run to the role setRole last recorded: it installs
// the new role's policies over the old (same selectors are replaced in
// place, so a follower switching gateways never sends in clear), removes
// the old role's tunnel SAs and, once the run has pruned, its leftover
// policies. Tick loop only.
func (r *run) applyRole() {
	r.roleMu.Lock()
	defer r.roleMu.Unlock()

	r.mu.Lock()
	old, role := r.role, r.nextRole

	if old == role {
		r.mu.Unlock()

		return
	}

	r.role = role

	var drop []netip.Addr // tunnel peers whose SAs go

	if old.Via.IsValid() && (role.Self || old.Via != role.Via) {
		drop = append(drop, old.Via)
	}

	if old.Self && !role.Self {
		for f := range r.followers {
			drop = append(drop, f)
		}

		clear(r.followers)
	}
	r.mu.Unlock()

	if !r.mesh.IsValid() {
		return
	}

	r.log.Info().Bool("gateway", role.Self).Stringer("via", role.Via).Msg("ESP: gateway tunnel role changed")

	r.applyRolePolicies()

	for _, p := range drop {
		r.dropTunnel(p)
	}
}

// applyRolePolicies installs the role's policies and, once the run has
// pruned (before that an earlier run's or the boot guard's may still be
// needed), removes the ones it no longer wants. Tick loop only, with
// roleMu held.
func (r *run) applyRolePolicies() {
	if err := r.kernel.InstallPolicies(r.rolePolicies()); err != nil {
		r.fail("install gateway tunnel policies", err)

		return
	}

	if r.pruned {
		r.pruneStalePolicies()
	}
}

// readLAN reads the node's non-mesh networks (Kernel.LANPrefixes); on
// failure it keeps none, so their traffic to the node's mesh address must
// come through the tunnel until the next read.
func (r *run) readLAN() []netip.Prefix {
	lan, err := r.kernel.LANPrefixes(r.meshIdx, r.loIndex, r.mesh)
	if err != nil {
		r.fail("read the node's networks", err)

		return nil
	}

	return lan
}

// syncLAN re-reads a follower's non-mesh networks and updates their
// bypasses when they changed. It runs with the peer sync, on the tick
// loop.
func (r *run) syncLAN() {
	if !r.mesh.IsValid() {
		return
	}

	r.mu.Lock()
	self := r.role.Self
	r.mu.Unlock()

	if self {
		return
	}

	lan := r.readLAN()

	r.roleMu.Lock()
	defer r.roleMu.Unlock()

	r.mu.Lock()
	same := slices.Equal(lan, r.lan)
	r.lan = lan
	r.mu.Unlock()

	if !same {
		r.applyRolePolicies()
	}
}

// tunnelAllowed reports whether a tunnel SA with peer may be made or
// accepted: on a gateway, with any group member; on a follower, with the
// gateway it follows.
func (r *run) tunnelAllowed(peer netip.Addr) bool {
	if !r.mesh.IsValid() || !peer.Is4() || peer == r.local {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.role.Self {
		return r.inCover(peer)
	}

	return r.role.Via == peer
}

// addFollower installs a gateway's tunnel policies for follower f, once,
// after f's tunnel SA to it is in. It reports false when this node is no
// longer a gateway or the install failed.
func (r *run) addFollower(f netip.Addr) bool {
	r.roleMu.Lock()
	defer r.roleMu.Unlock()

	r.mu.Lock()
	_, have := r.followers[f]
	self := r.role.Self
	r.mu.Unlock()

	if have {
		return true
	}

	if !self {
		return false
	}

	if err := r.kernel.InstallPolicies(FollowerTunnelPolicies(r.local, f)); err != nil {
		_ = r.kernel.RemovePolicies(FollowerTunnelPolicies(r.local, f)) // undo a partial install
		r.fail("install follower tunnel policies", err)

		return false
	}

	r.mu.Lock()
	r.followers[f] = struct{}{}
	r.mu.Unlock()

	return true
}

// dropFollower removes a gateway's tunnel policies for f, whose tunnel SA
// to it went (idle, evicted, or replaced by none). The gateway's blocks
// then drop what f sends or is sent in clear.
func (r *run) dropFollower(f netip.Addr) {
	r.roleMu.Lock()
	defer r.roleMu.Unlock()

	r.mu.Lock()
	_, have := r.followers[f]
	delete(r.followers, f)
	r.mu.Unlock()

	if !have {
		return
	}

	if err := r.kernel.RemovePolicies(FollowerTunnelPolicies(r.local, f)); err != nil {
		r.fail("remove follower tunnel policies", err)
	}

	r.dropTunnel(f)
}

// dropTunnel removes the tunnel SAs with peer, both directions.
func (r *run) dropTunnel(peer netip.Addr) {
	k := txKey{dst: peer, tunnel: true}
	f := flow{src: peer, dst: r.local, tunnel: true}

	r.mu.Lock()
	t := r.tx[k]

	if t != nil && t.busy {
		// Mid-install: installDue removes it once the install returns.
		t.retired = true
		t = nil
	} else {
		delete(r.tx, k)
	}

	spi, in := r.inbound[f]
	delete(r.inbound, f)
	delete(r.rxIdle, f)

	if in {
		r.filterDirt = true
	}
	r.mu.Unlock()

	if t != nil {
		if t.installed {
			_ = ignoreNotFound(r.kernel.DeleteSA(r.local, peer, t.spi)) // best effort: the tunnel is no longer wanted
		}

		clear(t.key)
	}

	if in {
		r.checker.forget(f)
		_ = ignoreNotFound(r.kernel.DeleteSA(peer, r.local, spi)) // best effort: the tunnel is no longer wanted
	}
}

// isGateway reports whether the run serves as its group's gateway.
func (r *run) isGateway() bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.role.Self
}
