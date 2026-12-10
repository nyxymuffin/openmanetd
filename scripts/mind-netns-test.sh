#!/usr/bin/env bash
# Runs the MIND network namespace tests (internal/mind, build tag mindnetns):
# MIND managers over real packet sockets on veth pairs joined by a bridge.
#
# No root needed: unshare -rn gives the test a user and network namespace of
# its own, in which it holds CAP_NET_ADMIN and CAP_NET_RAW and sees only lo.
# The test binary is built first, outside the namespace, which has no
# network for module downloads.
#
# MIND_NETNS=1 makes the tests fail rather than skip when the namespace is
# not fresh or a bridge cannot be made, and the run fails if any test still
# reports SKIP, so the script cannot pass without running them.
#
# Usage: scripts/mind-netns-test.sh [extra go test flags, e.g. -test.run X]
set -euo pipefail

cd "$(dirname "$0")/.."

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

go test -c -tags mindnetns -o "$out/mind.netns.test" ./internal/mind/

cd internal/mind
MIND_NETNS=1 unshare -rn "$out/mind.netns.test" -test.run '^TestNetns_' -test.count 1 -test.v "$@" | tee "$out/log"

if grep -q -e '--- SKIP' "$out/log"; then
	echo "mind-netns-test: a test skipped; see the log above" >&2
	exit 1
fi

if ! grep -q -e '--- PASS: TestNetns_' "$out/log"; then
	echo "mind-netns-test: no TestNetns_ test ran" >&2
	exit 1
fi
