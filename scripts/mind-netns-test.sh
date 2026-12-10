#!/usr/bin/env bash
# Runs the MIND network namespace tests (internal/mind, build tag mindnetns):
# MIND managers over real packet sockets on veth pairs joined by a bridge.
#
# No root needed: unshare -rn gives the test a user and network namespace of
# its own, in which it holds CAP_NET_ADMIN and CAP_NET_RAW and sees only lo.
# The test binary is built first, outside the namespace, which has no
# network for module downloads.
#
# Usage: scripts/mind-netns-test.sh [extra go test flags, e.g. -test.run X]
set -euo pipefail

cd "$(dirname "$0")/.."

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

go test -c -tags mindnetns -o "$out/mind.netns.test" ./internal/mind/

cd internal/mind
unshare -rn "$out/mind.netns.test" -test.run '^TestNetns_' -test.count 1 -test.v "$@"
