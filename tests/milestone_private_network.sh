#!/usr/bin/env bash
# Run the HTTPS client and service processes across an isolated veth from the gateway.
set -euo pipefail

if [[ $# != 1 || ( $1 != quic && $1 != wss ) ]]; then
    printf 'Usage: bash tests/milestone_private_network.sh {quic|wss}\n' >&2
    exit 2
fi
cd -- "$(dirname -- "$0")/.."

unshare --user --map-root-user --net -- bash -s -- "$1" <<'NETNS'
set -euo pipefail
ip link set dev lo up
unshare --net -- sleep infinity &
gateway_namespace_pid=$!
trap 'kill "$gateway_namespace_pid" 2>/dev/null || true; wait "$gateway_namespace_pid" 2>/dev/null || true' EXIT

gateway_namespace="/proc/$gateway_namespace_pid/ns/net"
for _ in {1..50}; do
    if [[ -e $gateway_namespace && ! $gateway_namespace -ef /proc/self/ns/net ]]; then
        break
    fi
    sleep .02
done
if [[ ! -e $gateway_namespace || $gateway_namespace -ef /proc/self/ns/net ]]; then
    printf 'Could not create the isolated gateway network namespace.\n' >&2
    exit 1
fi

ip link add client type veth peer name gateway
ip link set dev gateway netns "$gateway_namespace_pid"
ip address add 10.203.0.2/30 dev client
ip link set dev client up
nsenter --net="$gateway_namespace" -- ip link set dev lo up
nsenter --net="$gateway_namespace" -- ip address add 10.203.0.1/30 dev gateway
nsenter --net="$gateway_namespace" -- ip link set dev gateway up
ip route get 10.203.0.1
nsenter --net="$gateway_namespace" -- ip route get 10.203.0.2

# Build with the already cached modules. The namespaces have no outside route.
GOWORK=off GOPROXY=off python3 -B tests/milestone_e2e.py --gateway-netns "$gateway_namespace" \
    --mixed-upload --rollout-upload-replica "$1" --rollout-load
NETNS
