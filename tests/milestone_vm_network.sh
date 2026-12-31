#!/usr/bin/env bash
# Build the pinned Go binaries and run the isolated two-VM RTT acceptance.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || ( $1 != quic && $1 != wss ) ]]; then
    printf 'Usage: bash tests/milestone_vm_network.sh {quic|wss} [RTT_MS]\n' >&2
    exit 2
fi
rtt_ms=${2:-10}
if [[ ! $rtt_ms =~ ^[1-9][0-9]{0,2}$ ]] || (( rtt_ms % 2 != 0 || rtt_ms > 100 )); then
    printf 'RTT_MS must be an even integer from 2 to 100.\n' >&2
    exit 2
fi
cd -- "$(dirname -- "$0")/.."
lab_inputs=$(mktemp -d)
trap 'rm -rf -- "$lab_inputs"' EXIT
lab_image=outgate-rtt-lab:local
docker build -t "$lab_image" - < tests/milestone_vm.Dockerfile

mkdir "$lab_inputs/bin"
export GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go build -o "$lab_inputs/bin/outgate" ./cmd/outgate
go build -o "$lab_inputs/bin/caller" ./tests/testdata/milestone_caller
go -C ../outgate-service-template build -o "$lab_inputs/bin/service" ./cmd/service
go version -m "$lab_inputs/bin/outgate" "$lab_inputs/bin/service" | awk '
    /^[^[:space:]]/ {binary = $1; sub(/^.*\//, "", binary)}
    $1 == "dep" && $2 == "github.com/solodyagin/outgate-sdk" {print binary, $3}
'
cp tests/milestone_{e2e,rollout_load,remote_gateway}.py tests/milestone_vm_controller.sh "$lab_inputs/"

docker run --rm --network none --tmpfs /lab:rw,exec,size=2g --cap-add NET_ADMIN --device /dev/net/tun \
    --mount "type=bind,source=$lab_inputs,target=/inputs,readonly" \
    "$lab_image" bash /inputs/milestone_vm_controller.sh "$1" "$rtt_ms"
