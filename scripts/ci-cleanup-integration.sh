#!/usr/bin/env bash
# Only creation receipts from this job authorize deletion. The licensed host
# must never reach the deletion tool, even on an interrupted or failed create.
set -euo pipefail
cleanup_host() {
    local host=$1 receipt="raw/${CI_JOB_ID:?}/$1.json" id
    [[ -e "$receipt" ]] || return 0
    id=$(bash scripts/ci-integration-target.sh "$host" id) || return 1
    ./scripts/ci-delete-server.sh "$id" || return 1
    mv "$receipt" "$receipt.deleted"
}

pids=()
for host in alma ubuntu; do
    cleanup_host "$host" &
    pids+=("$!")
done
status=0
for pid in "${pids[@]}"; do
    wait "$pid" || status=1
done
exit "$status"
