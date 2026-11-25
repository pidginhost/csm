#!/usr/bin/env bash
# Only creation receipts from this job authorize deletion. The licensed host
# must never reach the deletion tool, even on an interrupted or failed create.
set -euo pipefail
ids=()
status=0
for host in alma ubuntu; do
    receipt="raw/${CI_JOB_ID:?}/$host.json"
    [ -e "$receipt" ] || continue
    if ! id=$(jq -esr '
        select(length == 1) | .[0].id | numbers | tostring
        | select(test("^[1-9][0-9]*$"))' "$receipt" 2>/dev/null); then
        echo "ERROR: cannot verify the $host creation receipt" >&2
        status=1
        continue
    fi
    if [[ "${INTEGRATION_CPANEL_SERVER:-}" =~ ^0*${id}$ ]]; then
        echo "ERROR: refusing to delete the licensed cPanel server" >&2
        status=1
        continue
    fi
    ids+=("$id")
done
./scripts/ci-delete-server.sh "${ids[@]}" || status=1
exit "$status"
