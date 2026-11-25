#!/usr/bin/env bash
# Resolve an installation address or cleanup ID from the same cloud identity.
set -euo pipefail
host=$1
field=$2
name=""
case "$host" in
    cpanel) id=${INTEGRATION_CPANEL_SERVER:?} ;;
    alma|ubuntu)
        name="csm-${host:0:1}${CI_JOB_ID:?}"
        receipt="raw/$CI_JOB_ID/$host.json"
        if ! id=$(jq -esr 'select(length == 1) | .[0].id | numbers | tostring
            | select(test("^[1-9][0-9]*$"))' "$receipt" 2>/dev/null); then
            echo "ERROR: cannot verify the $host creation receipt" >&2
            exit 1
        fi
        if [[ "${INTEGRATION_CPANEL_SERVER:-}" =~ ^[+]?0*${id}$ ]]; then
            echo "ERROR: $host creation receipt names the licensed cPanel server" >&2
            exit 1
        fi
        ;;
    *) exit 2 ;;
esac

# A cancelled or waived job may have no configured cPanel ID to compare.
# Only the unprotected server named for this job can be a disposable target.
# Project the needed field here: details and cloud errors are private.
if ! phctl compute server get "$id" -o json 2>/dev/null | jq -ers \
    --arg id "$id" --arg name "$name" --arg field "$field" '
    select(length == 1) | .[0] | select(.id == ($id | tonumber))
    | select(if $name == "" then .destroy_protection == true
             else .destroy_protection == false and .hostname == $name end)
    | if $field == "ip" then
          .networks.public.ipv4 | strings
          | select(test("\\A(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}\\z"))
          | select(split(".") | all(.[]; tonumber <= 255))
      elif $field == "id" and $name != "" then .id
      else empty end' 2>/dev/null; then
    echo "ERROR: cannot verify the $host server identity, protection or requested target" >&2
    exit 1
fi
