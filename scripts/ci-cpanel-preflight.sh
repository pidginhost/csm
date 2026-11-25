#!/usr/bin/env bash
set -euo pipefail

# cPanel is the primary target, so a release either exercises it or records
# that it did not. CSM_RELEASE_WITHOUT_CPANEL carries the operator's reason and
# must be a sentence, not a flag, so the omission is legible in release
# evidence rather than hidden behind a "1".
server="${INTEGRATION_CPANEL_SERVER:-}"
snapshot="${INTEGRATION_CPANEL_SNAPSHOT:-}"
if [ -n "${CI_COMMIT_TAG:-}" ] && [ -z "$server" ]; then
    waiver="${CSM_RELEASE_WITHOUT_CPANEL:-}"
    if [ -z "$waiver" ]; then
        echo "ERROR: release requires INTEGRATION_CPANEL_SERVER, or CSM_RELEASE_WITHOUT_CPANEL stating why it is unavailable; see docs/src/cpanel-release-tests.md" >&2
        exit 1
    fi
    waiver="${waiver#"${waiver%%[![:space:]]*}"}"
    waiver="${waiver%"${waiver##*[![:space:]]}"}"
    # Padding and flag-like values are not release evidence. Keep the reason
    # on one log line and require descriptive words after trimming it.
    if [ "${#waiver}" -lt 12 ] || [[ "$waiver" == *[[:cntrl:]]* ]] ||
        ! [[ "$waiver" =~ [[:alpha:]]{2,}[[:blank:]]+[[:alpha:]]{2,} ]]; then
        echo "ERROR: CSM_RELEASE_WITHOUT_CPANEL must state why cPanel coverage is unavailable in a single-line reason of at least 12 characters and two words" >&2
        exit 1
    fi
    echo "NOTICE: releasing WITHOUT cPanel coverage: ${waiver}" >&2
    echo "NOTICE: WHM plugin installation, mail integration, platform paths and upgrade behaviour are NOT validated by this pipeline" >&2
fi
if [ -z "$server" ] && [ -z "$snapshot" ]; then
    exit 0
fi
if [ -z "$server" ] || [ -z "$snapshot" ]; then
    echo "ERROR: INTEGRATION_CPANEL_SERVER and INTEGRATION_CPANEL_SNAPSHOT must be set together" >&2
    exit 1
fi
if ! [[ "$server" =~ ^[0-9]+$ ]]; then
    echo "ERROR: INTEGRATION_CPANEL_SERVER must be a server ID" >&2
    exit 1
fi
if ! [[ "$snapshot" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
    echo "ERROR: INTEGRATION_CPANEL_SNAPSHOT must be a snapshot name" >&2
    exit 1
fi
# The job deletes the servers it creates. The licensed test server is shared
# and cannot be recreated on demand, so a cleanup mistake must not reach it.
if ! details=$(phctl compute server get "$server" -o json); then
    echo "ERROR: cPanel test server ${server} is unavailable to the CI account" >&2
    exit 1
fi
if ! jq -e '.destroy_protection == true' >/dev/null <<< "$details"; then
    echo "ERROR: cPanel test server ${server} must have destroy protection enabled" >&2
    exit 1
fi
if ! snapshots=$(phctl compute server snapshot list "$server"); then
    echo "ERROR: snapshot inventory of cPanel test server ${server} is unavailable" >&2
    exit 1
fi
if ! awk -v target="$snapshot" '
    NR == 1 { header = ($1 == "NAME"); next }
    $1 == target { found = 1 }
    END { exit !(header && found) }
' <<< "$snapshots"; then
    echo "ERROR: snapshot ${snapshot} does not exist on cPanel test server ${server}" >&2
    exit 1
fi
