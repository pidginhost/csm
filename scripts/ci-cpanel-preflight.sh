#!/usr/bin/env bash
set -euo pipefail

# cPanel is the primary target, so a release either exercises it or records
# that it did not. CSM_RELEASE_WITHOUT_CPANEL carries the operator's reason and
# must be a sentence, not a flag, so the omission is legible in release
# evidence rather than hidden behind a "1".
server="${INTEGRATION_CPANEL_SERVER:-}"
snapshot="${INTEGRATION_CPANEL_SNAPSHOT:-}"
if [[ -n "$server" || -n "$snapshot" ]]; then
    if [[ -z "$server" ]] || [[ -z "$snapshot" ]]; then
        echo "ERROR: INTEGRATION_CPANEL_SERVER and INTEGRATION_CPANEL_SNAPSHOT must be set together" >&2
        exit 1
    fi
    if ! [[ "$server" =~ ^[1-9][0-9]*$ ]]; then
        echo "ERROR: INTEGRATION_CPANEL_SERVER must be a server ID" >&2
        exit 1
    fi
    if ! [[ "$snapshot" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
        echo "ERROR: INTEGRATION_CPANEL_SNAPSHOT must be a snapshot name" >&2
        exit 1
    fi
elif [[ -n "${CI_COMMIT_TAG:-}" ]]; then
    waiver="${CSM_RELEASE_WITHOUT_CPANEL:-}"
    if [[ -z "$waiver" ]]; then
        echo "ERROR: release requires INTEGRATION_CPANEL_SERVER, or CSM_RELEASE_WITHOUT_CPANEL stating why it is unavailable; see docs/src/cpanel-release-tests.md" >&2
        exit 1
    fi
    waiver="${waiver#"${waiver%%[![:space:]]*}"}"
    waiver="${waiver%"${waiver##*[![:space:]]}"}"
    # Padding and flag-like values are not release evidence. Keep the reason
    # on one log line and require descriptive words after trimming it.
    if [[ "${#waiver}" -lt 12 ]] || [[ "$waiver" == *[[:cntrl:]]* ]] ||
        ! [[ "$waiver" =~ [[:alpha:]]{2,}[[:blank:]]+[[:alpha:]]{2,} ]]; then
        echo "ERROR: CSM_RELEASE_WITHOUT_CPANEL must state why cPanel coverage is unavailable in a single-line reason of at least 12 characters and two words" >&2
        exit 1
    fi
    # The reason stays in private evidence. Reject obvious identifiers
    # here before the summary job checks it against the private terms.
    if [[ "$waiver" =~ [@/\\] ]] || [[ "$waiver" =~ [.:][^[:blank:]] ]]; then
        echo "ERROR: CSM_RELEASE_WITHOUT_CPANEL must not contain an address, hostname, mailbox or path" >&2
        exit 1
    fi
    echo "NOTICE: releasing WITHOUT cPanel coverage" >&2
    echo "NOTICE: WHM plugin installation, mail integration, platform paths and upgrade behaviour are NOT validated by this pipeline" >&2
    exit 0
elif [[ "${INTEGRATION_CPANEL:-}" == 1 ]]; then
    echo "ERROR: INTEGRATION_CPANEL=1 needs INTEGRATION_CPANEL_SERVER and INTEGRATION_CPANEL_SNAPSHOT" >&2
    exit 1
fi
# cPanel locks the licence after too many reboots, and every run restores and
# boots the server. Spend that on releases and on runs that ask for it.
if [[ -z "${CI_COMMIT_TAG:-}" ]] && [[ "${INTEGRATION_CPANEL:-}" != 1 ]]; then
    echo "NOTICE: skipping cPanel checks in this job. Set INTEGRATION_CPANEL=1 on the manual integration job to include them" >&2
    exit 0
fi
# The job deletes the servers it creates. The licensed test server is shared
# and cannot be recreated on demand, so a cleanup mistake must not reach it.
ip=$(bash "$(dirname "$0")/ci-integration-target.sh" cpanel ip)
if ! snapshots=$(phctl compute server snapshot list "$server" -o json 2>/dev/null); then
    echo "ERROR: snapshot inventory of cPanel test server ${server} is unavailable" >&2
    exit 1
fi
# Restoring saved memory resumes the old uptime. Only a completed disk
# snapshot can supply the fresh boot that the readiness check requires.
if ! jq -e --arg name "$snapshot" 'any(.[]; .name == $name and
    .includes_memory == false and (.state == "" or .state == "ready"))' >/dev/null <<< "$snapshots"; then
    echo "ERROR: cPanel test server needs a completed disk snapshot named ${snapshot}" >&2
    exit 1
fi
printf '%s\n' "$ip"
