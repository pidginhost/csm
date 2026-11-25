#!/usr/bin/env bash
# ci-cpanel-rollback.sh -- restore the licensed cPanel test server to its clean
# snapshot and wait until it has booted from it with cPanel services up and a
# current licence.
#
# Usage: ci-cpanel-rollback.sh <server-id> <snapshot> <ip>
set -euo pipefail
[ "$#" = 3 ] || { echo "ERROR: usage: ci-cpanel-rollback.sh SERVER SNAPSHOT IP" >&2; exit 2; }
server=$1
snapshot=$2
ip=$3
timeout=${CPANEL_ROLLBACK_TIMEOUT:-600}
interval=${CPANEL_ROLLBACK_INTERVAL:-5}
ssh_opts=(-o ConnectTimeout=5 -o BatchMode=yes)

start=$SECONDS
phctl -f compute server snapshot rollback "$server" "$snapshot"

# The rollback is queued and the old system keeps answering for a while. Only
# an uptime shorter than the time since the request proves the host booted
# from the snapshot.
while :; do
    uptime=$(ssh "${ssh_opts[@]}" phuser@"$ip" \
        'systemctl is-active --quiet exim dovecot cpanel && cut -d. -f1 /proc/uptime' 2>/dev/null) || uptime=""
    elapsed=$((SECONDS - start))
    if [[ "$uptime" =~ ^[0-9]+$ ]] && [ "$uptime" -lt "$elapsed" ]; then
        echo "cPanel test server restored from ${snapshot} after ${elapsed}s"
        break
    fi
    if [ "$elapsed" -ge "$timeout" ]; then
        echo "ERROR: cPanel test server ${server} did not boot from ${snapshot} with cPanel services up within ${timeout}s" >&2
        exit 1
    fi
    sleep "$interval"
done

# The snapshot holds the licence file of the day it was taken, which expires
# within days; fetch the current one before any test relies on cPanel.
if ! ssh "${ssh_opts[@]}" phuser@"$ip" 'sudo bash -s' <<'LICENCE'
set -eu
/usr/local/cpanel/cpkeyclt >/dev/null
expires=$(awk -F': ' '$1 == "license_expire_time" { print $2 }' /usr/local/cpanel/cpanel.lisc)
[ "${expires:-0}" -gt "$(date +%s)" ]
LICENCE
then
    echo "ERROR: cPanel licence on test server ${server} did not refresh" >&2
    exit 1
fi
