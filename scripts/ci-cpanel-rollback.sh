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

# Use the runner's monotonic clock. Wall-clock adjustments during a poll
# must never make the pre-rollback system look young enough.
uptime_ticks() {
    local up
    up=$(cut -d" " -f1 /proc/uptime) || return 1
    echo "$((10#${up/./}))"
}
start=$(uptime_ticks)
phctl -f compute server snapshot rollback "$server" "$snapshot"

# The rollback is queued and the old system keeps answering for a while. Only
# an uptime shorter than the time since the request proves the host booted
# from the snapshot.
while :; do
    now=$(uptime_ticks)
    age_ticks=$((now - start))
    elapsed=$((age_ticks / 100))
    if [ "$elapsed" -ge "$timeout" ]; then
        echo "ERROR: cPanel test server ${server} did not boot from ${snapshot} with cPanel services up within ${timeout}s" >&2
        exit 1
    fi
    # Compare against time BEFORE sampling remotely. Allow one clock tick for
    # truncation at the start of the request and in the reported uptime.
    uptime=$(timeout "$((timeout - elapsed))" ssh "${ssh_opts[@]}" phuser@"$ip" \
        'for unit in exim dovecot cpanel; do systemctl is-active --quiet "$unit" || exit 1; done
         cut -d" " -f1 /proc/uptime' 2>/dev/null) || uptime=""
    if [[ "$uptime" =~ ^[0-9]+\.[0-9]{2}$ ]] && (( 10#${uptime/./} < age_ticks - 1 )); then
        echo "cPanel test server restored from ${snapshot} after ${elapsed}s"
        break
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
