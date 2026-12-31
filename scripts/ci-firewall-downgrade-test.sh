#!/usr/bin/env bash
# Move the saved firewall lists between the last release without the firewall
# database and the given package, both ways, on a disposable test server.
set -euo pipefail
[[ "${CSM_FIREWALL_DOWNGRADE_TEST:-}" = 1 ]] || { echo "ERROR: disposable server marker required" >&2; exit 1; }
[[ "$(id -u)" = 0 ]] || { echo "ERROR: test requires root" >&2; exit 1; }
new=$(realpath -e "${1:?usage: ci-firewall-downgrade-test.sh <package>}")

release=https://github.com/pidginhost/csm/releases/download/v4.26.0
case "$new" in
    *.rpm) old=csm-4.26.0-1.x86_64.rpm sum=f3507cbbb6ea426583e6a6e50c151404f5f0c6619962ce9d0f7d34877e18d421 ;;
    *.deb) old=csm_4.26.0_amd64.deb sum=5fe60b4e873caf7eb5c457d71d110e4415e7caeae1d66720696be920200186a4 ;;
    *) echo "ERROR: expected an rpm or deb package" >&2; exit 1 ;;
esac

state=/var/lib/csm/state
dropin=/etc/csm/conf.d/99-firewall-downgrade.yaml
work=$(mktemp -d /var/lib/csm-firewall-downgrade.XXXXXX)
[[ ! -e "$dropin" ]] || { echo "ERROR: $dropin already exists" >&2; exit 1; }
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --max-time 300 "$release/$old" -o "$work/$old"
printf '%s  %s\n' "$sum" "$work/$old" | sha256sum --check --status

put() {
    case "$1" in
        *.rpm) rpm -U --oldpackage --replacepkgs "$1" ;;
        *.deb) dpkg --install "$1" ;;
    esac > "$work/install.log" 2>&1 || { cat "$work/install.log" >&2; return 1; }
    /opt/csm/csm rehash > /dev/null
}

finish() {
    local status=$?
    trap - EXIT
    if [[ "$status" -ne 0 ]]; then
        systemctl show csm.service -p ActiveState -p Result -p ExecMainStatus -p NRestarts || true
        journalctl -u csm.service --no-pager -o cat -n 40 || true
        ls -la "$state/firewall" || true
    fi
    systemctl stop csm.service || status=1
    nft delete table inet csm 2>/dev/null || true
    rm -f -- "$dropin" || status=1
    if [[ -d "$work/state" ]]; then
        rm -rf -- "$state" && mv "$work/state" "$state" || status=1
    fi
    put "$new" || status=1
    rm -rf -- "$work" || status=1
    exit "$status"
}
trap finish EXIT

# The connections this test runs over must survive the firewall.
peers=$(ss -Htn state established '( sport = :22 )' | awk '{ sub(/:[0-9]+$/, "", $4); gsub(/[][]/, "", $4); sub(/^::ffff:/, "", $4); print $4 }' | sort -u | paste -sd, -)
cat > "$dropin" <<CONFIG
infra_ips: [${peers:-127.0.0.1}]
alerts:
  email:
    enabled: false
  webhook:
    enabled: false
auto_response:
  enabled: false
  dry_run: true
firewall:
  enabled: true
updates:
  check_enabled: false
CONFIG

# rows prints every saved entry in full, so a lost or moved end time shows.
rows() {
    python3 - "$state/firewall/state.json" <<'PY'
import json, sys
saved = json.load(open(sys.argv[1]))
for kind in ("blocked", "blocked_nets", "allowed", "port_allowed"):
    for row in saved.get(kind) or []:
        print(kind, json.dumps(row, sort_keys=True))
PY
}

fail() { echo "ERROR: $1" >&2; exit 1; }

# hop installs a package and expects the lists, and their effect, unchanged.
hop() {
    local package=$1 before
    before=$(rows)
    systemctl stop csm.service
    put "$package"
    systemctl start csm.service
    [[ "$(rows)" = "$before" ]] || { diff <(echo "$before") <(rows) >&2 || true; fail "the lists changed on the way to $(/opt/csm/csm version)"; }
    [[ "$(find "$state/firewall" -name 'state.json*' | wc -l)" = 1 ]] || fail "more than one state.json"
    in_effect
}

# in_effect compares the running rules with what was asked for so far.
in_effect() {
    local rules address
    rules=$(nft list table inet csm)
    for address in "${blocked[@]}"; do
        grep -qF "$address" <<< "$rules" || fail "$address is not in the running rules of $(/opt/csm/csm version)"
        rows | grep -qF "\"$address" || fail "$address is not saved"
    done
    for address in "${released[@]}"; do
        ! grep -qF "$address" <<< "$rules" || fail "$address came back in the running rules of $(/opt/csm/csm version)"
        ! rows | grep -qF "\"$address\"" || fail "$address came back"
    done
}

fw() { /opt/csm/csm firewall "$@" > "$work/command.log" 2>&1 || { cat "$work/command.log" >&2; fail "csm firewall $*"; }; }

# window_ends waits for the timer to roll the unconfirmed changes back.
window_ends() {
    for _ in $(seq 180); do
        [[ -e "$state/firewall/confirm_pending" ]] || return 0
        sleep 1
    done
    fail "the confirmation window did not end"
}

systemctl stop csm.service || true
mv "$state" "$work/state"
put "$work/$old"
systemctl start csm.service

fw deny 192.0.2.10 "permanent"
fw deny 192.0.2.11 "removed later by the new version"
fw tempban 192.0.2.12 12h "timed"
fw deny-subnet 198.51.100.0/24 "subnet"
fw allow 203.0.113.10 "allowed"
fw allow-port 203.0.113.11 3306 "port"
fw restart # a port allow takes effect with the next full apply
blocked=(192.0.2.10 192.0.2.11 192.0.2.12 198.51.100.0 203.0.113.10 203.0.113.11) released=()
in_effect

echo "Upgrade"
hop "$new"
[[ -s "$state/firewall/firewall.db" ]] || fail "the new version has no firewall database"
fw remove 192.0.2.11
fw tempban 192.0.2.13 6h "timed by the new version"
fw tempallow 203.0.113.12 6h "timed allow"
blocked=(192.0.2.10 192.0.2.12 192.0.2.13 198.51.100.0 203.0.113.10 203.0.113.11 203.0.113.12) released=(192.0.2.11)
in_effect

echo "Downgrade after the documented check"
systemctl stop csm.service
/opt/csm/csm store prepare-downgrade
hop "$work/$old"
fw remove 192.0.2.13
fw deny 192.0.2.14 "by the old version"
blocked=(192.0.2.10 192.0.2.12 192.0.2.14 198.51.100.0 203.0.113.10 203.0.113.11 203.0.113.12) released=(192.0.2.11 192.0.2.13)
in_effect

echo "Upgrade again: the older version's changes win over the database"
hop "$new"
fw remove-subnet 198.51.100.0/24
blocked=(192.0.2.10 192.0.2.12 192.0.2.14 203.0.113.10 203.0.113.11 203.0.113.12) released+=(198.51.100.0)
in_effect

echo "Downgrade without the check, and back"
hop "$work/$old"
hop "$new"

echo "A confirmation window opened by the new version, ended by the old"
kept=$(rows)
fw apply-confirmed 2
fw deny 192.0.2.15 "inside the window"
blocked+=(192.0.2.15)
hop "$work/$old"
window_ends
unset 'blocked[-1]'
released+=(192.0.2.15)
[[ "$(rows)" = "$kept" ]] || { diff <(echo "$kept") <(rows) >&2 || true; fail "the rollback kept changes of the window"; }
hop "$new"

echo "A confirmation window opened by the old version, ended by the new"
hop "$work/$old"
fw apply-confirmed 2
fw deny 192.0.2.16 "inside the window"
blocked+=(192.0.2.16)
hop "$new"
window_ends
unset 'blocked[-1]'
released+=(192.0.2.16)
[[ "$(rows)" = "$kept" ]] || { diff <(echo "$kept") <(rows) >&2 || true; fail "the rollback kept changes of the window"; }
in_effect
echo "CSM_FIREWALL_DOWNGRADE_PASS"
