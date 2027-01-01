#!/usr/bin/env bash
# Move the saved firewall lists between the last release without the firewall
# database and the given package, both ways, on a disposable test server.
set -euo pipefail
fail() { echo "ERROR: $1" >&2; exit 1; }
[[ "${CSM_FIREWALL_DOWNGRADE_TEST:-}" = 1 ]] || fail "disposable server marker required"
[[ "$(id -u)" = 0 ]] || fail "test requires root"
# Shows where the test stopped when its connection is lost.
if [[ -n "${CSM_TEST_TRACE:-}" ]]; then
    exec 9> "$CSM_TEST_TRACE"
    BASH_XTRACEFD=9 PS4='+ $EPOCHSECONDS '
    set -x
fi
new=$(realpath -e "${1:?usage: ci-firewall-downgrade-test.sh <package> <SSH peer>}")
# The remote shell knows which connection must survive the firewall. sudo
# need not preserve SSH_CONNECTION, and a guessed peer can lock out the job.
peer=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "${2:?missing SSH peer}")

release=https://github.com/pidginhost/csm/releases/download/v4.26.0
case "$new" in
    *.rpm) old=csm-4.26.0-1.x86_64.rpm sum=f3507cbbb6ea426583e6a6e50c151404f5f0c6619962ce9d0f7d34877e18d421 ;;
    *.deb) old=csm_4.26.0_amd64.deb sum=5fe60b4e873caf7eb5c457d71d110e4415e7caeae1d66720696be920200186a4 ;;
    *) fail "expected an rpm or deb package" ;;
esac

state=/var/lib/csm/state
dropin=/etc/csm/conf.d/99-firewall-downgrade.yaml
[[ ! -e "$dropin" ]] || fail "$dropin already exists"
work=$(mktemp -d /var/lib/csm-firewall-downgrade.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
# The integration job has already installed and started this candidate.
sha256sum /opt/csm/csm > "$work/candidate.sha256"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --max-time 300 "$release/$old" -o "$work/$old"
printf '%s  %s\n' "$sum" "$work/$old" | sha256sum --check --status

put() {
    case "$1" in
        *.rpm) rpm -U --oldpackage --replacepkgs "$1" ;;
        *.deb) dpkg --install "$1" ;;
    esac > "$work/install.log" 2>&1 || fail "package installation failed"
    if [[ "$1" = "$new" ]]; then
        sha256sum --check --status "$work/candidate.sha256" || fail "wrong candidate binary"
    fi
    /opt/csm/csm rehash > /dev/null
}

stop_csm() {
    local active
    systemctl stop csm.service || return 1
    active=$(systemctl show csm.service -p ActiveState --value) || return 1
    [[ "$active" = inactive ]] || { echo "ERROR: CSM did not stop" >&2; return 1; }
}

finish() {
    local status=$?
    trap - EXIT
    [[ -d "$work/state" ]] || fail "could not set aside the original state"
    if [[ "$status" -ne 0 ]]; then
        systemctl show csm.service -p ActiveState -p Result -p ExecMainStatus -p NRestarts || true
    fi
    # Never discard the original state when cleanup fails.
    stop_csm || fail "cannot stop CSM, original state kept in $work"
    nft delete table inet csm 2>/dev/null || status=1
    rm -f -- "$dropin"
    if [[ -e "$state" ]]; then mv "$state" "$work/trial"; fi
    mv "$work/state" "$state"
    put "$new"
    rm -rf -- "$work"
    [[ "$status" = 0 && "$completed" = 1 ]] || exit 1
    echo "CSM_FIREWALL_DOWNGRADE_PASS"
}

# Carry every row forward across commands as well as package changes.
# Only the requested row may change. The clock is checked at nanosecond
# precision, including the stop and the downgrade check before each install.
verify() {
    python3 - "$state/firewall" "$work" "$@" <<'PY'
import calendar, json, re, sys, time
from pathlib import Path

root, work = map(Path, sys.argv[1:3])
step, *args = sys.argv[3:]
def require(ok, message):
    if not ok:
        sys.exit("ERROR: " + step + ": " + message)

def timestamp(value):
    match = re.fullmatch(r"(.{19})(?:\.(\d{1,9}))?Z", value)
    require(match, "invalid UTC checkpoint")
    second = calendar.timegm(time.strptime(match[1], "%Y-%m-%dT%H:%M:%S"))
    return second * 10**9 + int((match[2] or "").ljust(9, "0"))

kinds = ("blocked", "blocked_nets", "allowed", "port_allowed")
previous = work / "expected.json"
if step == "seed":
    expected = {k: [] for k in kinds}
    before, since, boot = 0, 0, "previous"
else:
    expected, before, since, boot = json.loads(previous.read_text())

clock = json.loads((root / "lease.json").read_text())
now, uptime = timestamp(clock["lease"]), clock["since_boot"]
require(now >= before and uptime >= since, "firewall clock went backwards")
if step == "start" and boot == "previous":
    boot = clock["boot_id"]
    require(boot and boot != "previous", "checkpoint has the wrong boot")
require(clock["boot_id"] == boot, "checkpoint has the wrong boot")
if step in ("start", "restart", "apply-confirmed", "tempban"):
    require(now > before and uptime > since, "service did not advance its checkpoint")
if step == "start":
    status = json.loads((work / "status.json").read_text())
    automation = status["automation"]
    require(status["status"] == "running" and automation["firewall_managed"], "no live firewall")
    require(not automation.get("firewall_copy_error"), "copy is behind")
    current = "firewall.db.v1" in status["capabilities"]
    require(current == (args[0] == "new"), "wrong running package")
    if current:
        require((root / "firewall.db").stat().st_size, "missing firewall database")
    else:
        require(status["version"].lstrip("v") == "4.26.0", "wrong baseline version")

path = root / "state.json"
if path.exists() or any(expected.values()):
    saved = json.loads(path.read_text())
    actual = {k: saved[k] or [] for k in kinds}
    for name in ("state", "lease"):
        require(len(list(root.glob(name + ".json*"))) == 1, "unexpected copies of " + name)
else:
    actual = {k: [] for k in kinds}

add = {"deny":"blocked", "tempban":"blocked", "deny-subnet":"blocked_nets",
       "allow":"allowed", "tempallow":"allowed", "allow-port":"port_allowed"}
if step in add:
    kind = add[step]
    key = "cidr" if kind == "blocked_nets" else "ip"
    matches = [r for r in actual[kind] if r[key] == args[0]]
    require(len(matches) == 1, "missing or duplicate " + kind + " entry")
    row = matches[0]
    require(row["reason"] == args[-1], "wrong reason")
    if step == "allow-port":
        require(row["port"] == int(args[1]) and row["proto"] == "tcp", "wrong port allow")
    else:
        timed = row.get("expires_at", "0001-01-01T00:00:00Z") != "0001-01-01T00:00:00Z"
        require(timed == step.startswith("temp"), "wrong expiry")
    expected[kind].append(row)
elif step in ("remove", "remove-subnet", "rollback"):
    kind, key = ("blocked_nets", "cidr") if step == "remove-subnet" else ("blocked", "ip")
    matches = [r for r in expected[kind] if r[key] == args[0]]
    require(len(matches) == 1, "missing entry before removal")
    expected[kind].remove(matches[0])
for kind in kinds:
    require(actual[kind] == expected[kind], "unexpected change in " + kind)

if step == "live":
    for kind, name in (("blocked", "blocked_ips"), ("allowed", "allowed_ips"), ("blocked_nets", "blocked_nets")):
        rules = (work / name).read_text()
        require(re.search(r"\bset\s+" + name + r"\s*\{", rules), "missing kernel set " + name)
        # The interval printer may show a range instead of a prefix.
        rules = rules.replace("198.51.100.0-198.51.100.255", "198.51.100.0/24")
        addresses = set(re.findall(r"(?<![\d.])(?:\d+\.){3}\d+(?:/\d+)?", rules))
        wanted = {r.get("ip", r.get("cidr")) for r in expected[kind]}
        require(addresses == wanted, "wrong kernel set " + name)
    rules = (work / "table").read_text()
    for row in expected["port_allowed"]:
        port = [row["proto"], "dport", str(row["port"])]
        require(any(row["ip"] in words and words[-4:] == port + ["accept"]
                    for words in map(str.split, rules.splitlines())), "port allow missing in the kernel")

previous.write_text(json.dumps([expected, now, uptime, boot]))
PY
}

in_effect() {
    local name
    for name in blocked_ips blocked_nets allowed_ips; do
        nft -n list set inet csm "$name" > "$work/$name"
    done
    nft -n list table inet csm > "$work/table"
    verify live
}

start() {
    local version=old
    if [[ "$1" = "$new" ]]; then version=new; fi
    systemctl start csm.service
    systemctl is-active --quiet csm.service
    /opt/csm/csm status --json > "$work/status.json"
    verify start "$version"
}

hop() {
    in_effect
    stop_csm
    verify stopped
    if [[ "${2:-}" = prepare ]]; then
        /opt/csm/csm store prepare-downgrade > "$work/prepare.log"
        grep -Fxq 'the copy of the saved firewall rows for older versions is current' "$work/prepare.log" ||
            fail "downgrade check did not confirm the copy"
        verify prepared
    fi
    put "$1"
    verify installed
    start "$1"
    in_effect
}

fw() {
    /opt/csm/csm firewall "$@" > "$work/command.log" 2>&1 || fail "csm firewall $*"
    verify "$@"
}

window() {
    local marker="$state/firewall/confirm_pending"
    [[ ! -e "$marker" ]] || fail "previous window still open"
    fw apply-confirmed 2
    [[ -s "$marker" ]] || fail "no confirmation window"
    fw deny "$2" "inside the window"
    hop "$1"
    [[ -s "$marker" ]] || fail "the window did not survive the change of package"
    for _ in {1..180}; do
        if [[ ! -e "$marker" ]]; then
            verify rollback "$2"
            in_effect
            return
        fi
        sleep 1
    done
    fail "the confirmation window did not end"
}

stop_csm
completed=0
trap finish EXIT
mv "$state" "$work/state"
cat > "$dropin" <<CONFIG
infra_ips: ["$peer"]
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

put "$work/$old"
# Start on a clock ahead of the system, without changing the host's time.
install -d -m 0700 "$state/firewall"
printf '{"lease":"%s","boot_id":"previous","since_boot":0}\n' "$(date -u -d '+1 hour' +%FT%TZ)" > "$state/firewall/lease.json"
verify seed
start "$work/$old"
fw deny 192.0.2.10 "permanent"
fw deny 192.0.2.11 "removed later by the new version"
fw tempban 192.0.2.12 12h "timed"
fw deny-subnet 198.51.100.0/24 "subnet"
fw allow 203.0.113.10 "allowed"
fw allow-port 203.0.113.11 3306 "port"
fw restart # a port allow takes effect with the next full apply

echo "Upgrade"
hop "$new"
fw remove 192.0.2.11
fw tempban 192.0.2.13 6h "timed by the new version"
fw tempallow 203.0.113.12 6h "timed allow"

echo "Downgrade after the documented check"
hop "$work/$old" prepare
fw remove 192.0.2.13
fw deny 192.0.2.14 "by the old version"

echo "Upgrade again with the older version's changes"
hop "$new"
fw remove-subnet 198.51.100.0/24

echo "Downgrade without the check, and back"
hop "$work/$old"
hop "$new"

echo "A confirmation window opened by the new version, ended by the old"
window "$work/$old" 192.0.2.15
hop "$new"

echo "A confirmation window opened by the old version, ended by the new"
hop "$work/$old"
window "$new" 192.0.2.16
completed=1
