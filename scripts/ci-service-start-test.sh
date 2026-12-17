#!/usr/bin/env bash
# Start the installed package's service on a disposable test server, with the
# distribution's own access control active, and fail unless it stays up.
set -euo pipefail
[[ "${CSM_SERVICE_START_TEST:-}" = 1 ]] || { echo "ERROR: disposable server marker required" >&2; exit 1; }
[[ "$(id -u)" = 0 ]] || { echo "ERROR: test requires root" >&2; exit 1; }

case "${1:-}" in
    selinux)
        mode=$(getenforce)
        [[ "$mode" = Enforcing ]] || { echo "ERROR: SELinux is $mode, not Enforcing" >&2; exit 1; }
        ;;
    apparmor)
        aa-enabled --quiet || { echo "ERROR: AppArmor is not enabled" >&2; exit 1; }
        ;;
    *) echo "ERROR: expected selinux or apparmor" >&2; exit 1 ;;
esac

dropin=/etc/csm/conf.d/99-service-start.yaml
[[ ! -e "$dropin" ]] || { echo "ERROR: $dropin already exists" >&2; exit 1; }

finish() {
    local status=$?
    if [[ "$status" -ne 0 ]]; then
        systemctl status csm.service --no-pager || true
        journalctl -u csm.service --no-pager -n 100 || true
    fi
    systemctl stop csm.service || status=1
    rm -f -- "$dropin" || status=1
    /opt/csm/csm rehash || status=1
    exit "$status"
}
trap finish EXIT

# The daemon must not mail anyone or block the runner while it is up.
cat > "$dropin" <<'CONFIG'
alerts:
  email:
    enabled: false
  webhook:
    enabled: false
auto_response:
  enabled: false
  dry_run: true
updates:
  check_enabled: false
CONFIG
/opt/csm/csm rehash
systemctl start csm.service

# Only the daemon's copy of the audit rules has this key, so it proves that
# the refresh outside the daemon's sandbox works too.
for _ in $(seq 1 30); do
    grep -q csm_af_alg_socket /etc/audit/rules.d/csm.rules && break
    sleep 1
done
grep -q csm_af_alg_socket /etc/audit/rules.d/csm.rules || { echo "ERROR: the daemon did not refresh its audit rules" >&2; exit 1; }

# Longer than RestartSec, so a crash loop shows as a restart.
sleep 20
systemctl is-active --quiet csm.service || { echo "ERROR: csm.service is not active" >&2; exit 1; }
restarts=$(systemctl show csm.service -p NRestarts --value)
[[ "$restarts" = 0 ]] || { echo "ERROR: csm.service restarted $restarts times" >&2; exit 1; }
/opt/csm/csm status > /dev/null
# The daemon hands every config save to a helper service, with the new config
# on its stdin. An access control that refuses that leaves settings read-only.
/opt/csm/csm baseline --confirm
# Refused helpers and scan workers leave the daemon active but not scanning.
if journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show csm.service -p InvocationID --value)" --no-pager -o cat |
    grep -F 'Failed to start transient service unit'; then
    echo "ERROR: the daemon could not start its helper services" >&2
    exit 1
fi
echo "CSM_SERVICE_START_PASS $1"
