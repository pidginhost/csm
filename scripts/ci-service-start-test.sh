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
        systemctl show csm.service -p ActiveState -p Result -p ExecMainStatus -p NRestarts || true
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
# The installer already deployed the current rules. Introduce harmless drift
# so startup must run the helper even on a fresh package install.
rules=/etc/audit/rules.d/csm.rules
[[ -f "$rules" ]] || { echo "ERROR: missing audit rules" >&2; exit 1; }
printf '\n# service start test\n' >> "$rules"
systemctl start csm.service

# Startup integrations finish before the daemon signals readiness.
awk '/^# service start test$/ { stale=1 } /csm_af_alg_socket/ { found=1 }
     END { exit (stale || !found) }' "$rules" || { echo "ERROR: the daemon did not refresh its audit rules" >&2; exit 1; }

# Longer than RestartSec, so a crash loop shows as a restart.
sleep 20
systemctl is-active --quiet csm.service || { echo "ERROR: csm.service is not active" >&2; exit 1; }
restarts=$(systemctl show csm.service -p NRestarts --value)
[[ "$restarts" = 0 ]] || { echo "ERROR: csm.service restarted $restarts times" >&2; exit 1; }
/opt/csm/csm status > /dev/null
# The daemon hands every config save to a helper service, with the new config
# on its stdin. An access control that refuses that leaves settings read-only.
/opt/csm/csm baseline --confirm
# A failed reload leaves an updated file too. Require the success record
# from this invocation and keep raw journal messages out of the job log.
invocation=$(systemctl show csm.service -p InvocationID --value)
[[ -n "$invocation" ]] || { echo "ERROR: missing service invocation ID" >&2; exit 1; }
if ! journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager -o cat |
    awk '/auditd rules redeployed/ { loaded=1 }
         /Failed to start transient service unit/ { failed=1 }
         END { exit (!loaded || failed) }'; then
    echo "ERROR: cannot confirm audit reload and helper startup" >&2
    exit 1
fi
echo "CSM_SERVICE_START_PASS $1"
