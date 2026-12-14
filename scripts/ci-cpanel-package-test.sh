#!/usr/bin/env bash
# Run only on the cPanel test server the integration job restored from its
# clean snapshot.
set -euo pipefail
[[ "${CSM_CPANEL_TEST_SERVER:-}" = 1 ]] || { echo "ERROR: cPanel test server marker required" >&2; exit 1; }
[[ "$(id -u)" = 0 ]] || { echo "ERROR: test requires root" >&2; exit 1; }
[[ "$#" = 3 ]] || { echo "ERROR: expected candidate RPM, baseline RPM, candidate binary SHA-256" >&2; exit 1; }
candidate=$1
baseline=$2
expected=$3
[[ "$expected" =~ ^[a-f0-9]{64}$ ]] || { echo "ERROR: invalid candidate binary hash" >&2; exit 1; }
[[ -x /usr/local/cpanel/cpanel ]]
for tree in /opt/csm /etc/csm /var/lib/csm; do
    [[ ! -e "$tree" && ! -L "$tree" ]] || { echo "ERROR: snapshot contains $tree" >&2; exit 1; }
done
/usr/local/cpanel/cpanel -V
uname -a
if rpm -q csm >/dev/null 2>&1; then
    echo "ERROR: test server snapshot already contains CSM" >&2
    exit 1
fi

collect() {
    local status=$?
    journalctl -u csm.service --no-pager > cpanel-csm-journal.log || status=1
    systemctl show csm.service -p Type -p ProtectSystem -p ReadWritePaths -p Result -p MainPID > cpanel-csm-service.txt || status=1
    exit "$status"
}
trap collect EXIT

# Package installs rehash, which rewrites only the integrity hashes in the config.
operator_config() {
    awk '/^[^[:space:]#]/ { integrity = ($0 ~ /^integrity:/) }
         !(integrity && /^  (binary|config|confd)_hash:/)' "$1" | sha256sum
}

# The baseline is a published, checksum-pinned RPM; the candidate comes from
# this pipeline before signing/publication. Neither is resolved from a mirror.
dnf install -y --nogpgcheck "$baseline"
# The baseline refuses to start with no alert method; a closed loopback port keeps alerts on the host.
cat > /etc/csm/conf.d/99-integration.yaml <<'CONFIG'
alerts:
  email:
    enabled: false
  webhook:
    enabled: true
    type: generic
    url: http://127.0.0.1:9/
auto_response:
  enabled: false
  dry_run: true
mail_logs:
  source: file
updates:
  check_enabled: false
CONFIG
printf '\n# CSM integration operator setting\n' >> /etc/csm/csm.yaml
/opt/csm/csm rehash
systemctl start csm.service
/opt/csm/csm status --json > cpanel-baseline-status.json
systemctl stop csm.service
printf 'preserve across package upgrade\n' > /var/lib/csm/state/integration-sentinel
config_before=$(operator_config /etc/csm/csm.yaml)
dropin_before=$(sha256sum /etc/csm/conf.d/99-integration.yaml)

# Keep the service running so the RPM upgrade must restart it successfully.
systemctl start csm.service
dnf install -y --nogpgcheck "$candidate"
[[ "$config_before" = "$(operator_config /etc/csm/csm.yaml)" ]]
[[ "$dropin_before" = "$(sha256sum /etc/csm/conf.d/99-integration.yaml)" ]]
grep -Fxq 'preserve across package upgrade' /var/lib/csm/state/integration-sentinel
printf '%s  /opt/csm/csm\n' "$expected" | sha256sum --check --status
systemctl is-active --quiet csm.service

# Exercise the candidate's cPanel installer as well as the RPM upgrade path.
/opt/csm/csm install --package-mode
[[ "$config_before" = "$(operator_config /etc/csm/csm.yaml)" ]]
[[ "$dropin_before" = "$(sha256sum /etc/csm/conf.d/99-integration.yaml)" ]]
/opt/csm/csm rehash
systemctl restart csm.service
/opt/csm/csm validate
./csm-cpanel.test -test.v -test.timeout=10m
/opt/csm/csm status --json > cpanel-candidate-status.json
printf 'CPANEL_CANDIDATE_PACKAGE_PASS\n'
