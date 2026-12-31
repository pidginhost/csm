#!/usr/bin/env bash
# Install PHP after enabling PHP Shield on a disposable test server and fail
# unless the running daemon makes that PHP refuse a blocked path. It removes the
# CSM package at the end, so run it last.
set -euo pipefail
umask 022
[[ "${CSM_PHP_SHIELD_TEST:-}" = 1 ]] || { echo "ERROR: disposable server marker required" >&2; exit 1; }
[[ "$(id -u)" = 0 ]] || { echo "ERROR: test requires root" >&2; exit 1; }
[[ -z "$(command -v php php-fpm)" && ! -e /etc/php && ! -e /etc/php.d ]] || { echo "ERROR: PHP is already installed" >&2; exit 1; }

dropin=/etc/csm/conf.d/98-php-shield.yaml
[[ ! -e "$dropin" ]] || { echo "ERROR: $dropin already exists" >&2; exit 1; }

finish() {
    local status=$?
    if [[ "$status" -ne 0 ]]; then
        find /etc/php /etc/php.d -name '*csm*' 2>/dev/null || true
        [[ ! -x /opt/csm/csm ]] || /opt/csm/csm doctor 2>/dev/null | grep -A2 'php shield' || true
        systemctl stop csm.service || true
    fi
    exit "$status"
}
trap finish EXIT

# The daemon must not mail anyone, block the runner or change files here.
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

root=/var/www/html
blocked=wp-content/uploads/x.php
export DEBIAN_FRONTEND=noninteractive
if command -v dnf > /dev/null; then
    family=rhel web=httpd ports=80
    dnf install -y -q httpd
else
    family=debian web=apache2 ports="80 8084"
    apt-get install -y -qq -o Acquire::Retries=5 apache2 curl
fi
systemctl start "$web"
/opt/csm/csm enable --php-shield

if [[ "$family" = rhel ]]; then
    dnf install -y -q php-fpm php-cli
    fpm=php-fpm
else
    apt-get install -y -qq -o Acquire::Retries=5 php-fpm libapache2-mod-php
    version=$(basename /etc/php/*)
    fpm=php$version-fpm
    # Port 80 uses the Apache module, port 8084 PHP-FPM.
    a2enmod -q proxy_fcgi
    cat > /etc/apache2/sites-enabled/fpm.conf <<SITE
Listen 8084
<VirtualHost *:8084>
    DocumentRoot $root
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:/run/php/$fpm.sock|fcgi://localhost"
    </FilesMatch>
</VirtualHost>
SITE
fi
systemctl restart "$fpm" "$web"
mkdir -p "$root/wp-content/uploads"
echo '<?php echo "sapi=", PHP_SAPI, defined("CSM_SHIELD_VERSION") ? " shield" : " plain";' > "$root/page.php"
cp "$root/page.php" "$root/$blocked"
chmod -R a+rX "$root"

status() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/$2" || true; }

# wait_blocked CODE waits until every handler answers CODE for the blocked path.
wait_blocked() {
    local port code deadline=$((SECONDS + 120))
    for port in $ports; do
        while code=$(status "$port" "$blocked"); [[ "$code" != "$1" ]]; do
            [[ "$SECONDS" -lt "$deadline" ]] || { echo "ERROR: port $port answers $code for the blocked path, want $1" >&2; return 1; }
            sleep 1
        done
        echo "port $port: $1"
    done
}

no_setting() {
    local left
    left=$(find /etc -name zzz_csm_shield.ini)
    [[ -z "$left" ]] || { echo "ERROR: PHP Shield setting left behind: $left" >&2; return 1; }
}

no_setting
wait_blocked 200

echo "=== The daemon picks up the new PHP ==="
systemctl start csm.service
wait_blocked 403
for port in $ports; do
    page=$(curl -fsS "http://127.0.0.1:$port/page.php")
    want="sapi=fpm-fcgi shield"
    if [[ "$family" = debian && "$port" = 80 ]]; then
        want="sapi=apache2handler shield"
    fi
    [[ "$page" = "$want" ]] || { echo "ERROR: port $port returned '$page', want '$want'" >&2; exit 1; }
    echo "port $port: $page"
done
# A block that PHP cannot report leaves nothing for CSM to act on. The access
# control of the distribution has to let the event through.
if [[ "$family" = rhel ]]; then
    [[ "$(getenforce)" = Enforcing ]] || { echo "ERROR: SELinux is not enforcing" >&2; exit 1; }
fi
events=/var/log/csm-php-shield/events.log
# Earlier probes can still be queued. Identify each handler's request in the
# archive and allow the daemon time to record it after the HTTP response.
deadline=$((SECONDS + 30))
for port in $ports; do
    request="$blocked?csm_port=$port&run=$$"
    [[ "$(status "$port" "$request")" = 403 ]] || { echo "ERROR: port $port does not block" >&2; exit 1; }
    while [[ "$(grep -F " script=$root/$blocked uri=/$request " "$events" | grep -c " BLOCK_PATH ")" != 1 ]]; do
        [[ "$SECONDS" -lt "$deadline" ]] || { echo "ERROR: expected one Shield event from port $port" >&2; exit 1; }
        sleep 1
    done
done
echo "events received"
if [[ "$family" = rhel ]]; then
    echo "=== CSM reads what Apache prints ==="
    # The daemon runs as a service, where SELinux treats the output it hands
    # to Apache differently than from a root shell.
    dnf install -y -q mod_security
    answer=$(mktemp -p /var/log csm-modsec.XXXXXX)
    probe_exit=0
    systemd-run --quiet --wait --collect -p StandardOutput="file:$answer" \
        /opt/csm/csm webserver-integration modsec status || probe_exit=$?
    report=$(<"$answer")
    rm -f -- "$answer"
    if ((probe_exit)) || ! grep -Eq '^ *webserver: +apache$' <<< "$report" ||
        ! grep -Eq '^ *status: +(ok|missing|stale|log-only|engine-off)$' <<< "$report"; then
        echo "ERROR: CSM did not confirm that Apache loaded ModSecurity (exit $probe_exit)" >&2
        echo "$report" >&2
        exit 1
    fi
    # Its rules must not decide what the checks below measure.
    dnf remove -y -q mod_security
    systemctl reset-failed "$web"
    systemctl restart "$web"
fi
# Doctor exits nonzero for unrelated warnings on a bare server.
report=$(/opt/csm/csm doctor 2>/dev/null) || true
grep -Fxq '[OK]   php shield: coverage' <<< "$report" || { echo "ERROR: doctor does not confirm coverage" >&2; exit 1; }
page=$(php "$root/page.php")
want="sapi=cli plain"
[[ "$page" = "$want" ]] || { echo "ERROR: command-line PHP returned '$page', want '$want'" >&2; exit 1; }

echo "=== Disable holds while the old daemon runs ==="
/opt/csm/csm disable --php-shield
wait_blocked 200
/opt/csm/csm php-shield-sync
no_setting
wait_blocked 200

echo "=== Enable again ==="
# systemd refuses a sixth start within ten seconds.
systemctl reset-failed "$fpm" "$web"
/opt/csm/csm enable --php-shield
wait_blocked 403

echo "=== Package removal ==="
if [[ "$family" = rhel ]]; then
    dnf remove -y -q csm
else
    apt-get remove -y -qq csm
fi
no_setting
systemctl reset-failed "$fpm" "$web"
systemctl restart "$fpm" "$web"
wait_blocked 200
echo "CSM_PHP_SHIELD_PASS $family"
