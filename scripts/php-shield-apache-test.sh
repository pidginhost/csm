#!/bin/sh
# Run with a local Linux csm binary and the official PHP Apache image.
set -eu
binary=$(realpath "$1")
test -f "$binary" && test -x "$binary" || exit 1
docker run --network none --pull never --rm -i --entrypoint /bin/bash \
    -v "$binary:/opt/csm/csm:ro" php:8.4-apache -eu -s <<'CONTAINER'
set -o pipefail
site=/home/alice/public_html
mkdir -p "$site/nested" "$site/plugin/wp-content/plugins/wordfence/waf" \
    "$site/plugin/blog/wp-content/plugins/wordfence/waf" /var/lib/csm/state /etc/csm/conf.d
cat > /etc/csm/csm.yaml <<'POLICY'
hostname: example.test
infra_ips: [192.0.2.1]
alerts:
  max_per_hour: 10
web_server:
  type: apache
account_roots:
  - /home/*/public_html
state_path: /var/lib/csm/state
auto_response:
  enabled: true
  clean_htaccess: true
  dry_run: false
integrity:
  binary_hash: ''
  config_hash: ''
  confd_hash: ''
POLICY
cat > /etc/apache2/conf-enabled/test-site.conf <<'SITE'
ServerName localhost
Listen 8080
<VirtualHost *:8080>
    DocumentRoot "/home/alice/public_html"
</VirtualHost>
<Directory "/home/alice/public_html">
    Require all granted
    AllowOverride All
</Directory>
SITE
for dir in "$site" "$site/nested" "$site/plugin" "$site/plugin/blog"; do
    cat > "$dir/index.php" <<'APP'
<?php
echo PHP_SAPI, defined('CSM_SHIELD_VERSION') ? '-shield' : '-plain';
APP
done
touch "$site/plugin/wp-content/plugins/wordfence/waf/bootstrap.php"
cat > "$site/plugin/wordfence-waf.php" <<'PLUGIN'
<?php
echo defined('CSM_SHIELD_VERSION') ? 'after-' : 'before-';
PLUGIN
echo "php_value auto_prepend_file $site/plugin/wordfence-waf.php" > "$site/plugin/.htaccess"
# PHP-FPM uses the closer .user.ini. The Apache module ignores it.
touch "$site/plugin/blog/wp-content/plugins/wordfence/waf/bootstrap.php"
echo "<?php echo 'fpm-';" > "$site/plugin/blog/wordfence-waf.php"
echo "auto_prepend_file = $site/plugin/blog/wordfence-waf.php" > "$site/plugin/blog/.user.ini"

# The image runs Apache as its foreground service without systemd.
cat > /usr/local/bin/systemctl <<'SERVICE'
#!/bin/sh
case "$*" in
    "is-active apache2") kill -0 "$(cat /run/apache2/apache2.pid)" && echo active && exit 0 ;;
    "reload apache2") exec apache2ctl graceful ;;
esac
echo inactive
exit 3
SERVICE
chmod 755 /usr/local/bin/systemctl
apache2-foreground >/dev/null 2>&1 &

expect_page() {
    php -r '
    $url = "http://localhost:8080/" . $argv[1] . "index.php";
    for ($i=0; $i<60; $i++) {
        if (@file_get_contents($url) === $argv[2]) exit(0);
        usleep(100000);
    }
    fwrite(STDERR, "Unexpected response at $url, expected " . $argv[2] . "\n");
    exit(1);
    ' "$1" "$2"
}
expect_protected() {
    expect_page '' apache2handler-shield
    expect_page nested/ apache2handler-shield
    expect_page plugin/ after-apache2handler-shield
    expect_page plugin/blog/ after-apache2handler-shield
}
expect_page '' apache2handler-plain
expect_page plugin/ before-apache2handler-plain
expect_page plugin/blog/ before-apache2handler-plain
/opt/csm/csm enable --php-shield
php -r '
    $list = json_decode(file_get_contents("/opt/csm/shield/preludes.json"), true, 512, JSON_THROW_ON_ERROR);
    $kinds = array_column($list, "kind");
    sort($kinds);
    if ($kinds !== ["htaccess", "user_ini"]) exit(1);
'
expect_protected
if /opt/csm/csm disable --php-shield-overrides >/dev/null 2>&1; then
    echo "Restored site settings while the Apache lock remained" >&2
    exit 1
fi
expect_protected
# A new account setting must be ignored on the next request without a scan.
echo 'php_value auto_prepend_file none' > "$site/nested/.htaccess"
expect_protected
/opt/csm/csm install --php-shield-only
expect_protected
# The daemon is deliberately absent. Check the local Apache result.
{ /opt/csm/csm doctor --json || true; } | php -r '
    $report = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
    foreach ($report["checks"] as $check) {
        if ($check["name"] === "php shield: Apache module" && $check["status"] === "ok") exit(0);
    }
    fwrite(STDERR, "Doctor did not verify the Apache module lock\n");
    exit(1);
'
/opt/csm/csm disable --php-shield
/opt/csm/csm disable --php-shield-overrides
test ! -e /opt/csm/shield/preludes.json
expect_page '' apache2handler-plain
expect_page nested/ apache2handler-plain
expect_page plugin/ before-apache2handler-plain
expect_page plugin/blog/ before-apache2handler-plain
test ! -e /etc/apache2/conf-enabled/csm-php-shield.conf
test ! -e /etc/apache2/conf-enabled/csm-php-shield.inc
grep -qx 'php_value auto_prepend_file none' "$site/nested/.htaccess"
echo "PHP Shield Apache checks passed"
CONTAINER
