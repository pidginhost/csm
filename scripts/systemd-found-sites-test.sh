#!/usr/bin/env bash
# Runs the packaged csm.service with the real daemon on a host without a panel,
# and checks what it may change in sites that only Nginx names.
# systemd-account-roots-test.sh starts it in its disposable container, after the
# service tests there. It replaces csm.service, so never run it on a host.
#
# "production" as the first argument demands the real-time file monitor. Without
# it, a container that has no fanotify skips those steps and says so.
set -Eeuo pipefail
shopt -s inherit_errexit
umask 022

guide=/src/docs/src/custom-account-roots.md
artifacts=/src/.cache/systemd-account-roots

# The command that picks a shell block of the guide.
install_found_sites='install -m 0644 "$fragment" /etc/systemd/system/csm.service.d/60-found-sites.conf'
remove_found_sites='rm /etc/systemd/system/csm.service.d/60-found-sites.conf'
install_account_roots='install -m 0644 "$fragment" /etc/systemd/system/csm.service.d/50-account-roots.conf'

# Prints the one shell block of a page that has the given command.
doc_block() {
  awk -v want="$1" '
    /^```sh$/ { block = ""; inside = 1; next }
    /^```$/ { if (inside && index(block, want)) { found++; text = block } inside = 0; next }
    inside { block = block $0 "\n" }
    END { if (found != 1) exit 1; printf "%s", text }
  ' "$2"
}

if [[ "$(uname -s)" != Linux || ! -e /src/.git || ! -d /gocache || "$(cat /proc/1/comm)" != systemd ]] ||
  ! tr '\0' '\n' < /proc/1/environ | grep -qx container=other; then
  printf 'scripts/systemd-account-roots-test.sh starts this script in a disposable container.\n' >&2
  exit 1
fi

production=${1:-}
work=$(mktemp -d)
token=found-site-service-test-token
shop=/var/www/shop
blog=/var/www/blog
portal=/srv/sites/portal
quarantine=/opt/csm/quarantine
grants=/etc/systemd/system/csm.service.d/60-found-sites.conf
read_only='The CSM service has no write access to this site. Nothing was changed.'

trap 'printf "FAIL at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}
step() { printf '\n== %s\n' "$*"; }
contains() { [[ "$1" == *"$2"* ]] || fail "$3: \"$2\" is missing in: $1"; }

# Everything a change would show in, including a file written and removed again:
# names, types, owners, modes, sizes, both times, link targets and contents.
fingerprint() {
  find "$@" -printf '%p %y %U:%G %m %s %T@ %C@ %l\n' | sort
  find "$@" -type f -exec sha256sum {} + | sort
}
unchanged() {
  local before=$1
  shift
  diff <(printf '%s\n' "$before") <(fingerprint "$@") || fail "$* changed"
}
# Records the given paths and the quarantine. After a refusal, untouched
# requires all of it as it was: no change, no new copy, no leftover.
record() {
  recorded=("$@" "$quarantine")
  record=$(fingerprint "${recorded[@]}")
}
untouched() { unchanged "$record" "${recorded[@]}"; }
attributes() { stat -c '%u:%g %a' "$1"; }

# Prints one line for each entry of the JSON document $1 that the Python
# expression $2 returns text for. The other arguments are in a.
json() {
  python3 -c '
import json, sys
a = sys.argv[3:]
doc = json.load(open(sys.argv[1]))
for key in ("checks", "findings", "items"):
    if isinstance(doc, dict) and key in doc:
        doc = doc[key] or []
        break
for e in doc:
    line = eval(sys.argv[2])
    if line:
        print(line)
' "$@"
}

post() {
  local path=$1
  shift
  python3 -c 'import json, sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@" > "$work/request"
  code=$(curl -sk --max-time 60 -o "$work/response" -w '%{http_code}' -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' -d "@$work/request" "https://127.0.0.1:9443/api/v1/$path")
  body=$(cat "$work/response")
  printf '%s -> %s %s\n' "$path" "$code" "$body"
}
get() { curl -skf --max-time 60 -H "Authorization: Bearer $token" "https://127.0.0.1:9443/api/v1/$1" > "$work/$2" || fail "GET $1"; }

# The key of the one stored finding of check $1 for file $2.
finding_key() {
  get findings/enriched findings.json
  local key
  key=$(json "$work/findings.json" 'e["check"] == a[0] and (e.get("file_path") == a[1] or "File: " + a[1] + "," in e.get("details", "")) and e["key"]' "$1" "$2")
  [[ -n "$key" && "$key" != *$'\n'* ]] || fail "want one stored $1 finding for $2, got: $key"
  printf '%s\n' "$key"
}
# Real-time findings go to the history, not to the Findings page.
reported() {
  get 'history?limit=500' history.json
  [[ -n "$(json "$work/history.json" 'e["check"] == a[0] and e.get("file_path") == a[1] and "yes"' "$1" "$2")" ]]
}
gone() { [[ ! -e "$1" ]]; }
# Real-time findings and their responses arrive a few seconds after the write.
wait_for() {
  local tries
  for ((tries = 0; tries < 90; tries++)); do
    if "$@"; then return 0; fi
    sleep 1
  done
  fail "timed out: $*"
}
quarantine_id() {
  get quarantine quarantine.json
  json "$work/quarantine.json" 'e["original_path"] == a[0] and e["kind"] != "pre_clean" and e["id"]' "$1"
}
fix_display_errors() { post perf/fix-display-errors path "$1" key "$2"; }

# Scans the account that owns the sites and has no home.
scan_sites() { csm scan siteowner --full --wait --json "$@" > "$work/scan.json" 2> "$work/scan.err" || fail "scan: $(cat "$work/scan.err")"; }
# Prints what the scan did with its finding of check $1 for file $2.
scanned() { json "$work/scan.json" 'e["check"] == a[0] and e.get("file_path") == a[1] and "%s|%s" % (e.get("remediation_status", "found"), e.get("remediation_detail", ""))' "$1" "$2"; }

deep_scan() { csm run-deep 2>/dev/null | grep '^tier=deep '; }

doctor() {
  doctor_status=0
  csm doctor --json > "$work/doctor.json" 2>/dev/null || doctor_status=$?
}
doctor_row() { json "$work/doctor.json" 'e["name"] == a[0] and e["status"] + "|" + e.get("message", "")' "$1"; }
# Doctor may fail only for the file monitor a container without fanotify lacks.
doctor_does_not_fail() {
  doctor
  local failed expected='' status=0
  failed=$(json "$work/doctor.json" 'e["status"] == "fail" and e["name"]')
  if [[ "$monitor" == no ]]; then
    expected='watcher: fanotify'
    status=1
  fi
  [[ "$failed" == "$expected" && "$doctor_status" == "$status" ]] || fail "doctor exit $doctor_status, failed rows: $failed"
}

restart() {
  # The fixture restarts more often than the default start limit allows. A
  # stopped unit may be unloaded, and has no limit to reset then.
  systemctl reset-failed csm.service 2>/dev/null || true
  systemctl restart csm.service
}
# Runs a script on a terminal of its own, types the answer once it is asked for
# and prints what the terminal showed. The status is the one of the script.
on_terminal() {
  timeout 180 python3 -c '
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", sys.argv[1]])
shown, asked = b"", False
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    shown += data
    if not asked and b"Type yes to continue. " in shown:
        asked = True
        os.write(fd, sys.argv[2].encode() + b"\n")
print(shown.decode().replace("\r\n", "\n"))
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
' "$@"
}
# Runs the commands from the guide as they are printed there.
run_doc_block() {
  local status=0 expected=0
  doc_block "$1" "$guide" > "$work/block.sh"
  systemctl reset-failed csm.service
  on_terminal "$work/block.sh" yes > "$work/block.out" 2>&1 || status=$?
  # The block ends with doctor, whose status is its own.
  [[ "$monitor" == yes ]] || expected=1
  [[ "$status" == "$expected" ]] && grep -q '^=== csm doctor ===$' "$work/block.out" ||
    fail "the documented block with \"$1\" exited with $status: $(cat "$work/block.out")"
}

write_grants() { systemctl show csm.service --property=ReadWritePaths --value; }
# Tries the write in the mount namespace of the running daemon.
service_write() {
  nsenter -t "$(systemctl show csm.service --property=MainPID --value)" -m -- \
    sh -c 'touch "$1/.write-test" && rm "$1/.write-test"' sh "$1" 2>&1
}
service_can_write() { service_write "$1" || fail "the service cannot write to $1"; }
service_cannot_write() {
  local out
  if out=$(service_write "$1"); then fail "the service can write to $1"; fi
  contains "$out" 'Read-only file system' "write to $1"
}

# Serves the given document roots and nothing else.
serve() {
  {
    printf 'pid /run/nginx.pid;\nevents {}\nhttp {\n'
    local root port=8081
    for root; do
      printf '  server { listen 127.0.0.1:%s; root %s; }\n' "$port" "$root"
      port=$((port + 1))
    done
    printf '}\n'
  } > /etc/nginx/nginx.conf
  systemctl reload-or-restart nginx.service
}

# A file name from the web shell list is enough for a critical finding.
plant_named() {
  printf '<?php\n// CSM service test sample\n' > "$1"
  chmod 0640 "$1"
  touch -d '2024-02-03 04:05:06 UTC' "$1"
}
plugin_code='<?php
function sample_title() { return "Sample"; }'
# Plugin code with one added line that the PHP rules rate critical and the
# cleaner removes. The call stands alone, because the cleaner leaves a line
# with other code on it for review. It only prints a digit.
plant_plugin() {
  mkdir -p "$(dirname "$1")"
  # Set the mode first, so the write is the last change.
  install -m 0640 /dev/null "$1"
  printf '%s\n%s\n' "$plugin_code" \
    'eval(base64_decode("\x5a" . "\x57" . "\x4e" . "\x6f" . "\x62" . "\x79" . "\x41" . "\x78" . "\x4f" . "\x79" . "\x41" . "\x67" . "\x49" . "\x43" . "\x41" . "\x67" . "\x49" . "\x43" . "\x41" . "\x67" . "\x49" . "\x41" . "\x3d" . "\x3d"));' > "$1"
}
plant_wordpress() {
  mkdir -p "$1"
  printf '<?php\ndefine("DB_NAME", "sample");\n' > "$1/wp-config.php"
  printf 'display_errors = On\n' > "$1/.user.ini"
}

step 'Set up a host without a panel'
systemctl stop csm.service
rm -rf /usr/local/cpanel /var/cpanel /etc/systemd/system/csm.service.d /etc/csm /var/lib/csm
find /opt/csm/quarantine -mindepth 1 -delete
install -d /opt/csm/rules /opt/csm/ui
install -m 0711 "$artifacts/csm" /opt/csm/csm
ln -sfn /opt/csm/csm /usr/sbin/csm
cp /src/configs/malware.yml /src/configs/malware.yar /opt/csm/rules/
cp -r /src/ui/. /opt/csm/ui/
cp /src/build/packaging/systemd/csm.service /etc/systemd/system/csm.service
install -d -m 0750 /etc/csm /etc/csm/conf.d
install -d -m 0711 /var/lib/csm
install -d -m 0700 /var/lib/csm/state
install -m 0600 /dev/null /etc/csm/csm.yaml
sed 's/SET_HOSTNAME_HERE/service-test/; s/SET_EMAIL_HERE/operator@example.test/' /src/build/packaging/csm.yaml.default > /etc/csm/csm.yaml
touch /var/log/csm-test-mail.log
# One failed file response pauses all others, so a refusal that counts as a
# failure shows at once. The kernel tests cover the BPF backends.
install -m 0600 /dev/stdin /etc/csm/conf.d/service-test.yaml <<CONFIG
alerts:
  email:
    enabled: false
webui:
  listen: 127.0.0.1:9443
  auth_token: $token
auto_response:
  enabled: true
  quarantine_files: true
  dry_run: false
  max_file_action_failures_per_hour: 1
mail_logs:
  source: file
  file: /var/log/csm-test-mail.log
detection:
  af_alg_backend: none
kernel_mitigations:
  enabled: false
updates:
  check_enabled: false
reputation:
  bot_ranges:
    auto_update: false
CONFIG

useradd --no-create-home --home-dir /nonexistent --uid 1101 siteowner
useradd --create-home --uid 1102 archive
useradd --create-home --uid 1103 homeowner
install -d /var/www /var/www/releases /srv/sites /var/www-extra
for site in "$shop" "$blog" /var/www/releases/1 /var/www/releases/2 "$portal" /var/www-extra/news; do
  plant_wordpress "$site"
done
ln -s releases/1 /var/www/current
gallery="$shop/wp-content/plugins/gallery/gallery.php"
forms="$shop/wp-content/plugins/forms/forms.php"
plant_plugin "$gallery"
plant_plugin "$forms"
plant_named "$shop/wso.php"
plant_named "$blog/wso.php"
plant_named /var/www-extra/news/wso.php
chown -R siteowner: "$shop" "$blog" /var/www/releases/1 /var/www/releases/2 "$portal" /var/www-extra/news
# An account whose home the service cannot write to, whatever the grants are.
mount -t tmpfs -o mode=0755 tmpfs /home/archive
install -d /home/archive/public_html /home/homeowner/public_html
plant_named /home/archive/public_html/wso.php
chown -R archive: /home/archive
chown -R homeowner: /home/homeowner
mount -o remount,ro /home/archive

all_sites=("$shop" "$blog" /var/www/current "$portal" /home/archive/public_html)
serve "${all_sites[@]}"
systemctl start dbus.socket
systemctl daemon-reload
csm rehash > /dev/null 2>&1
systemctl start csm.service
doctor
monitor=yes
if [[ "$(doctor_row 'watcher: fanotify')" != 'ok|'* ]]; then
  [[ "$production" != production ]] || fail 'the daemon runs without its real-time file monitor'
  monitor=no
  printf 'No fanotify in this container: the real-time steps do NOT RUN.\n'
fi

step 'Before the grant: doctor warns and does not fail'
doctor_does_not_fail
contains "$(doctor_row 'web server sites')" "ok|site directories found: ${#all_sites[@]}; discovery complete" 'sites row'
access_before=$(doctor_row 'web server sites: write access')
printf '%s\n' "$access_before"
contains "$access_before" 'warn|the service cannot write to 5 of 5 sites' 'write access row'
contains "$access_before" "service has no write grant for $shop" 'write access row'
service_cannot_write "$shop"

step 'Before the grant: csm clean works from the shell'
csm clean "$forms" 2>&1 | grep '^CLEANED '
[[ "$(cat "$forms")" == "$plugin_code" && "$(attributes "$forms")" == '1101:1101 640' ]] || fail 'csm clean left other content, owner or mode'

step 'Before the grant: scans find the files, and nothing can change them'
deep_scan
shop_key=$(finding_key perf_wp_config "$shop/.user.ini")
blog_key=$(finding_key perf_wp_config "$blog/.user.ini")
release_key=$(finding_key perf_wp_config /var/www/releases/1/.user.ini)
record /var/www /srv/sites /home/archive
scan_sites
[[ "$(scanned webshell "$shop/wso.php")" == 'found|' && "$(scanned obfuscated_php "$gallery")" == 'found|' ]] || fail 'the scan missed a planted file'
scan_sites --quarantine
scanned webshell "$shop/wso.php"
scanned obfuscated_php "$gallery"
[[ "$(scanned webshell "$shop/wso.php")" == "failed|$read_only" ]] || fail 'quarantine was not refused as read-only'
[[ "$(scanned obfuscated_php "$gallery")" == "failed|$read_only" ]] || fail 'the clean was not refused as read-only'
untouched
fix_display_errors "$shop/.user.ini" "$shop_key"
[[ "$code" == 422 ]] || fail "the fix answered $code"
contains "$body" "$read_only" 'refused fix'
untouched

step 'A refused automatic response does not pause other accounts'
deep_scan
journalctl -u csm.service --no-pager | grep -F 'automatic file response refused' | grep -F /home/archive/public_html/wso.php | tail -n 1
untouched
plant_named /home/homeowner/public_html/wso.php
chown homeowner: /home/homeowner/public_html/wso.php
deep_scan
item=$(quarantine_id /home/homeowner/public_html/wso.php)
[[ ! -e /home/homeowner/public_html/wso.php && -n "$item" ]] || fail 'automatic quarantine stopped for another account'
mount -o remount,rw /home/archive
# The running service keeps its read-only view of that mount.
restart

# The site's own user writes these, as a real change would come in.
news="$shop/wp-content/plugins/news/news.php"
htaccess="$shop/.htaccess"
export -f plant_plugin
export plugin_code
as_owner() { runuser -u siteowner -- bash -c 'umask 022; set -e; '"$1" bash "${@:2}"; }
refused_automatically() { [[ "$(journalctl -u csm.service --no-pager)" == *"automatic file response refused  path=$1 "* ]]; }
if [[ "$monitor" == yes ]]; then
  step 'Before the grant: real-time findings change nothing'
  quarantine_before=$(fingerprint "$quarantine")
  as_owner 'plant_plugin "$1"' "$news"
  as_owner 'printf "Options -Indexes\nphp_value auto_prepend_file sample.php\n" > "$1"' "$htaccess"
  shop_before=$(fingerprint "$shop")
  # More than one real-time check can report the plugin file. Any of them
  # starts the response.
  wait_for refused_automatically "$news"
  wait_for reported htaccess_auto_prepend "$htaccess"
  unchanged "$shop_before" "$shop"
  unchanged "$quarantine_before" "$quarantine"
fi

step 'A site that leaves the web server configuration is reported once'
dropped() { json "$work/findings.json" 'e["check"] == "site_dropped" and e["message"]'; }
serve "$shop" /var/www/current "$portal" /home/archive/public_html
deep_scan
deep_scan
get findings/enriched findings.json
dropped
[[ "$(dropped | wc -l)" == 1 ]] || fail 'want one site_dropped warning'
contains "$(dropped)" "$blog" 'dropped site'
serve "${all_sites[@]}"
deep_scan
get findings/enriched findings.json
left=$(dropped)
[[ -z "$left" ]] || fail "the warning stayed: $left"

step 'Any answer but yes installs nothing'
service_state() { systemctl show csm.service --property=MainPID,InvocationID,ReadWritePaths,DropInPaths; }
[[ ! -e "$grants" ]] || fail 'a grant file exists already'
doctor
access_before=$(doctor_row 'web server sites: write access')
grants_before=$(write_grants)
state_before=$(service_state)
doc_block "$install_found_sites" "$guide" > "$work/block.sh"
for answer in '' no y YES 'yes please'; do
  status=0
  on_terminal "$work/block.sh" "$answer" > "$work/block.out" 2>&1 || status=$?
  [[ "$status" == 1 ]] || fail "answer \"$answer\": the block exited with $status"
  contains "$(cat "$work/block.out")" 'ReadWritePaths="-/var/www"' 'shown grants'
  [[ ! -e "$grants" && "$(service_state)" == "$state_before" ]] || fail "answer \"$answer\" installed a grant or restarted the service"
done
service_cannot_write "$shop"

step 'Install the grant with the documented commands'
csm systemd-roots > "$work/default.conf" 2>/dev/null
run_doc_block "$install_found_sites"
cat "$grants"
[[ "$(grep -v '^#' "$grants")" == $'[Service]\nReadWritePaths="-/srv/sites"\nReadWritePaths="-/var/www"' ]] || fail 'the drop-in has other lines'
csm systemd-roots 2>/dev/null | cmp - "$work/default.conf"
doctor_does_not_fail
doctor_row 'web server sites: write access'
[[ "$(doctor_row 'web server sites: write access')" == 'ok|the service can write to all 5 sites' ]] || fail 'doctor still reports a site'
service_can_write "$shop"
service_can_write "$portal"

if [[ "$monitor" == yes ]]; then
  step 'After the grant: automatic quarantine works'
  as_owner 'plant_plugin "$1"' "$shop/news.php"
  wait_for gone "$shop/news.php"
  [[ -n "$(quarantine_id "$shop/news.php")" ]] || fail 'the file is gone, but not in quarantine'
fi

step 'After the grant: quarantine, clean, restore and fix work'
expected=$(sha256sum < "$shop/wso.php")
scan_sites --quarantine
scanned webshell "$shop/wso.php"
scanned obfuscated_php "$gallery"
[[ "$(scanned webshell "$shop/wso.php")" == 'quarantined|'* && ! -e "$shop/wso.php" ]] || fail 'the file was not quarantined'
[[ "$(scanned obfuscated_php "$gallery")" == 'cleaned|'* && "$(cat "$gallery")" == "$plugin_code" ]] || fail 'the plugin file was not cleaned'
[[ "$(attributes "$gallery")" == '1101:1101 640' ]] || fail 'the clean changed owner or mode'
post quarantine-restore id "$(quarantine_id "$shop/wso.php")"
[[ "$code" == 200 && "$(sha256sum < "$shop/wso.php")" == "$expected" && "$(stat -c '%u:%g %a %Y' "$shop/wso.php")" == '1101:1101 640 1706933106' ]] ||
  fail 'restore changed content, owner, mode or time'
fix_display_errors "$shop/.user.ini" "$shop_key"
[[ "$code" == 200 && "$(attributes "$shop/.user.ini")" == '1101:1101 644' ]] || fail 'the fix failed or changed owner or mode'
! grep -Eq '^display_errors *= *On' "$shop/.user.ini" || fail 'display_errors is still on'
left=$(find /var/www /srv/sites -name '.csm-*')
[[ -z "$left" ]] || fail "a temporary file stayed in a site: $left"

step 'A sibling outside the grant stays read-only'
service_cannot_write /var/www-extra
serve "${all_sites[@]}" /var/www-extra/news
# The scan would quarantine the restored file again, in a site it may change.
rm "$shop/wso.php"
record /var/www-extra
scan_sites --quarantine
[[ "$(scanned webshell /var/www-extra/news/wso.php)" == "failed|$read_only" ]] || fail 'quarantine in the sibling was not refused'
untouched
doctor_does_not_fail
contains "$(doctor_row 'web server sites: write access')" 'cannot write to 1 of 6 sites' 'write access row'
serve "${all_sites[@]}"

step 'A replaced site is refused'
[[ ! -e "$blog/wso.php" ]] || fail 'the file for the restore is still there'
blog_item=$(quarantine_id "$blog/wso.php")
mv "$blog" /var/www/blog.away
plant_wordpress "$blog"
chown -R siteowner: "$blog"
record "$blog" /var/www/blog.away
fix_display_errors "$blog/.user.ini" "$blog_key"
[[ "$code" == 422 ]] || fail "the fix in a replaced site answered $code"
contains "$body" "the site directory $blog was replaced, moved or changed owner. Nothing was changed." 'fix in a replaced site'
untouched
post quarantine-restore id "$blog_item"
[[ "$code" == 409 ]] || fail "the restore into a replaced site answered $code"
contains "$body" "$blog was replaced, moved or changed owner. Nothing was changed." 'restore into a replaced site'
untouched
[[ "$(quarantine_id "$blog/wso.php")" == "$blog_item" ]] || fail 'the refused item left the quarantine'
rm -r "$blog"
mv /var/www/blog.away "$blog"
post quarantine-restore id "$blog_item"
[[ "$code" == 200 && "$(attributes "$blog/wso.php")" == '1101:1101 640' ]] || fail 'the restore failed with the original directory back'

step 'A release that is no longer served is refused'
ln -sfn releases/2 /var/www/current
record /var/www
fix_display_errors /var/www/releases/1/.user.ini "$release_key"
[[ "$code" == 422 ]] || fail "the fix in an old release answered $code"
contains "$body" 'site discovery no longer finds a site in /var/www/releases/1. Nothing was changed.' 'fix in an old release'
untouched
ln -sfn releases/1 /var/www/current

step 'A missing granted directory does not stop the service'
systemctl stop csm.service
mv /srv/sites /srv/sites.away
restart
systemctl is-active csm.service
service_can_write "$shop"
mv /srv/sites.away /srv/sites

rolled_back() {
  [[ ! -e "$grants" && "$(write_grants)" == "$grants_before" ]] || fail 'the grants differ from before'
  doctor_does_not_fail
  [[ "$(doctor_row 'web server sites: write access')" == "$access_before" ]] || fail 'the write access row differs from before'
  service_cannot_write "$shop"
  service_cannot_write "$portal"
}
step 'Roll back without an earlier file'
run_doc_block "$remove_found_sites"
rolled_back

step 'Roll back to an earlier file'
serve "$portal"
run_doc_block "$install_found_sites"
doctor_does_not_fail
cp -p "$grants" "$work/earlier.conf"
earlier_grants=$(write_grants)
serve "${all_sites[@]}"
run_doc_block "$install_found_sites"
doctor_does_not_fail
service_can_write "$shop"
cp -p "$work/earlier.conf" "$grants"
systemctl daemon-reload
restart
[[ "$(write_grants)" == "$earlier_grants" ]] || fail 'the grants differ from the earlier file'
doctor_does_not_fail
service_can_write "$portal"
service_cannot_write "$shop"
run_doc_block "$remove_found_sites"
rolled_back

step 'Before you list a site, step by step'
csm systemd-roots --found-sites > /dev/null 2> "$work/notes"
! grep -F "no grant for $portal" "$work/notes" || fail 'the command refuses the directory above the site'
printf '\naccount_roots:\n  - %s\n' "$portal" >> /etc/csm/csm.yaml
csm rehash > /dev/null 2>&1
csm validate > /dev/null 2>&1
doctor
contains "$(doctor_row 'account root access')" "fail|service has no write grant for $portal" 'account root row before the grant'
run_doc_block "$install_account_roots"
doctor_does_not_fail
[[ "$(doctor_row 'account root access')" == 'ok|'* ]] || fail 'the listed site has no access'
service_can_write "$portal"
service_cannot_write "$shop"

printf '\nPASS\n'
