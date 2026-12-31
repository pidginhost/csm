#!/bin/sh
# Post-removal hook.
#
# rpm passes the number of versions left: 0 on full uninstall, more on an
# upgrade. dpkg passes "remove" or "purge", and "upgrade", "failed-upgrade",
# "abort-install" or "abort-upgrade" while a version is going in or staying.
# RPM runs this after the new postinstall, dpkg before it. Deleting plugin
# files, audit rules, the install marker, and announcing "CSM removed" would
# corrupt the installed version.
case "${1:-}" in
    0 | remove | purge) ;;
    *) exit 0 ;;
esac

remove_csm_modsec_sections() {
    local path="$1" tmp newlines metadata
    [ -f "$path" ] || return 0
    # Publish beside the included file, keeping any package-managed symlink.
    path=$(realpath "$path") || return 1
    metadata=$(stat -c '%u:%g %a' "$path" 2>/dev/null) || metadata=$(stat -f '%u:%g %Lp' "$path") || return 1
    tmp=$(mktemp "${path}.csm-remove.XXXXXX") || return 1
    # awk strips record separators. Count them to preserve an unterminated
    # final operator line and keep a second removal byte-for-byte idle.
    if ! newlines=$(wc -l < "$path") ||
        ! awk -v newlines="$newlines" '
        { line = $0; sub(/\r$/, "", line) }
        managed {
            if (line == "# END CSM Custom ModSecurity Rules") { managed = 0; next }
            if (line == "# CSM overrides - managed by CSM rule management") { managed = 0 }
            else { next }
        }
        line == "# BEGIN CSM Custom ModSecurity Rules (managed by CSM - do not edit inside this block)" { managed = 1; next }
        line == "# CSM Custom ModSecurity Rules" { managed = 1; next }
        line == "# CSM overrides - managed by CSM rule management" { skip_include = 1; next }
        skip_include && line ~ /^[[:space:]]*Include[[:space:]].*modsec2[.]csm-overrides[.]conf[[:space:]]*$/ { skip_include = 0; next }
        { skip_include = 0; printf "%s%s", $0, NR <= newlines ? "\n" : "" }
    ' "$path" > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if cmp -s "$tmp" "$path"; then
        rm -f "$tmp"
        return
    elif [ "$?" -ne 1 ]; then
        rm -f "$tmp"
        return 1
    fi
    # Apache requires the Include target even when CSM supplied all its rules.
    LC_ALL=C grep -q '[^[:space:]]' "$tmp" || {
        if [ "$?" -ne 1 ] || ! truncate -s 0 "$tmp"; then
            rm -f "$tmp"
            return 1
        fi
    }
    if ! chown "${metadata% *}" "$tmp" || ! chmod "${metadata##* }" "$tmp" || ! mv -f "$tmp" "$path"; then
        rm -f "$tmp"
        return 1
    fi
}

# The peer log snippet makes the web server write under /var/log/csm-web,
# which nothing keeps bounded once CSM is gone.
remove_peer_log_snippets() {
    local snippet header failed=0
    for snippet in \
        /etc/apache2/conf.d/csm-peer-log.conf \
        /etc/apache2/conf-enabled/csm-peer-log.conf \
        /etc/httpd/conf.d/csm-peer-log.conf; do
        [ -e "$snippet" ] || [ -L "$snippet" ] || continue
        if [ -f "$snippet" ] && [ ! -L "$snippet" ] && IFS= read -r header < "$snippet" && printf '%s\n' "$header" | grep -Eq '^# csm-managed-version: [1-9][0-9]*$'; then
            if ! rm -f -- "$snippet" 2>/dev/null; then
                echo "WARNING: could not remove $snippet" >&2
                failed=1
            fi
        else
            echo "WARNING: $snippet is not a managed regular file; leaving it in place" >&2
        fi
    done
    return "$failed"
}

# Remove CSM's ModSecurity files outside cPanel. The include goes first: the
# web server refuses one whose rules are gone.
remove_modsec_rules() {
    local dir path name header marker failed=0
    for dir in /etc/apache2/conf-enabled /etc/httpd/conf.d /etc/nginx/conf.d; do
        for name in csm-modsecurity.conf csm-modsecurity.rules csm-modsecurity.overrides; do
            path="$dir/$name"
            [ -e "$path" ] || [ -L "$path" ] || continue
            if [ ! -f "$path" ] || [ -L "$path" ] ||
                ! { IFS= read -r header && IFS= read -r marker; } < "$path"; then
                echo "WARNING: cannot verify $path; leaving it and its dependencies in place" >&2
                break
            fi
            case "$name:$header:$marker" in
                'csm-modsecurity.overrides:# CSM ModSecurity Rule Overrides:# Managed by CSM - do not edit manually.') ;;
                'csm-modsecurity.conf:# csm-managed-version: 1:# CSM ModSecurity rules. CSM rewrites this file; disable single rules on' | \
                'csm-modsecurity.rules:# csm-managed-version: 1:# CSM ModSecurity rules. CSM rewrites this file; disable single rules on') ;;
                *)
                    echo "WARNING: $path is not managed by CSM; leaving it and its dependencies in place" >&2
                    break
                    ;;
            esac
            if ! rm -f -- "$path" 2>/dev/null; then
                echo "WARNING: could not remove $path" >&2
                failed=1
                break
            fi
        done
    done
    return "$failed"
}

# Remove the challenge snippets before the map files they reference. A
# snippet left pointing at a deleted map fails the web server's configtest
# host-wide, so the maps stay whenever a snippet has to stay.
remove_challenge_snippets() {
    local nginx_snippet=/etc/nginx/conf.d/csm-challenge.conf snippet
    local removal_failed=0 nginx_in_use
    local site header tmp
    # Sites keep including these files (cPanel's include needs a match, plain
    # Apache names the file), and Apache refuses a RewriteMap whose map is
    # gone. Leave an inert managed file without touching operator files.
    for site in /var/cache/csm/apache-challenge-site.conf /etc/apache2/conf.d/userdata/csm-challenge.conf; do
        [ -e "$site" ] || [ -L "$site" ] || continue
        if [ -f "$site" ] && [ ! -L "$site" ] && IFS= read -r header < "$site" && printf '%s\n' "$header" | grep -Eq '^# csm-managed-version: [1-9][0-9]*$'; then
            tmp=$(mktemp "${site}.remove.XXXXXX") || tmp=""
            if [ -n "$tmp" ] &&
                printf '%s\n' '# csm-managed-version: 1' "# Challenge redirects disabled; keep this file for cPanel's required include." > "$tmp" &&
                chmod 0644 "$tmp" && mv -f -- "$tmp" "$site"; then
                :
            else
                [ -z "$tmp" ] || rm -f -- "$tmp"
                echo "WARNING: could not disable $site; leaving challenge maps in place" >&2
                removal_failed=1
            fi
        else
            echo "WARNING: $site is not a managed regular file; leaving challenge maps in place" >&2
            removal_failed=1
        fi
    done
    for snippet in \
        /etc/apache2/conf.d/csm_challenge.conf \
        /etc/apache2/conf.d/csm-challenge.conf \
        /etc/apache2/conf-enabled/csm-challenge.conf \
        /etc/httpd/conf.d/csm-challenge.conf \
        /usr/local/lsws/conf/templates/csm-challenge.conf; do
        rm -f -- "$snippet" 2>/dev/null || true
        if [ -e "$snippet" ] || [ -L "$snippet" ]; then
            echo "WARNING: could not remove $snippet; leaving /var/cache/csm in place" >&2
            removal_failed=1
        fi
    done
    if [ -e "$nginx_snippet" ] || [ -L "$nginx_snippet" ]; then
        # server{} blocks that include the documented if-block use the map's
        # variable; nginx refuses to start without its definition.
        # Pass names as arguments so embedded newlines stay intact. With
        # -exec ... +, find also fails if any batch cannot inspect a file.
        if ! nginx_in_use=$(find -L /etc/nginx -type f ! -path "$nginx_snippet" -exec sh -c '
            for file do
                if grep -Fq "\$csm_challenged" "$file"; then
                    echo used
                    break
                elif [ "$?" -ne 1 ]; then
                    exit 1
                fi
            done
        ' sh {} + 2>/dev/null); then
            echo "WARNING: could not inspect nginx references; leaving $nginx_snippet and /var/cache/csm in place" >&2
            removal_failed=1
        elif [ -n "$nginx_in_use" ]; then
            echo "WARNING: nginx server blocks still use \$csm_challenged; leaving $nginx_snippet and /var/cache/csm in place" >&2
            removal_failed=1
        else
            rm -f -- "$nginx_snippet" 2>/dev/null || true
            if [ -e "$nginx_snippet" ] || [ -L "$nginx_snippet" ]; then
                echo "WARNING: could not remove $nginx_snippet; leaving /var/cache/csm in place" >&2
                removal_failed=1
            fi
        fi
    fi
    if [ "$removal_failed" -eq 0 ]; then
        rm -f -- /var/cache/csm/challenge_ips.txt /var/cache/csm/challenge_ips.nginx.map || removal_failed=1
    fi
    return "$removal_failed"
}

systemctl daemon-reload 2>/dev/null || true

# Both removal scripts must work without any files from the package.
# A missing completion record alone does not rule out a partial install.
mail_applied() {
    [ ! -e /var/lib/csm/antispam/installed.json ] || return 0
    for file in /etc/exim.conf.local /etc/exim.conf \
        /usr/local/cpanel/etc/exim/acls/ACL_SPAM_SCAN_CHECK_BLOCK/custom_begin_spam_scan_check \
        /usr/local/cpanel/etc/exim/acls/ACL_SPAM_SCAN_BLOCK/custom_begin_spam_scan \
        /usr/local/cpanel/etc/exim/acls/ACL_CHECK_MESSAGE_POST_BLOCK/custom_begin_check_message_post; do
        [ -f "$file" ] || continue
        grep -qE '# CSM-(ANTISPAM|FORWARD-GUARD (ROUTER|TRANSPORT)) (BEGIN|END)|csm_forward_(guard|hold):' "$file"
        [ "$?" -eq 1 ] || return 0
    done
    for file in /etc/rspamd/local.d/*.conf /etc/rspamd/override.d/*.conf \
        /etc/rspamd/override.d/worker-fuzzy.inc /etc/rspamd/lua.local.d/csm_*.lua \
        /usr/local/cpanel/base/3rdparty/roundcube/config/inc.d/zz-csm-antispam.inc.php; do
        [ -f "$file" ] || continue
        awk '
            FILENAME ~ /[.]php$/ && NR == 1 && $0 == "<?php" { php = 1; next }
            {
                if (FILENAME ~ /[.]php$/) owned = php && $0 == "# csm-managed-version: 1"
                else if (FILENAME ~ /[.]lua$/) owned = $0 == "-- csm-managed-version: 1"
                else owned = $0 == "# csm-managed-version: 1"
                exit
            }
            END { exit !owned }
        ' "$file"
        [ "$?" -eq 1 ] || return 0
    done
    return 1
}

# dpkg skips the pre-removal hook for a version it never configured, and the
# binary that could revert mail is gone by now.
if mail_applied; then
    echo "WARNING: mail integrations are still applied. Install the package again, then remove it." >&2
fi

# Reload auditd (rules file already removed by package manager)
if command -v augenrules >/dev/null 2>&1; then
    augenrules --load 2>/dev/null || true
fi

# Remove WHM plugin
if [ -x /usr/local/cpanel/bin/unregister_appconfig ]; then
    /usr/local/cpanel/bin/unregister_appconfig csm 2>/dev/null || true
fi
rm -f /usr/local/cpanel/whostmgr/docroot/cgi/addon_csm.cgi 2>/dev/null || true
rm -f /var/cpanel/apps/csm.conf 2>/dev/null || true

# Remove CSM's sections from shared ModSecurity user files. Delete the
# overrides only after the include was removed successfully.
for user_conf in /etc/apache2/conf.d/modsec/modsec2.user.conf /usr/local/apache/conf/modsec2.user.conf; do
    if remove_csm_modsec_sections "$user_conf"; then
        rm -f "$(dirname "$user_conf")/modsec2.csm-overrides.conf" 2>/dev/null || true
    else
        echo "WARNING: could not remove CSM ModSecurity rules from $user_conf" >&2
    fi
done
rm -f /etc/apache2/conf.d/modsec/csm_modsec_custom.conf 2>/dev/null || true
remove_challenge_snippets || true
remove_peer_log_snippets || true
remove_modsec_rules || true

# The package leaves the Shield script in place for workers still using it.
rm -f -- \
    /opt/cpanel/ea-php*/root/etc/php.d/zzz_csm_shield.ini \
    /opt/alt/php*/etc/php.d/zzz_csm_shield.ini \
    /usr/local/lsws/lsphp*/etc/php.d/zzz_csm_shield.ini \
    /etc/php/*/fpm/conf.d/zzz_csm_shield.ini \
    /etc/php/*/apache2/conf.d/zzz_csm_shield.ini \
    /etc/php/*/cgi/conf.d/zzz_csm_shield.ini \
    /etc/php/*/litespeed/conf.d/zzz_csm_shield.ini \
    /etc/php.d/zzz_csm_shield.ini \
    /etc/opt/remi/php*/php.d/zzz_csm_shield.ini ||
    echo "WARNING: could not remove all PHP Shield settings" >&2

# Clean up runtime files
rm -f /opt/csm/state/.pkg-installed 2>/dev/null || true
rm -f /var/lib/csm/.pkg-installed /var/lib/csm/.pkg-removing 2>/dev/null || true
rm -rf /var/run/csm 2>/dev/null || true

# Only the rpm owns this file; on Debian CSM itself wrote it.
if [ "${1:-}" = purge ]; then
    rm -f -- /etc/logrotate.d/csm || exit 1
fi

PREFERRED_CONFIG="/etc/csm/csm.yaml"
LEGACY_CONFIG="/opt/csm/csm.yaml"
if [ "${1:-}" = purge ]; then
    # dpkg cannot purge a file created by postinstall. Unlink only the
    # active config and the compatibility link the package created.
    rm -f -- "$PREFERRED_CONFIG" || exit 1
    if [ -L "$LEGACY_CONFIG" ] && [ "$(readlink "$LEGACY_CONFIG")" = "$PREFERRED_CONFIG" ]; then
        rm -f -- "$LEGACY_CONFIG" || exit 1
    fi
    echo "CSM removed. Main config purged."
else
    echo "CSM removed. Check /etc/csm for retained configuration."
fi
echo "State data preserved at /var/lib/csm/state/ (remove manually if desired)."
