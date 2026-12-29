#!/bin/sh
# Pre-removal hook.
#
# rpm passes the number of versions left: 0 on full uninstall, more on an
# upgrade. dpkg passes "remove", and calls this hook with "upgrade",
# "failed-upgrade" or "deconfigure" while CSM stays installed. On upgrade the
# new package's postinstall may already have restarted the daemon and restored
# the binary protection, so anything but a full removal leaves the host alone.
case "${1:-}" in
    0 | remove) ;;
    *) exit 0 ;;
esac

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

# Every refusal ends here, so the message matches the service as it is left.
refuse() {
    rm -f "$restore"
    # A nonzero exit also covers a failed query or a service changing state.
    if state=$(systemctl is-active csm.service 2>/dev/null); then
        message="CSM is running."
    else
        case "$state" in
            inactive | failed) message="CSM is not running." ;;
            # Also between two automatic restarts, after a failed start.
            activating) message="CSM is not running yet; systemd is still trying to start it." ;;
            deactivating) message="CSM is still stopping." ;;
            *) message="systemctl could not determine the state of csm.service." ;;
        esac
    fi
    echo "csm: the package was not removed. $message $1" >&2
    exit 1
}

active=0
systemctl is-active --quiet csm.service 2>/dev/null && active=1

# dpkg may back out of a conflict after this script has succeeded. Remember
# enablement separately: a running service need not be enabled at boot.
restore=/var/lib/csm/.pkg-removing
if [ "$1" = remove ] && [ "${2:-}" = in-favour ]; then
    enabled=0
    systemctl is-enabled --quiet csm.service 2>/dev/null && enabled=1
    rm -f "$restore" || refuse "Cannot clear $restore. Check file access and try again."
    if [ "$enabled" = 1 ] || [ "$active" = 1 ]; then
        printf '%s %s\n' "$enabled" "$active" > "$restore" ||
            refuse "Cannot save the service state to $restore. Check file access and try again."
    fi
fi

# The worker needs the binary. Only a failure to execute it can fall back
# to checking the host directly. Never ignore an error from a running worker.
status=127
if [ -f /opt/csm/csm ] && [ -x /opt/csm/csm ]; then
    status=0
    /opt/csm/csm uninstall --package-mode || status=$?
fi
case "$status" in
    0) ;;
    126 | 127)
        if mail_applied; then
            refuse "Mail integrations are still applied and /opt/csm/csm is unavailable. Reinstall the package, then remove it again."
        fi
        for dir in /etc/apache2/conf-enabled /etc/apache2/conf.d /etc/httpd/conf.d; do
            for file in "$dir/csm-php-shield.conf" "$dir/csm-php-shield.inc"; do
                if [ -e "$file" ] || [ -L "$file" ]; then
                    refuse "Cannot verify the Apache PHP Shield settings without /opt/csm/csm. Reinstall the package, then remove it again."
                fi
            done
        done
        ;;
    *)
        # The command stops the daemon before taking its lock. It has
        # released that lock by now, even on a failed mail transaction.
        if [ "$active" = 1 ]; then
            systemctl start csm.service || echo "WARNING: could not restart CSM. Check systemctl status csm.service." >&2
        fi
        refuse "Fix the error above and remove the package again. To keep CSM, check systemctl status csm."
        ;;
esac

chattr -i /opt/csm/csm 2>/dev/null || true
systemctl stop csm.service 2>/dev/null || true
# Put back the website prepend settings the PHP Shield response switched off.
# On failure the Shield and its plugin list stay, so plugins keep loading.
if [ "$status" = 0 ]; then
    /opt/csm/csm disable --php-shield-overrides || echo "csm: some website PHP prepend settings were not restored; see the error above" >&2
fi
systemctl disable csm.service 2>/dev/null || true
