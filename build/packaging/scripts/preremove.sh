#!/bin/bash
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

# The mail workers run this binary, so their integrations go first. Stopping
# here keeps the package, and everything below untouched, for another attempt.
if [[ -x /opt/csm/csm ]]; then
    if ! /opt/csm/csm uninstall --package-mode; then
        echo "csm: the package was not removed. Fix the error above and remove it again." >&2
        exit 1
    fi
elif [[ -e /var/lib/csm/antispam/installed.json ]] ||
    grep -qE '^# CSM-(ANTISPAM|FORWARD-GUARD [A-Z]+) BEGIN' /etc/exim.conf.local 2>/dev/null; then
    # csm uninstall deletes the binary only after reverting mail.
    echo "csm: mail integrations are still applied and /opt/csm/csm is missing, so the package was not removed. Reinstall the package, then remove it again." >&2
    exit 1
fi

chattr -i /opt/csm/csm 2>/dev/null || true
systemctl stop csm.service 2>/dev/null || true
# Put back the website prepend settings the PHP Shield response switched off.
# On failure the Shield and its plugin list stay, so plugins keep loading.
/opt/csm/csm disable --php-shield-overrides || echo "csm: some website PHP prepend settings were not restored; see the error above" >&2
systemctl disable csm.service 2>/dev/null || true
