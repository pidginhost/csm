#!/bin/sh
set -e

apply_immutability() {
    /opt/csm/csm config apply-immutability || \
        echo "WARNING: could not apply configured binary immutability; run: /opt/csm/csm config apply-immutability" >&2
}

case "${1:-}" in
    abort-*)
        apply_immutability
        restore=/var/lib/csm/.pkg-removing
        if [ "$1" = abort-remove ] && [ "${2:-}" = in-favour ] && [ -f "$restore" ]; then
            read -r enabled active < "$restore"
            if [ "$enabled" = 1 ]; then systemctl enable csm.service; fi
            if [ "$active" = 1 ]; then systemctl start csm.service; fi
            rm -f "$restore"
        fi
        exit 0
        ;;
    configure | 1 | 2) ;;
    *) exit 0 ;;
esac

PREFERRED_CONFIG="/etc/csm/csm.yaml"
LEGACY_CONFIG="/opt/csm/csm.yaml"
DEFAULT_CONFIG="/usr/lib/csm/csm.yaml.default"
CONFIG="$PREFERRED_CONFIG"
LEGACY_MARKER="/opt/csm/state/.pkg-installed"
MARKER="/var/lib/csm/.pkg-installed"

# Detect fresh install vs upgrade
IS_UPGRADE=0
if [ "${1:-}" = "2" ]; then
    IS_UPGRADE=1                         # RPM upgrade
elif [ "${1:-}" = "configure" ] && { [ -n "${2:-}" ] || [ -f "$MARKER" ] || [ -f "$LEGACY_MARKER" ]; }; then
    IS_UPGRADE=1                         # DEB upgrade
fi

# After "apt remove", dpkg still passes the last configured version. The
# removal deleted the markers and the integrations and stopped the service.
REINSTALL=0
if [ "${1:-}" = "configure" ] && [ -n "${2:-}" ] && [ ! -f "$MARKER" ] && [ ! -f "$LEGACY_MARKER" ] &&
    ! systemctl is-active --quiet csm.service 2>/dev/null; then
    REINSTALL=1
fi

# Ensure FHS dirs exist before migrating the config. If setup fails before
# install or rehash can restore binary protection, try to restore it here.
trap 'if [ "$?" -ne 0 ]; then apply_immutability; fi' EXIT
install -d -m 0750 /etc/csm /etc/csm/conf.d
install -d -m 0711 /var/lib/csm
install -d -m 0700 /var/lib/csm/state
install -d -m 0755 /usr/lib/csm /usr/lib/csm/profiles
# The web peer log directory must exist when the daemon starts for its sandbox
# to grant it. An existing one keeps its mode and the web server's group.
[ -d /var/log/csm-web ] || install -d -m 0750 /var/log/csm-web

is_placeholder_config() {
    # Only the SET_*_HERE markers are reliable placeholders. The shipped
    # default has both. `auth_token: ""` is a legitimate operator value
    # in v2.11.0+ when the new webui.tokens block replaces the legacy
    # single-token field, so it must not count as a placeholder.
    [ -f "$1" ] && grep -Eq 'SET_HOSTNAME_HERE|SET_EMAIL_HERE' "$1"
}

copy_config_preserve() {
    src="$1"
    dst="$2"
    install -d -m 0750 "$(dirname "$dst")"
    cp -a "$src" "$dst"
}

link_legacy_config() {
    [ -e "$PREFERRED_CONFIG" ] || return 0
    # /opt/csm holds the binary, ui/, rules/, quarantine/. Don't tighten
    # its mode here - GNU `install -d -m` rewrites the mode on existing
    # dirs, and 0700 would block non-root users from traversing /opt/csm
    # to invoke csm CLI commands.
    [ -d "$(dirname "$LEGACY_CONFIG")" ] || install -d -m 0755 "$(dirname "$LEGACY_CONFIG")"

    if [ -L "$LEGACY_CONFIG" ]; then
        target="$(readlink "$LEGACY_CONFIG" 2>/dev/null || true)"
        [ "$target" = "$PREFERRED_CONFIG" ] && return 0
        rm -f "$LEGACY_CONFIG"
        ln -s "$PREFERRED_CONFIG" "$LEGACY_CONFIG"
        return 0
    fi

    if [ -e "$LEGACY_CONFIG" ]; then
        if [ "$PREFERRED_CONFIG" -ef "$LEGACY_CONFIG" ]; then
            return 0
        fi
        if cmp -s "$PREFERRED_CONFIG" "$LEGACY_CONFIG"; then
            rm -f "$LEGACY_CONFIG"
            ln -s "$PREFERRED_CONFIG" "$LEGACY_CONFIG"
            return 0
        fi
        echo "WARNING: $LEGACY_CONFIG differs from $PREFERRED_CONFIG; leaving both in place." >&2
        return 0
    fi

    ln -s "$PREFERRED_CONFIG" "$LEGACY_CONFIG"
}

seed_main_config() (
    # Publish only a complete template. A failed copy must be safe to retry,
    # and a config placed by the operator during the copy must win.
    dir=$(dirname "$PREFERRED_CONFIG")
    stage=$(mktemp -d "$dir/.csm-install.XXXXXX")
    tmp="$stage/${PREFERRED_CONFIG##*/}"
    trap 'rm -f -- "$tmp"; rmdir -- "$stage"' EXIT
    install -m 0600 "$DEFAULT_CONFIG" "$tmp"
    ln "$tmp" "$dir/"
)

migrate_main_config() {
    if { [ -e "$PREFERRED_CONFIG" ] || [ -L "$PREFERRED_CONFIG" ]; } && [ ! -f "$PREFERRED_CONFIG" ]; then
        echo "ERROR: $PREFERRED_CONFIG must point to a regular file. Check the config path and retry." >&2
        return 1
    fi
    if [ -e "$LEGACY_CONFIG" ] && [ ! -f "$LEGACY_CONFIG" ]; then
        echo "ERROR: $LEGACY_CONFIG must point to a regular file. Check the legacy path and retry." >&2
        return 1
    fi
    if [ -e "$LEGACY_CONFIG" ] && [ ! -L "$LEGACY_CONFIG" ]; then
        if [ ! -e "$PREFERRED_CONFIG" ]; then
            copy_config_preserve "$LEGACY_CONFIG" "$PREFERRED_CONFIG"
        elif ! [ "$PREFERRED_CONFIG" -ef "$LEGACY_CONFIG" ] && ! cmp -s "$PREFERRED_CONFIG" "$LEGACY_CONFIG"; then
            if is_placeholder_config "$PREFERRED_CONFIG"; then
                copy_config_preserve "$LEGACY_CONFIG" "$PREFERRED_CONFIG"
            else
                echo "WARNING: $PREFERRED_CONFIG and $LEGACY_CONFIG both exist with different content." >&2
                echo "WARNING: Move one aside or pass --config <path> before starting CSM." >&2
            fi
        fi
    fi

    if [ ! -e "$PREFERRED_CONFIG" ]; then
        # dpkg supplies the previous configured version even if the local
        # install marker is gone. Preserve an operator's deletion on upgrade.
        if [ "${1:-}" != configure ] || [ "$IS_UPGRADE" = 1 ]; then
            echo "ERROR: $PREFERRED_CONFIG is missing. Restore the config before retrying." >&2
            return 1
        fi
        if [ -L "$LEGACY_CONFIG" ] && [ "$(readlink "$LEGACY_CONFIG")" != "$PREFERRED_CONFIG" ]; then
            echo "ERROR: $LEGACY_CONFIG is an operator symlink. Supply $PREFERRED_CONFIG before retrying." >&2
            return 1
        fi
        seed_main_config
    fi

    link_legacy_config
}

migrate_main_config "$@"

# Snapshot whether the active config is still the shipped placeholder
# BEFORE any substitutions below mutate the SET_*_HERE markers. The
# auth-token generator below uses this flag to gate itself: an operator
# using webui.tokens with auth_token: "" (legitimate in v2.11.0+) must
# NOT be mutated on every reinstall/upgrade, since that would rotate
# the CSRF secret and change the config hash for no reason.
WAS_PLACEHOLDER=0
if is_placeholder_config "$CONFIG"; then
    WAS_PLACEHOLDER=1
fi

# Auto-detect hostname (unchanged from prior behaviour)
if grep -q 'SET_HOSTNAME_HERE' "$CONFIG" 2>/dev/null; then
    DETECTED=""
    [ -f /etc/hostname ] && DETECTED=$(cat /etc/hostname | tr -d '[:space:]')
    [ -z "$DETECTED" ] && DETECTED=$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)
    if [ -n "$DETECTED" ] && [ "$DETECTED" != "localhost" ]; then
        sed -i "s/SET_HOSTNAME_HERE/${DETECTED}/g" "$CONFIG"
        echo "Auto-detected hostname: ${DETECTED}"
    fi
fi

# Auto-detect admin email (unchanged)
if grep -q 'SET_EMAIL_HERE' "$CONFIG" 2>/dev/null; then
    DETECTED=""
    if [ -f /var/cpanel/cpanel.config ]; then
        DETECTED=$(grep '^contactemail=' /var/cpanel/cpanel.config 2>/dev/null | cut -d= -f2)
    fi
    [ -z "$DETECTED" ] && DETECTED="root@$(hostname -f 2>/dev/null || hostname)"
    if [ -n "$DETECTED" ]; then
        sed -i "s/SET_EMAIL_HERE/${DETECTED}/g" "$CONFIG"
        echo "Auto-detected email: ${DETECTED}"
    fi
fi

# Generate WebUI auth token only on fresh placeholder installs. On
# upgrade/reinstall an empty auth_token is legitimate operator state
# when scoped webui.tokens are configured; mutating it would rotate the
# CSRF secret and re-sign the config hash for no reason.
if [ "$WAS_PLACEHOLDER" = "1" ] && grep -q 'auth_token: ""' "$CONFIG" 2>/dev/null; then
    TOKEN=$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 32)
    TOKEN_ISSUED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    # Command arguments are visible to other local users. Keep the token
    # in the shell builtin's pipe, and record its issue time in the same edit.
    {
        printf '%s\n' '/^[[:space:]]*auth_token_issued_at:/d'
        printf 's/^\\([[:space:]]*\\)auth_token: ""/\\1auth_token: "%s"\\n\\1auth_token_issued_at: "%s"/\n' "$TOKEN" "$TOKEN_ISSUED_AT"
    } | sed -i -f - "$CONFIG"
    echo "Generated WebUI auth token (saved in csm.yaml)"
fi

# Upgrade hygiene: remove obsolete tier timers.
for unit in csm.timer csm-critical.timer csm-critical.service csm-deep.timer csm-deep.service; do
    systemctl stop "$unit" 2>/dev/null || true
    systemctl disable "$unit" 2>/dev/null || true
    rm -f "/etc/systemd/system/$unit"
done

systemctl daemon-reload 2>/dev/null || true

if [ "$IS_UPGRADE" = "0" ] || [ "$REINSTALL" = "1" ]; then
    /opt/csm/csm install --package-mode
    if command -v augenrules >/dev/null 2>&1; then
        augenrules --load 2>/dev/null || true
    fi
fi

if [ "$IS_UPGRADE" = "0" ]; then
    /opt/csm/csm validate 2>/dev/null || echo "WARNING: Config has issues. Run: /opt/csm/csm validate"
    echo ""
    echo "=== CSM installed ==="
    echo "  Config:       /etc/csm/csm.yaml"
    echo "  Legacy path:  /opt/csm/csm.yaml -> /etc/csm/csm.yaml"
    echo "  Drop-ins:     /etc/csm/conf.d/*.yaml"
    echo "  State:        /var/lib/csm/state/"
    echo "  Profiles:     /usr/lib/csm/profiles/"
    echo "  WebUI:        https://$(hostname -f 2>/dev/null || hostname):9443/"
    echo ""
    echo "Next steps:"
    echo "  1. Review config:   vi /etc/csm/csm.yaml"
    echo "  2. Start daemon:    systemctl enable --now csm.service"
    echo "  3. Set baseline:    /opt/csm/csm baseline"
else
    if ! /opt/csm/csm rehash; then
        echo "ERROR: CSM integrity rehash failed; package upgrade is incomplete." >&2
        exit 1
    fi
    if systemctl is-active --quiet csm.service 2>/dev/null; then
        systemctl restart csm.service
        echo "CSM upgraded and restarted (state will migrate on first run if needed)"
    elif [ "$REINSTALL" = "1" ]; then
        echo "CSM installed again with the existing config. Start it with: systemctl enable --now csm.service"
    else
        echo "CSM upgraded (daemon not running; start with: systemctl start csm.service)"
    fi
fi

# Marker (kept under /var/lib for the future; legacy marker preserved on upgraded hosts)
touch "$MARKER"
