#!/bin/bash
# Continuous Security Monitor - Standalone Installer
#
# Download and review before running:
#   (
#     set -eu
#     work=$(mktemp -d)
#     trap 'rm -rf -- "$work"' EXIT
#     curl -fsSL -o "$work/csm-install.sh" https://raw.githubusercontent.com/pidginhost/csm/main/scripts/install.sh
#     sha256sum "$work/csm-install.sh"
#     less "$work/csm-install.sh"
#     read -rp 'Run this script? [y/N] ' answer
#     [ "$answer" = y ]
#     sudo bash "$work/csm-install.sh"
#   )
#
# Non-interactive options: --email admin@example.com --non-interactive
# docs/src/installation.md has the unattended example with a checksum check.
set -euo pipefail

# --- Defaults ---
GITHUB_REPO="pidginhost/csm"
GITHUB_API="https://api.github.com/repos/${GITHUB_REPO}"
INSTALL_DIR="/opt/csm"
BINARY_PATH="${INSTALL_DIR}/csm"
CONFIG_PATH="/etc/csm/csm.yaml"

ARG_EMAIL=""
ARG_HOSTNAME=""
ARG_VERSION=""
ARG_NON_INTERACTIVE=0

# --- Helpers ---
die() { echo "ERROR: $1" >&2; exit 1; }
info() { echo "  $1"; }

# ed25519 public key for verifying release signatures.
#
# Priority (highest first):
#   1. $CSM_SIGNING_KEY_PEM environment variable (operator override)
#   2. Embedded public key below (set at release time)
#
# Current releases require successful signature verification. Setting
# CSM_REQUIRE_SIGNATURES=1 also rejects missing signatures on legacy releases.
: "${CSM_SIGNING_KEY_PEM:=}"
: "${CSM_REQUIRE_SIGNATURES:=0}"

# EMBEDDED_SIGNING_KEY is the repo-committed public key used by default.
# Must be a PEM block beginning with -----BEGIN PUBLIC KEY-----. Pairs with
# the ed25519 private key held in the CSM_SIGNING_KEY CI variable.
EMBEDDED_SIGNING_KEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEALRRysqHZcownF7dREUhxRaeGP3znMcG0QYH3pou5CPc=
-----END PUBLIC KEY-----"

if [[ -z "$CSM_SIGNING_KEY_PEM" ]] && [[ -n "$EMBEDDED_SIGNING_KEY" ]]; then
    CSM_SIGNING_KEY_PEM="$EMBEDDED_SIGNING_KEY"
fi

# Releases up to v2.1.x were published before detached signatures existed;
# every release from v2.2.0 on ships a .sig, so a missing signature for one
# of those is a broken or tampered download, never a legacy artifact.
missing_signature_allowed() {
    local version="${1#v}"
    local major minor
    if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        return 1
    fi
    major="${BASH_REMATCH[1]}"
    minor="${BASH_REMATCH[2]}"
    [[ "$major" == [01] || ( "$major" == 2 && "$minor" == [01] ) ]]
}

# OpenSSL can verify Ed25519 from the command line only through
# "pkeyutl -rawin", which requires OpenSSL 3.0+.
openssl_verifies_ed25519() {
    command -v openssl >/dev/null 2>&1 || return 1
    # Capture first: a pipeline under "set -o pipefail" would report the
    # help exit status rather than whether the flag is supported.
    local help
    help=$(openssl pkeyutl -help 2>&1 || true)
    case "$help" in
        *-rawin*) return 0 ;;
        *) return 1 ;;
    esac
}

# A CSM build providing "verify-release" verifies with Go's Ed25519
# implementation and needs no OpenSSL, which is the supported path on EL8 and
# CloudLinux 8 (OpenSSL 1.1.1). Only an already-installed binary is consulted:
# the artifact being verified never verifies itself.
csm_release_verifier() {
    local candidate probe
    for candidate in "${CSM_VERIFIER_BINARY:-}" /opt/csm/csm /usr/bin/csm /usr/local/bin/csm; do
        [[ -n "$candidate" ]] || continue
        [[ -x "$candidate" ]] || continue
        probe=$("$candidate" verify-release 2>&1 || true)
        case "$probe" in
            *"usage: csm verify-release"*) ;;
            *) continue ;;
        esac
        printf '%s\n' "$candidate"
        return 0
    done
    return 1
}

# python3-cryptography ships with EL8 and CloudLinux 8 and verifies Ed25519,
# which keeps the first upgrade to a verify-release build on the signed path.
python_verifies_ed25519() {
    [[ "${CSM_DISABLE_PYTHON_VERIFIER:-0}" != 1 ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    # Ignore caller-controlled module paths when running as root.
    python3 -I - >/dev/null 2>&1 <<'CSM_PY_PROBE'
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
CSM_PY_PROBE
}

verify_with_python() {
    python3 -I - "$1" "$2" "$3" <<'CSM_PY_VERIFY'
import os
import stat
import sys
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def read_bounded_file(path, limit):
    # Reject FIFOs before reading and bound allocations even if a file grows.
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid verification input")
        data = file.read(limit + 1)
        if len(data) > limit:
            raise ValueError("oversized verification input")
        return data


try:
    key = load_pem_public_key(read_bounded_file(sys.argv[1], 1 << 16))
    if not isinstance(key, Ed25519PublicKey):
        sys.exit(1)
    signature = read_bounded_file(sys.argv[2], 64)
    if len(signature) != 64:
        sys.exit(1)
    payload = read_bounded_file(sys.argv[3], 512 << 20)
    if not payload:
        sys.exit(1)
    key.verify(signature, payload)
except Exception:
    sys.exit(1)
CSM_PY_VERIFY
}

verify_signature() {
    local file="$1" sig_url="$2" release_version="${3:-}"
    local sig_file
    sig_file="${file}.sig"
    local sig_http
    sig_http=$(curl -sS -w '%{http_code}' -L -o "$sig_file" "$sig_url")
    if [[ "$sig_http" = "404" ]] && [[ "$CSM_REQUIRE_SIGNATURES" != "1" ]]; then
        rm -f "$sig_file"
        if missing_signature_allowed "$release_version"; then
            echo "  WARNING: signature not published for this pre-signing release (404), skipping verification" >&2
            return 0
        fi
        die "signature not published for ${release_version:-an unknown release} (HTTP 404): every release since v2.2.0 is signed, refusing the unverified artifact"
    fi
    if [[ "$sig_http" != "200" ]]; then
        die "Signature download failed (HTTP ${sig_http}) from ${sig_url}"
    fi
    # A downloaded checksum is not an independent authenticity check. Current
    # artifacts must never execute merely because the host lacks a verifier.
    [[ -n "$CSM_SIGNING_KEY_PEM" ]] || die "No signing key configured; refusing the unverified artifact"
    # Choose the verifier before creating any temporary file, so a host with
    # no verifier at all fails on that fact rather than on a missing utility.
    local verifier=""
    if openssl_verifies_ed25519; then
        verifier=openssl
    elif verifier=$(csm_release_verifier); then
        :
    elif python_verifies_ed25519; then
        verifier=python
    else
        # No external command here: a host missing the verifier may be missing
        # coreutils from PATH too, and the diagnosis must survive that.
        die "no Ed25519 verifier available: install OpenSSL 3.0+ or python3-cryptography, keep a CSM build providing 'csm verify-release', or use the signed APT/DNF repository"
    fi
    local key_file
    key_file=$(mktemp)
    printf '%s\n' "$CSM_SIGNING_KEY_PEM" > "$key_file"
    # No RETURN trap for cleanup: it would outlive this function and re-fire
    # at the caller's return, where set -u aborts on the vanished locals.
    local verify_status=0
    if [[ "$verifier" = openssl ]]; then
        openssl pkeyutl -verify -pubin -inkey "$key_file" -rawin -sigfile "$sig_file" -in "$file" >/dev/null 2>&1 || verify_status=$?
    elif [[ "$verifier" = python ]]; then
        verify_with_python "$key_file" "$sig_file" "$file" >/dev/null 2>&1 || verify_status=$?
    else
        # OpenSSL 1.1.1 on EL8 and CloudLinux 8 cannot verify Ed25519; the
        # installed CSM build does it with Go's implementation.
        "$verifier" verify-release "$key_file" "$sig_file" "$file" >/dev/null 2>&1 || verify_status=$?
    fi
    rm -f "$key_file" "$sig_file"
    if [[ "$verify_status" -eq 0 ]]; then
        info "Signature verified OK"
    else
        die "SIGNATURE VERIFICATION FAILED - binary may be tampered with!"
    fi
}

verify_checksum() {
    local file="$1" checksum_file="$2"
    local expected actual
    expected=$(awk '{print $1}' "$checksum_file")
    actual=$(sha256sum "$file" | awk '{print $1}')
    if [[ -z "$expected" ]] || [[ "$expected" != "$actual" ]]; then
        die "CHECKSUM VERIFICATION FAILED for $(basename "$file")
  Expected: ${expected}
  Got:      ${actual}"
    fi
}

missing_assets_checksum_allowed() {
    local version="${1#v}"
    local major minor patch
    if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        return 1
    fi
    major="${BASH_REMATCH[1]}"
    minor="${BASH_REMATCH[2]}"
    patch="${BASH_REMATCH[3]}"

    # v3.23.1 was the last release published without an assets checksum.
    if [[ "$major" == [012] ]]; then
        return 0
    fi
    # Version components have no size limit. Bound the minor before arithmetic.
    [[ "$major" == 3 && ${#minor} -le 2 ]] || return 1
    [[ "$minor" -lt 23 || ( "$minor" == 23 && "$patch" == [01] ) ]]
}

validate_assets_archive() {
    local archive="$1" entry type
    local listing="${archive}.entries"
    # Listings are written to a file first so tar's exit status is checked;
    # a process substitution would silently validate a truncated listing.
    if ! tar tzf "$archive" > "$listing" 2>/dev/null; then
        die "Asset archive is corrupt or unreadable"
    fi
    while IFS= read -r entry; do
        entry="${entry#./}"
        case "$entry" in
            ""|.|..|/*|../*|*/../*|*/..)
                die "Unsafe path in asset archive: ${entry}"
                ;;
        esac
    done < "$listing"

    if ! tar tvzf "$archive" > "$listing" 2>/dev/null; then
        die "Asset archive is corrupt or unreadable"
    fi
    while IFS= read -r type; do
        case "$type" in
            -|d) ;;
            *) die "Asset archive contains a link or special file" ;;
        esac
    done < <(awk '{print substr($1,1,1)}' "$listing")
    rm -f "$listing"
}

detect_arch() {
    case "$(uname -m)" in
        x86_64)  echo "amd64" ;;
        aarch64) echo "arm64" ;;
        *) die "Unsupported architecture: $(uname -m)" ;;
    esac
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --email)     ARG_EMAIL="$2"; shift 2 ;;
            --hostname)  ARG_HOSTNAME="$2"; shift 2 ;;
            --version)   ARG_VERSION="$2"; shift 2 ;;
            --non-interactive) ARG_NON_INTERACTIVE=1; shift ;;
            -h|--help)
                echo "Usage: install.sh [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  --email EMAIL       Admin alert email"
                echo "  --hostname HOST     Server hostname (auto-detected if omitted)"
                echo "  --version TAG       Install specific version (default: latest)"
                echo "  --non-interactive   Skip all prompts, use defaults"
                exit 0
                ;;
            *) die "Unknown option: $1. Use --help for usage." ;;
        esac
    done
}

prompt() {
    local var_name="$1" prompt_text="$2" default="$3"
    if [[ "$ARG_NON_INTERACTIVE" = "1" ]]; then
        eval "$var_name=\"$default\""
        return
    fi
    local input=""
    if [[ -n "$default" ]]; then
        read -rp "  $prompt_text [$default]: " input
        eval "$var_name=\"${input:-$default}\""
    else
        read -rp "  $prompt_text: " input
        eval "$var_name=\"$input\""
    fi
}

get_download_url() {
    local arch="$1"
    if [[ -n "$ARG_VERSION" ]]; then
        local ver="${ARG_VERSION#v}"
        echo "https://github.com/${GITHUB_REPO}/releases/download/${ARG_VERSION}/csm-${ver}-linux-${arch}"
    else
        # Fetch latest tag to build the versioned asset name.
        local tag
        tag=$(curl -sS "${GITHUB_API}/releases/latest" | grep '"tag_name"' | head -1 | sed 's/.*"tag_name": *"//;s/".*//')
        [[ -z "$tag" ]] && die "Could not determine latest release tag"
        local ver="${tag#v}"
        echo "https://github.com/${GITHUB_REPO}/releases/download/${tag}/csm-${ver}-linux-${arch}"
    fi
}

# --- Main ---

echo ""
echo "  ====================================="
echo "   CSM - Continuous Security Monitor"
echo "  ====================================="
echo ""

[[ "$(id -u)" != 0 ]] && die "Must be run as root"

parse_args "$@"

# Check existing installation
if [[ -e "$BINARY_PATH" ]] || [[ -L "$BINARY_PATH" ]]; then
    CURRENT=$("$BINARY_PATH" version 2>/dev/null || echo "unknown")
    echo "  CSM is already installed: ${CURRENT}"
    echo "  Use /opt/csm/deploy.sh upgrade instead."
    exit 0
fi

ARCH=$(detect_arch)
info "Platform: linux-${ARCH}"

# Download binary
echo ""
info "Downloading binary..."
mkdir -p "$INSTALL_DIR"
TMPDIR=$(mktemp -d -p "$INSTALL_DIR")
trap "rm -rf '$TMPDIR'" EXIT

BINARY_URL=$(get_download_url "$ARCH")
CHECKSUM_URL="${BINARY_URL}.sha256"

HTTP_CODE=$(curl -sS -w '%{http_code}' -L -o "${TMPDIR}/csm" "$BINARY_URL")
[[ "$HTTP_CODE" != "200" ]] && die "Binary download failed (HTTP ${HTTP_CODE}). Check https://github.com/${GITHUB_REPO}/releases"

HTTP_CODE=$(curl -sS -w '%{http_code}' -L -o "${TMPDIR}/csm.sha256" "$CHECKSUM_URL")
[[ "$HTTP_CODE" != "200" ]] && die "Checksum download failed (HTTP ${HTTP_CODE})"

info "Verifying checksum..."
verify_checksum "${TMPDIR}/csm" "${TMPDIR}/csm.sha256"

verify_signature "${TMPDIR}/csm" "${BINARY_URL}.sig" "${ARG_VERSION:-}"

chmod +x "${TMPDIR}/csm"
VERSION=$("${TMPDIR}/csm" version 2>/dev/null || die "Binary failed to execute")
RELEASE_VERSION=$(printf '%s\n' "$VERSION" | awk '{print $2}')
info "Version: ${VERSION}"

# Download assets
info "Downloading UI assets and rules..."
ASSETS_URL=$(echo "$BINARY_URL" | sed "s/csm-[^/]*$/csm-assets.tar.gz/")
HTTP_CODE=$(curl -sS -w '%{http_code}' -L -o "${TMPDIR}/assets.tar.gz" "$ASSETS_URL")
[[ "$HTTP_CODE" = "200" ]] || die "Assets download failed (HTTP ${HTTP_CODE})"
HTTP_CODE=$(curl -sS -w '%{http_code}' -L -o "${TMPDIR}/assets.tar.gz.sha256" "${ASSETS_URL}.sha256")
if [[ "$HTTP_CODE" = "200" ]]; then
    verify_checksum "${TMPDIR}/assets.tar.gz" "${TMPDIR}/assets.tar.gz.sha256"
elif [[ "$HTTP_CODE" = "404" ]] && [[ "$CSM_REQUIRE_SIGNATURES" != "1" ]] && missing_assets_checksum_allowed "$RELEASE_VERSION"; then
    echo "  WARNING: assets checksum not published for this release (404), skipping checksum verification" >&2
    rm -f "${TMPDIR}/assets.tar.gz.sha256"
else
    die "Assets checksum download failed (HTTP ${HTTP_CODE})"
fi
verify_signature "${TMPDIR}/assets.tar.gz" "${ASSETS_URL}.sig" "$RELEASE_VERSION"
validate_assets_archive "${TMPDIR}/assets.tar.gz"
tar xzf "${TMPDIR}/assets.tar.gz" -C "$INSTALL_DIR" --no-same-owner --no-same-permissions || die "Asset archive extraction failed"
for required in ui configs pam deploy.sh; do
    [[ -e "${INSTALL_DIR}/${required}" ]] || die "Asset archive missing ${required}"
done
# The loader checks the directory as well as each rule. Set its mode even
# when an earlier install created it under a group-writable umask.
install -d -m 0750 "${INSTALL_DIR}/rules"
cp "${INSTALL_DIR}/configs/malware.yml" "${INSTALL_DIR}/rules/"
cp "${INSTALL_DIR}/configs/malware.yar" "${INSTALL_DIR}/rules/"
# cp preserves the archive's mode. The YARA loader refuses group- or
# world-writable rules, so pin them here rather than trusting the tarball.
chmod 0640 "${INSTALL_DIR}"/rules/malware.yml "${INSTALL_DIR}"/rules/malware.yar
info "Assets OK"

## Place binary
cp "${TMPDIR}/csm" "$BINARY_PATH"
chmod 0711 "$BINARY_PATH"
chmod go+x "$INSTALL_DIR"

chmod 755 "${INSTALL_DIR}/deploy.sh"

# --- Configuration ---
echo ""
echo "  --- Configuration ---"

DETECTED_HOST=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "")
if [[ -n "$ARG_HOSTNAME" ]]; then
    CONF_HOST="$ARG_HOSTNAME"
else
    prompt CONF_HOST "Hostname" "$DETECTED_HOST"
fi

DETECTED_EMAIL=""
[[ -f /var/cpanel/cpanel.config ]] && DETECTED_EMAIL=$(grep '^contactemail=' /var/cpanel/cpanel.config 2>/dev/null | cut -d= -f2 || true)
[[ -z "$DETECTED_EMAIL" ]] && DETECTED_EMAIL="root@${CONF_HOST}"
if [[ -n "$ARG_EMAIL" ]]; then
    CONF_EMAIL="$ARG_EMAIL"
else
    prompt CONF_EMAIL "Alert email" "$DETECTED_EMAIL"
fi

CONFIG_PREEXISTED=0
[[ -f "$CONFIG_PATH" ]] && CONFIG_PREEXISTED=1

# Run binary install (generates config, systemd, auditd, WHM, logrotate)
info "Installing services..."
if ! "$BINARY_PATH" install; then
    rm -f "$BINARY_PATH"
    die "csm install failed; the binary was removed so install.sh can be re-run"
fi

# Patch config with detected values
[[ -f "$CONFIG_PATH" ]] || die "csm install did not write $CONFIG_PATH"
CONF_HOST_SED=$(printf '%s' "$CONF_HOST" | sed 's/[\/&\\"]/\\&/g')
CONF_EMAIL_SED=$(printf '%s' "$CONF_EMAIL" | sed 's/[\/&\\"]/\\&/g')
sed -i "s/SET_HOSTNAME_HERE/${CONF_HOST_SED}/g" "$CONFIG_PATH" || die "Could not set hostname in $CONFIG_PATH"
sed -i "s/SET_EMAIL_HERE/${CONF_EMAIL_SED}/g" "$CONFIG_PATH" || die "Could not set alert email in $CONFIG_PATH"

# csm install generates the token with crypto/rand and writes it atomically.
# Read that exact value so the success message never prints an unused token.
AUTH_TOKEN=$(sed -n 's/^[[:space:]]*auth_token:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_PATH" | head -n1)
if [[ "$CONFIG_PREEXISTED" = "0" ]]; then
    [[ -n "$AUTH_TOKEN" ]] || die "csm install did not write a WebUI auth token"
elif [[ -z "$AUTH_TOKEN" ]]; then
    AUTH_TOKEN="(legacy token disabled; use a configured scoped token)"
fi

# Validate
if ! "$BINARY_PATH" validate; then
    die "Generated config is invalid; installation is incomplete"
fi

echo ""
echo "  ====================================="
echo "   CSM installed successfully!"
echo "  ====================================="
echo ""
echo "  Binary:  /opt/csm/csm"
echo "  Config:  /etc/csm/csm.yaml"
echo "  WebUI:   https://${CONF_HOST}:9443/"
echo "  Token:   ${AUTH_TOKEN}"
echo "  Logs:    journalctl -u csm.service"
echo ""
echo "  Next steps:"
echo "    1. Review config:  vi /etc/csm/csm.yaml"
echo "    2. Start daemon:   systemctl enable --now csm.service"
echo "    3. Set baseline:   /opt/csm/csm baseline"
echo ""
echo "  Upgrade later with:  /opt/csm/deploy.sh upgrade"
echo ""
