#!/bin/bash
# Continuous Security Monitor - Deploy from GitHub Releases
#
# Downloads the latest binary + SHA256 checksum, verifies integrity,
# and installs or upgrades.
#
# Usage:
#   deploy.sh install        Install latest
#   deploy.sh upgrade        Upgrade to latest
#   deploy.sh check          Check if update available
set -euo pipefail

GITHUB_REPO="pidginhost/csm"
BINARY_NAME="csm"
INSTALL_DIR="/opt/csm"
BINARY_PATH="${INSTALL_DIR}/${BINARY_NAME}"
SERVICE_NAME="csm"
ARCH=$(uname -m)

case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

ARTIFACT_NAME="${BINARY_NAME}-linux-${ARCH}"
GITHUB_API="https://api.github.com/repos/${GITHUB_REPO}"

# --- Functions ---

die() { echo "ERROR: $1" >&2; exit 1; }

# ed25519 public key for verifying release signatures.
#
# Priority:
#   1. $CSM_SIGNING_KEY_PEM environment variable
#   2. Embedded public key below
# Current releases always require verification. CSM_REQUIRE_SIGNATURES=1
# also rejects missing signatures on pre-signing releases.
: "${CSM_SIGNING_KEY_PEM:=}"
: "${CSM_REQUIRE_SIGNATURES:=0}"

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

pkg_download() {
    local url="$1"
    local output="$2"
    # A dropped transfer can still report status 200.
    curl -sS -w '%{http_code}' -L -o "$output" "$url" ||
        die "Download from github.com failed. Check DNS and the network, then try again."
}

verify_signature() {
    local file="$1" sig_url="$2" release_version="${3:-}"
    local sig_file="${file}.sig"
    local sig_http
    sig_http=$(pkg_download "$sig_url" "$sig_file")
    if [[ "$sig_http" = "404" ]] && [[ "$CSM_REQUIRE_SIGNATURES" != "1" ]]; then
        rm -f "$sig_file"
        if missing_signature_allowed "$release_version"; then
            echo "WARNING: signature not published for this pre-signing release (404), skipping verification" >&2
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
        echo "Signature verified OK" >&2
    else
        die "SIGNATURE VERIFICATION FAILED - artifact may be tampered with!"
    fi
}

resolve_release_tag() {
    # Cache the resolved tag for the session.
    if [[ -n "${_RESOLVED_TAG:-}" ]]; then echo "$_RESOLVED_TAG"; return; fi
    _RESOLVED_TAG=$(curl -sS "${GITHUB_API}/releases/latest" | grep '"tag_name"' | head -1 | sed 's/.*"tag_name": *"//;s/".*//')
    [[ -z "$_RESOLVED_TAG" ]] && die "Could not determine latest release tag"
    echo "$_RESOLVED_TAG"
}

get_download_url() {
    local asset="$1" version="${2:-latest}"
    local tag ver
    if [[ "$version" = "latest" ]]; then
        tag=$(resolve_release_tag)
    else
        tag="$version"
    fi
    ver="${tag#v}"
    # Inject version into binary names: csm-linux-amd64 -> csm-VER-linux-amd64
    asset=$(echo "$asset" | sed "s/^csm-linux-/csm-${ver}-linux-/")
    echo "https://github.com/${GITHUB_REPO}/releases/download/${tag}/${asset}"
}

download_package() {
    local version="$1" tmpdir="$2"

    echo "Downloading ${ARTIFACT_NAME} (version: ${version})..." >&2

    local http_code
    http_code=$(pkg_download "$(get_download_url "$ARTIFACT_NAME" "$version")" "${tmpdir}/${ARTIFACT_NAME}")
    if [[ "$http_code" != "200" ]]; then
        rm -rf "$tmpdir"
        die "Binary download failed (HTTP ${http_code}). Check https://github.com/${GITHUB_REPO}/releases"
    fi

    http_code=$(pkg_download "$(get_download_url "${ARTIFACT_NAME}.sha256" "$version")" "${tmpdir}/${ARTIFACT_NAME}.sha256")
    if [[ "$http_code" != "200" ]]; then
        rm -rf "$tmpdir"
        die "Checksum download failed (HTTP ${http_code})."
    fi

    echo "Verifying SHA256 checksum..." >&2
    verify_checksum "${tmpdir}/${ARTIFACT_NAME}" "${tmpdir}/${ARTIFACT_NAME}.sha256"
    echo "Checksum OK" >&2

    verify_signature "${tmpdir}/${ARTIFACT_NAME}" "$(get_download_url "${ARTIFACT_NAME}.sig" "$version")" "$version"

    chmod +x "${tmpdir}/${ARTIFACT_NAME}"
    if ! "${tmpdir}/${ARTIFACT_NAME}" version > /dev/null 2>&1; then
        rm -rf "$tmpdir"
        die "Downloaded binary failed to execute."
    fi

    echo "Downloaded: $("${tmpdir}/${ARTIFACT_NAME}" version)" >&2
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

download_and_stage_assets() {
    # Bash clears errexit in the command substitution that captures the stage.
    set -e
    local version="$1" tmpdir="$2"
    local archive="${tmpdir}/csm-assets.tar.gz"
    local checksum="${archive}.sha256"
    local code release_version

    release_version=$("${tmpdir}/${ARTIFACT_NAME}" version | awk '{print $2}')

    code=$(pkg_download "$(get_download_url "csm-assets.tar.gz" "$version")" "$archive")
    [[ "$code" = "200" ]] || die "Assets download failed (HTTP ${code})"
    code=$(pkg_download "$(get_download_url "csm-assets.tar.gz.sha256" "$version")" "$checksum")
    if [[ "$code" = "200" ]]; then
        verify_checksum "$archive" "$checksum"
    elif [[ "$code" = "404" ]] && [[ "$CSM_REQUIRE_SIGNATURES" != "1" ]] && missing_assets_checksum_allowed "$release_version"; then
        echo "WARNING: assets checksum not published for this release (404), skipping checksum verification" >&2
        rm -f "$checksum"
    else
        die "Assets checksum download failed (HTTP ${code})"
    fi
    verify_signature "$archive" "$(get_download_url "csm-assets.tar.gz.sig" "$version")" "$release_version"
    validate_assets_archive "$archive"

    local stage="${tmpdir}/assets-stage"
    mkdir -p "$stage"
    tar xzf "$archive" -C "$stage" --no-same-owner --no-same-permissions || die "Asset archive extraction failed"
    for required in ui configs pam deploy.sh; do
        [[ -e "${stage}/${required}" ]] || die "Asset archive missing ${required}"
    done
    echo "$stage"
}

activate_assets() {
    local stage="$1" backup="$2" entry file
    mkdir -p "$backup" "${backup}/rules" "${backup}/activated-rules"
    for entry in ui configs pam deploy.sh; do
        if [[ -e "${INSTALL_DIR}/${entry}" ]] || [[ -L "${INSTALL_DIR}/${entry}" ]]; then
            mv "${INSTALL_DIR}/${entry}" "${backup}/${entry}" || return 1
        fi
        mv "${stage}/${entry}" "${INSTALL_DIR}/${entry}" || return 1
    done

    mkdir -p "${INSTALL_DIR}/rules"
    for file in malware.yml malware.yar; do
        if [[ -f "${INSTALL_DIR}/rules/${file}" ]]; then
            cp -p "${INSTALL_DIR}/rules/${file}" "${backup}/rules/${file}" || return 1
        fi
        # Mark the rule before overwriting it so rollback also removes a
        # partially written new file when cp fails.
        : > "${backup}/activated-rules/${file}" || return 1
        cp "${INSTALL_DIR}/configs/${file}" "${INSTALL_DIR}/rules/${file}" || return 1
    done
}

# Last-resort recovery: every step is individually guarded so one failure
# cannot abort the script mid-restore under errexit.
rollback_assets() {
    local stage="$1" backup="$2" entry file rollback_status=0
    for entry in ui configs pam deploy.sh; do
        # An entry still in the stage was never activated, so the live copy
        # (if any) is the previous release - leave it in place.
        if [[ ! -e "${stage}/${entry}" ]] && [[ ! -L "${stage}/${entry}" ]]; then
            if ! rm -rf "${INSTALL_DIR:?}/${entry}" 2>/dev/null; then
                echo "WARNING: could not remove ${INSTALL_DIR}/${entry} during rollback" >&2
                rollback_status=1
            fi
        fi
        if [[ -e "${backup}/${entry}" ]] || [[ -L "${backup}/${entry}" ]]; then
            if [[ -e "${INSTALL_DIR}/${entry}" ]] || [[ -L "${INSTALL_DIR}/${entry}" ]]; then
                echo "WARNING: could not restore ${entry} because the live path still exists" >&2
                rollback_status=1
            elif ! mv "${backup}/${entry}" "${INSTALL_DIR}/${entry}" 2>/dev/null; then
                echo "WARNING: could not restore ${entry} during rollback" >&2
                rollback_status=1
            fi
        fi
    done
    for file in malware.yml malware.yar; do
        if [[ -f "${backup}/activated-rules/${file}" ]]; then
            if ! rm -f "${INSTALL_DIR}/rules/${file}" 2>/dev/null; then
                echo "WARNING: could not remove rules/${file} during rollback" >&2
                rollback_status=1
            fi
            if [[ -f "${backup}/rules/${file}" ]] && \
                ! cp -p "${backup}/rules/${file}" "${INSTALL_DIR}/rules/${file}" 2>/dev/null; then
                echo "WARNING: could not restore rules/${file} during rollback" >&2
                rollback_status=1
            fi
        fi
    done
    return "$rollback_status"
}

cleanup_upgrade_backup() {
    rm -rf "$1"
}

# Only successful capability probes can prove the versions use the same
# format. This function runs in a conditional, where errexit is disabled.
prepare_older_version() {
    local target="$1" checker="$2" caps token current="" binary
    for binary in "$checker" "$target"; do
        if ! caps=$("$binary" capabilities 2>/dev/null); then
            # A target that cannot list capabilities needs verified copies.
            if [[ -n "$current" ]]; then
                "$checker" store prepare-downgrade || return 1
                return 0
            fi
            # A failed probe that started to print capabilities is not
            # evidence that this binary cannot run.
            if [[ -n "$caps" ]]; then return 1; fi
            break
        fi
        token=$(awk '
            /^status\.json\.v1$/ { known=1 }
            /^firewall\.db\./ {
                if (format || $0 !~ /^firewall\.db\.v[1-9][0-9]*$/) exit 1
                format=$0
            }
            END { if (!known && !format) exit 1; print format }
        ' <<< "$caps") || return 1
        if [[ -z "$current" ]]; then
            # The checking version predates the database.
            if [[ -z "$token" ]]; then return 0; fi
            current="$token"
        else
            if [[ "$current" = "$token" ]]; then return 0; fi
            "$checker" store prepare-downgrade || return 1
            return 0
        fi
    done

    # Without a running checker only complete, unstamped files left by
    # an older release are usable. Ask the target for its effective path
    # including config fragments. A missing file proves nothing.
    if "$target" config show --json 2>/dev/null | python3 -I -c '
import datetime, json, os, re, stat, sys

def present(path):
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False

def original(path):
    if not stat.S_ISREG(os.lstat(path).st_mode):
        sys.exit(1)
    with open(path, "rb") as f:
        obj = json.load(f)
    if not isinstance(obj, dict) or any(k.lower() == "copy" for k in obj):
        sys.exit(1)
    return obj

root = json.load(sys.stdin)["state_path"]
if not os.path.isabs(root) or present(os.path.join(root, "replace_list.json")):
    sys.exit(1)
directory = os.path.join(root, "firewall")
if not stat.S_ISDIR(os.lstat(directory).st_mode) or present(os.path.join(directory, "clock_reset.json")):
    sys.exit(1)
rows = original(os.path.join(directory, "state.json"))
for name, entries in rows.items():
    if name not in ("blocked", "blocked_nets", "allowed", "port_allowed"):
        sys.exit(1)
    if entries is not None and (not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries)):
        sys.exit(1)
lease = os.path.join(directory, "lease.json")
if present(lease):
    clock = original(lease)
    if not isinstance(clock["boot_id"], str) or not clock["boot_id"]:
        sys.exit(1)
    if type(clock["since_boot"]) is not int or not 0 <= clock["since_boot"] < 2**63:
        sys.exit(1)
    stamp = clock["lease"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", stamp):
        sys.exit(1)
    if datetime.datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S") == datetime.datetime.min:
        sys.exit(1)
' 2>/dev/null; then
        # The target can check the row types and dates with its own
        # offline reader. The address and the lookup result do not matter.
        "$target" firewall lookup 192.0.2.1 >/dev/null 2>&1 || return 1
        return 0
    fi
    echo "WARNING: ${checker} cannot run, so the saved firewall rows cannot be checked" >&2
    return 1
}

# Runs in do_upgrade scope: binary_backup, assets_stage, asset_backup,
# binary_was_immutable and tmpdir are the caller's locals.
rollback_upgrade() {
    local reason="$1" rollback_status=0
    # Recovery can itself be interrupted or fail unexpectedly. Preserve the
    # package and backups from the moment rollback begins.
    trap - EXIT
    echo "WARNING: ${reason}; rolling back..." >&2
    # A failed health check can leave the new daemon running. Stop it before
    # overwriting its executable or assets, and cancel systemd restart jobs.
    if ! stop_services; then
        die "${reason} - could not stop the unhealthy daemon. Rollback material kept at ${tmpdir}"
    fi
    # The download is intact even if installing it failed.
    local newer="${tmpdir}/${ARTIFACT_NAME}"
    if ! prepare_older_version "$binary_backup" "$newer"; then
        echo "The previous version was NOT started: it could lose saved blocks and allows." >&2
        echo "CSM is stopped. The firewall rules in the kernel stay in place." >&2
        echo "Correct the error above, then run:" >&2
        echo "  ${newer} store prepare-downgrade" >&2
        echo "Once it succeeds, install the previous release. Its binary is ${binary_backup}." >&2
        die "${reason} - rollback stopped before the previous version"
    fi
    chattr -i "$BINARY_PATH" 2>/dev/null || true
    if ! cp -p "$binary_backup" "$BINARY_PATH" 2>/dev/null; then
        echo "WARNING: could not restore previous binary from ${binary_backup}" >&2
        rollback_status=1
    fi
    rollback_assets "$assets_stage" "$asset_backup" || rollback_status=1
    if ! "$BINARY_PATH" rehash 2>&1; then
        echo "WARNING: could not rehash the restored release" >&2
        rollback_status=1
    fi
    # The restored binary's rehash predates config-driven immutability, so
    # re-arm from the state observed before the upgrade.
    if [[ "$binary_was_immutable" = "1" ]]; then
        if ! chattr +i "$BINARY_PATH" 2>/dev/null; then
            echo "WARNING: could not restore the binary's immutable flag" >&2
            rollback_status=1
        fi
    elif ! chattr -i "$BINARY_PATH" 2>/dev/null; then
        echo "WARNING: could not restore the binary's writable state" >&2
        rollback_status=1
    fi
    if ! start_services; then
        rollback_status=1
    fi
    echo "Rollback material kept at ${tmpdir}" >&2
    if [[ "$rollback_status" -ne 0 ]]; then
        die "${reason} - rollback incomplete; inspect the warnings above"
    fi
    die "${reason} - rolled back to previous version"
}

# Match the real user, including for setuid programs. A PID from pgrep
# can be recycled, so check and signal through the same /proc descriptor.
daemon_pids() {
    local pids pid status=0 proc=/proc/self/fd/3 ids binary cmd exe
    pids=$(pgrep -U 0 -f "^${BINARY_PATH} daemon( |$)" 2>/dev/null) || status=$?
    if [[ "$status" = 1 ]]; then return 0; fi
    if [[ "$status" != 0 || -z "$pids" ]]; then return 1; fi
    for pid in $pids; do
        [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
        [[ -d "/proc/$pid" ]] || continue
        if ! (
            ids=$(awk '/^Uid:/ {print $2, $3}' "$proc/status") || exit 1
            [[ -n "$ids" ]] || exit 1
            [[ "$ids" = "$EUID $EUID" ]] || exit 0
            {
                IFS= read -r -d '' binary || exit 1
                [[ "$binary" = "$BINARY_PATH" ]] || exit 0
                IFS= read -r -d '' cmd || exit 1
            } < "$proc/cmdline" || exit 1
            [[ "$cmd" = daemon ]] || exit 0
            if [[ ! "$proc/exe" -ef "$BINARY_PATH" ]]; then
                exe=$(readlink "$proc/exe") || exit 1
                # A live executable can have the literal procfs suffix.
                [[ "$exe" = *" (deleted)" && ! "$proc/exe" -ef "$exe" ]] || exit 0
                # procfs resolves directory links in the installed path.
                if [[ "$exe" != "$BINARY_PATH (deleted)" ]]; then
                    binary=$(readlink -f "$BINARY_PATH") || exit 1
                    [[ "$exe" = "$binary (deleted)" ]] || exit 0
                fi
            fi
            if [[ "${1:-}" = kill ]]; then
                python3 -I -S -c '
import signal, sys
try:
    signal.pidfd_send_signal(3, signal.SIGKILL)
except ProcessLookupError:
    pass
except (AttributeError, OSError):
    sys.exit("Cannot safely signal the daemon through its process descriptor")
' || exit 1
            fi
            echo "$pid"
        ) 3<"/proc/$pid"; then
            # A process can exit during any of the checks. An unreadable
            # live process is not proof that the daemon stopped.
            if [[ -d "/proc/$pid" ]] && ! grep -Eq '^State:[[:space:]]+[ZXx]' "/proc/$pid/status"; then
                return 1
            fi
        fi
    done
}

stop_services() {
    echo "Stopping ${SERVICE_NAME}..."
    systemctl stop "${SERVICE_NAME}" || return 1
    if declare -F remove_legacy_timers >/dev/null; then
        remove_legacy_timers || return 1
    fi
    local i=0 pids
    while true; do
        pids=$(daemon_pids) || return 1
        if [[ -z "$pids" ]]; then break; fi
        if [[ $i = 10 ]]; then
            echo "WARNING: daemon still running after 10s, sending SIGKILL"
            daemon_pids kill >/dev/null || return 1
        elif [[ $i -gt 10 ]]; then
            return 1
        fi
        sleep 1 || return 1
        i=$((i + 1))
    done
    systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
}

start_services() {
    echo "Starting ${SERVICE_NAME}..."
    systemctl start "${SERVICE_NAME}"
    sleep 2
    if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
        echo "WARNING: ${SERVICE_NAME} failed to start. Check: journalctl -u ${SERVICE_NAME} -n 20"
        return 1
    fi
    echo "Service running (PID $(systemctl show -p MainPID --value "${SERVICE_NAME}"))"
}

# Check sustained liveness before asking doctor about watchers, store and
# firewall state. CSM_UPGRADE_HEALTH_SETTLE accepts 1-3600 seconds (default 20).
verify_upgrade_health() {
    local settle="${CSM_UPGRADE_HEALTH_SETTLE:-20}"
    # An integer comparison evaluates invalid input as an arithmetic
    # expression, and a failed one only ends the loop without failing the
    # gate, even under errexit. Bound it before comparing.
    if [[ ! "$settle" =~ ^[1-9][0-9]{0,3}$ ]] || [[ "$settle" -gt 3600 ]]; then
        echo "Health check failed: CSM_UPGRADE_HEALTH_SETTLE must be an integer from 1 to 3600" >&2
        return 1
    fi
    local i=0
    while [[ "$i" -lt "$settle" ]]; do
        if ! sleep 1; then
            echo "Health check failed: could not wait for the daemon to settle" >&2
            return 1
        fi
        i=$((i + 1))
        if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
            echo "Health check failed: ${SERVICE_NAME} is not running ${i}s after start" >&2
            return 1
        fi
    done

    # Report the diagnosis rather than swallowing it: an operator reading a
    # rollback needs to know which check failed.
    local doctor_output=""
    if ! doctor_output=$("${BINARY_PATH}" doctor 2>&1); then
        echo "Health check failed: csm doctor reported a problem after upgrade" >&2
        printf '%s\n' "$doctor_output" >&2
        return 1
    fi
    if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
        echo "Health check failed: ${SERVICE_NAME} is not running after doctor" >&2
        return 1
    fi
    echo "Health check passed (service running, doctor clean)"
}

do_install() {
    if [[ "$(id -u)" != 0 ]]; then die "Must be run as root"; fi

    if [[ -e "$BINARY_PATH" ]] || [[ -L "$BINARY_PATH" ]]; then die "CSM is already installed. Run: $0 upgrade"; fi

    echo "=== Continuous Security Monitor - Install ==="
    echo ""

    local release_tag
    release_tag=$(resolve_release_tag)

    local tmpdir
    mkdir -p "$INSTALL_DIR"
    tmpdir=$(mktemp -d -p "$INSTALL_DIR")
    trap "rm -rf \"${tmpdir}\"" EXIT
    download_package "$release_tag" "$tmpdir"

    local assets_stage asset_backup
    assets_stage=$(download_and_stage_assets "$release_tag" "$tmpdir")
    asset_backup="${tmpdir}/asset-backup"

    mkdir -p "$INSTALL_DIR"
    if ! cp "${tmpdir}/${ARTIFACT_NAME}" "$BINARY_PATH"; then
        rm -f "$BINARY_PATH" 2>/dev/null || true
        die "Binary installation failed"
    fi
    if ! chmod 0711 "$BINARY_PATH" || ! chmod go+x "$INSTALL_DIR"; then
        rm -f "$BINARY_PATH" 2>/dev/null || true
        die "Could not secure installed binary"
    fi
    if ! activate_assets "$assets_stage" "$asset_backup"; then
        rollback_assets "$assets_stage" "$asset_backup" || true
        rm -f "$BINARY_PATH"
        die "Asset installation failed"
    fi

    if ! "$BINARY_PATH" install; then
        rollback_assets "$assets_stage" "$asset_backup" || true
        rm -f "$BINARY_PATH"
        die "Installation failed"
    fi
    cleanup_upgrade_backup "$tmpdir"

    echo ""
    echo "=== Next steps ==="
    echo "  1. Edit config:    vi /etc/csm/csm.yaml"
    echo "  2. Start daemon:   systemctl enable --now csm.service"
    echo "  3. Set baseline:   ${BINARY_PATH} baseline"
    echo "  4. Test:           ${BINARY_PATH} check"
}

# Extract the numeric version triple from a tag or the binary's version output.
version_key() {
    local text="$1"
    if [[ "$text" != *$'\n'* && "$text" =~ ^(csm[[:blank:]]+)?v?([0-9]+\.[0-9]+\.[0-9]+)($|[[:blank:]+-]) ]]; then
        printf '%s\n' "${BASH_REMATCH[2]}"
    fi
}

# refuse_downgrade stops an upgrade that would install an older release than
# the one running unless CSM_ALLOW_DOWNGRADE=1: a stale pinned tag or a
# rolled-back release page must not silently undo newer fixes. Unknown
# versions cannot be compared and never block.
refuse_downgrade() {
    local current_key target_key
    current_key=$(version_key "$1")
    target_key=$(version_key "$2")
    if [[ -z "$current_key" || -z "$target_key" || "$current_key" = "$target_key" ]]; then
        target_is_older=1 # not known, so the caller checks
        return 0
    fi
    # Stable version sort compares digit runs without rounding or fixed-width padding.
    if printf '%s\n' "$current_key" "$target_key" | LC_ALL=C sort -sVC; then
        return 0
    elif [[ $? != 1 ]]; then
        die "could not compare release versions"
    fi
    if [[ "${CSM_ALLOW_DOWNGRADE:-0}" = "1" ]]; then
        echo "WARNING: downgrade from ${1} to ${2} allowed by CSM_ALLOW_DOWNGRADE=1" >&2
        target_is_older=1
        return 0
    fi
    die "refusing downgrade from ${1} to ${2}; set CSM_ALLOW_DOWNGRADE=1 to install an older release"
}

do_upgrade() {
    if [[ "$(id -u)" != 0 ]]; then die "Must be run as root"; fi
    if [[ ! -f "$BINARY_PATH" ]]; then die "CSM not installed. Run: $0 install"; fi

    echo "=== Continuous Security Monitor - Upgrade ==="
    echo ""

    local old_version
    old_version=$("$BINARY_PATH" version 2>/dev/null) || old_version=unknown
    echo "Current: ${old_version}"

    local release_tag
    release_tag=$(resolve_release_tag)

    local tmpdir
    mkdir -p "$INSTALL_DIR"
    tmpdir=$(mktemp -d -p "$INSTALL_DIR")
    trap "rm -rf \"${tmpdir}\"" EXIT
    download_package "$release_tag" "$tmpdir"

    local new_version
    new_version=$("${tmpdir}/${ARTIFACT_NAME}" version) || die "could not read the downloaded version"

    if [[ "$old_version" = "$new_version" ]]; then
        rm -rf "$tmpdir"
        echo "Already running the latest version."
        start_services
        return
    fi
    local target_is_older=0
    refuse_downgrade "$old_version" "$new_version"

    local assets_stage asset_backup binary_backup
    assets_stage=$(download_and_stage_assets "$release_tag" "$tmpdir")
    asset_backup="${tmpdir}/asset-backup"
    binary_backup="${tmpdir}/${ARTIFACT_NAME}.previous"

    if ! cp -p "$BINARY_PATH" "$binary_backup"; then
        die "Could not back up current binary"
    fi
    if ! stop_services; then
        start_services || true
        die "could not stop ${SERVICE_NAME}. Nothing was replaced"
    fi
    if [[ "$target_is_older" = "1" ]] && ! prepare_older_version "${tmpdir}/${ARTIFACT_NAME}" "$BINARY_PATH"; then
        start_services || true
        die "${new_version} could lose saved firewall blocks and allows; nothing was changed"
    fi

    local binary_was_immutable=0
    case "$(lsattr "$BINARY_PATH" 2>/dev/null | awk '{print $1}')" in
        *i*) binary_was_immutable=1 ;;
    esac
    chattr -i "$BINARY_PATH" 2>/dev/null || true
    if ! cp "${tmpdir}/${ARTIFACT_NAME}" "$BINARY_PATH"; then
        rollback_upgrade "Binary installation failed"
    fi
    if ! chmod 0711 "$BINARY_PATH" || ! chmod go+x "$INSTALL_DIR"; then
        rollback_upgrade "Could not secure installed binary"
    fi
    if ! activate_assets "$assets_stage" "$asset_backup"; then
        rollback_upgrade "Asset activation failed"
    fi

    if ! "$BINARY_PATH" rehash 2>&1; then
        rollback_upgrade "Rehash failed"
    fi

    if ! start_services; then
        rollback_upgrade "Daemon failed to start"
    fi

    if ! verify_upgrade_health; then
        rollback_upgrade "Upgraded daemon is not healthy"
    fi
    # After the health check, never before: the Shield update can add
    # config keys, and a rollback restores a binary that refuses keys it
    # does not know.
    if [[ -f "${INSTALL_DIR}/php_shield.php" ]]; then
        echo "Updating PHP Shield..."
        if ! "$BINARY_PATH" install --php-shield-only; then
            echo "WARNING: PHP Shield update failed; runtime protection events may be unavailable" >&2
        fi
    fi

    cleanup_upgrade_backup "$tmpdir"

    echo ""
    echo "Upgrade complete: ${old_version} -> ${new_version}"
}

do_check() {
    if [[ ! -f "$BINARY_PATH" ]]; then echo "CSM not installed."; exit 1; fi

    local current
    current=$("$BINARY_PATH" version 2>/dev/null || echo "unknown")
    echo "Installed: ${current}"

    local tmpdir
    mkdir -p "$INSTALL_DIR"
    tmpdir=$(mktemp -d -p "$INSTALL_DIR")
    trap "rm -rf \"${tmpdir}\"" EXIT

    local http_code
    http_code=$(pkg_download "$(get_download_url "${ARTIFACT_NAME}.sha256" "latest")" "${tmpdir}/latest.sha256")

    if [[ "$http_code" = "200" ]]; then
        local remote_hash local_hash
        remote_hash=$(awk '{print $1}' "${tmpdir}/latest.sha256")
        local_hash=$(sha256sum "$BINARY_PATH" | awk '{print $1}')
        if [[ "$remote_hash" = "$local_hash" ]]; then
            echo "Up to date."
        else
            echo "Update available. Run: $0 upgrade"
        fi
    else
        echo "Could not fetch latest checksum (HTTP ${http_code})."
    fi
}

# --- Main ---

case "${1:-}" in
    install)  do_install ;;
    upgrade)  do_upgrade ;;
    check)    do_check ;;
    *)
        echo "Continuous Security Monitor - Deploy"
        echo ""
        echo "Usage:"
        echo "  $0 install     Install latest"
        echo "  $0 upgrade     Upgrade to latest"
        echo "  $0 check       Check if update available"
        exit 1
        ;;
esac
