# Installation

Install CSM from the signed APT or DNF repository. That is the recommended method, and it delivers updates through the package manager. Three other methods are described below for hosts that need them. After any install, set the configuration, start the daemon and run a baseline scan; see [Post-install (all methods)](#post-install-all-methods).

| Method | When to use it |
|--------|----------------|
| [APT repository](#apt-repository-debian--ubuntu-recommended) | Debian and Ubuntu. Recommended. |
| [DNF repository](#dnf-repository-almalinux--rocky--rhel--cloudlinux--cpanel-recommended) | AlmaLinux, Rocky, RHEL and CloudLinux, including cPanel on those systems. Recommended. |
| [Fedora DNF repository](#fedora-server) | Fedora Server with DNF5 (experimental). |
| [Online standalone installer](#online-standalone-installer) | The host has Internet access but cannot use the APT or DNF repository. |
| [Manual package download](#manual-rpm--deb-download) | You need a specific version, or want to install without adding the repository. |
| [deploy.sh](#manual-deploysh) | A manual install with the deploy script. |

## Supported Platforms

| Platform | Web server | Package | Notes |
|----------|-----------|---------|-------|
| AlmaLinux / Rocky / RHEL / CloudLinux / CentOS Stream 8+ | Apache (`httpd`), Nginx, LiteSpeed, or none | .rpm | Host, web, and mail checks for the detected stack, with `rpm -V` package integrity. |
| Fedora Server (experimental) | Apache (`httpd`), Nginx or none | .rpm | DNF5, RPM integrity and the distribution's own support date. |
| Ubuntu 20.04+ / Debian 11+ | Apache (`apache2`), Nginx, LiteSpeed, or none | .deb | Same, with `debsums`/`dpkg --verify` in place of `rpm -V`. |
| cPanel/WHM on CloudLinux / AlmaLinux / Rocky / Ubuntu | Apache (EA4) or LiteSpeed, with or without ea-nginx | .rpm or .deb | Adds cPanel account, WordPress, Exim, and WHM plugin coverage. |

Postfix hosts with Dovecot also get mail login detection and optional [rspamd spam filtering](antispam.md#postfix-hosts).

On hosts without a panel, scheduled YARA sweeps, web-root performance checks and real-time monitoring cover sites CSM finds in the Apache and Nginx settings. CSM reads the settings of running and failed services and skips stopped ones. Restart CSM after adding or moving a site so the file monitor picks it up. Set `account_roots` to add other content directories or to use the WP-Cron fix. Read [Before you list a site](custom-account-roots.md#before-you-list-a-site) first. Other account and CMS scans still depend on account layouts. See [deep check platform support](detection-deep.md#platform-support).

The daemon auto-detects the OS, the control panel (cPanel/Plesk/DirectAdmin/none) and the web server (Apache/Nginx/LiteSpeed) at startup. See [Verifying platform auto-detection](#verifying-platform-auto-detection).

### Container restarts

A container can restart while the host keeps the same boot ID. The uptime inside the container may start over.

- The [firewall clock](firewall.md#the-firewall-clock) counts time while the container is down if the boot ID and the boot clock offset stay the same. A change to either starts a new checkpoint. You do not need to [reset the saved clock](cli.md#resetting-the-saved-clock) just because the container restarted.
- The [priority PHP scan](detection-deep.md#file-index-and-php-content-scans) uses elapsed time on the host to catch files changed while the clock was behind, even if it caught up before the next scan.
- When CSM can read the start time of PID 1, it can tell [PAM login events](operator-pam-install.md#what-csm-does-with-login-events) from successive containers apart even if a clock correction repeats a timestamp.
- On older systemd versions the service and your shell can see different boot IDs. If `csm doctor` cannot confirm that pure-ftpd read the current settings, it recommends a restart. See [When FTP failures only alert](detection-realtime.md#when-ftp-failures-only-alert).

<a id="apt-repository-debian--ubuntu--recommended"></a>
<a id="apt-repository-debian--ubuntu----recommended"></a>

## APT repository (Debian / Ubuntu), recommended

The package repository at `mirrors.pidginhost.com/csm/` is the preferred install method for Debian and Ubuntu. Updates are available through `apt upgrade`, and APT verifies the repository's signed metadata before installing packages.

```bash
# 1. Install the signing key
curl -fsSL https://mirrors.pidginhost.com/csm/csm-signing.gpg | \
  sudo gpg --dearmor -o /etc/apt/keyrings/csm.gpg

# 2. Add the repository
echo "deb [signed-by=/etc/apt/keyrings/csm.gpg] https://mirrors.pidginhost.com/csm/deb stable main" | \
  sudo tee /etc/apt/sources.list.d/csm.list

# 3. Install
sudo apt update
sudo apt install csm
```

This works on Ubuntu 20.04+, Debian 11+, and compatible derivatives. The single `stable` suite serves every supported release.

Production binaries dynamically link glibc with a build floor of 2.28, which is available on all supported distributions. YARA-X itself is linked into the executable.

To upgrade later: `sudo apt update && sudo apt upgrade csm`.

<a id="dnf-repository-almalinux--rocky--rhel--cloudlinux--cpanel--recommended"></a>
<a id="dnf-repository-almalinux--rocky--rhel--cloudlinux--cpanel----recommended"></a>

## DNF repository (AlmaLinux / Rocky / RHEL / CloudLinux / cPanel), recommended

```bash
# 1. Import the signing key into the RPM keyring
sudo rpm --import https://mirrors.pidginhost.com/csm/csm-signing.gpg

# 2. Add the repository
sudo tee /etc/yum.repos.d/csm.repo >/dev/null <<'EOF'
[csm]
name=CSM - Continuous Security Monitor
baseurl=https://mirrors.pidginhost.com/csm/rpm/el$releasever/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://mirrors.pidginhost.com/csm/csm-signing.gpg
EOF

# 3. Install (check the fingerprint below before accepting the key)
sudo dnf install csm
```

The `$releasever` variable auto-selects the matching EL major (8, 9, or 10). Both `x86_64` and `aarch64` are published. This works on AlmaLinux 8+, Rocky 8+, RHEL 8+, CloudLinux 8+, and cPanel hosts on those distributions.

To upgrade later: `sudo dnf upgrade csm`.

### The key prompt on first install

The first transaction against a new repository still prompts for the key, even after a successful `rpm --import`. The reason is that dnf uses two keyrings:

- `rpm --import` populates the RPM keyring, which covers `gpgcheck`, the signature on the package.
- It does not populate the separate keyring dnf keeps for `repo_gpgcheck`, the signature on the repository metadata.

The prompt looks like this:

```
Importing GPG key 0x81CD59B1:
 Userid     : "CSM Package Signing (CSM Repository Metadata Signing Key) <security@pidginhost.com>"
 Fingerprint: 3A70 4D78 3CF2 6055 B2AA 8F49 4E0F 27F5 81CD 59B1
Is this ok [y/N]:
```

Without `-y`, an unanswered key prompt defaults to no. A rejected key can produce an error such as:

```
Error: Failed to download metadata for repo 'csm':
repomd.xml GPG signature verification error: Bad GPG signature
```

The error alone does not distinguish an untrusted key from damaged or incorrectly signed metadata. Check the fingerprint against the value above, then verify the metadata signature:

```bash
base=https://mirrors.pidginhost.com/csm/rpm/el9/x86_64/repodata
curl -fsSLO $base/repomd.xml
curl -fsSLO $base/repomd.xml.asc
curl -fsSL https://mirrors.pidginhost.com/csm/csm-signing.gpg | gpg --import
gpg --verify repomd.xml.asc repomd.xml
# gpg: Good signature from "CSM Package Signing ... <security@pidginhost.com>"
```

### Unattended installs

For unattended installs, approve the repository key in provisioning first, then use `sudo dnf -y install csm`. DNF's [`assumeyes` option](https://dnf.readthedocs.io/en/stable/conf_ref.html#main-options) accepts key-import prompts as well as package prompts.

Keep both signature checks enabled. `-y` is not a substitute for verifying the expected key.

## Fedora Server

Use this repository on conventional Fedora Server installations with systemd and DNF5.
It serves the same signed RPM for each Fedora release on x86_64 and aarch64.
Fedora release numbers do not select an Enterprise Linux repository.

```bash
sudo rpm --import https://mirrors.pidginhost.com/csm/csm-signing.gpg
sudo tee /etc/yum.repos.d/csm.repo >/dev/null <<'EOF'
[csm]
name=CSM - Continuous Security Monitor
baseurl=https://mirrors.pidginhost.com/csm/rpm/fedora/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://mirrors.pidginhost.com/csm/csm-signing.gpg
EOF
sudo dnf install csm
```

Check the [key fingerprint](#the-key-prompt-on-first-install), then follow the
[post-install steps](#post-install-all-methods). Keep SELinux and firewalld
enabled. On a new deployment, verify login monitoring and review firewall
policy before enabling automatic responses. Upgrade with `sudo dnf upgrade csm`.

Fedora support is experimental. The package test runs with systemd offline.
It does not verify a running daemon, SELinux policy, firewall interaction or
kernel monitoring. Atomic and image-based Fedora variants are outside this test.

### Other derivatives

CSM recognizes Oracle Linux and Amazon Linux 2023. On other derivatives,
`ID_LIKE` in `os-release` can select an Apache and log layout. Package checks
also look for RPM or dpkg, and update checks need DNF or APT. CSM keeps the
distribution's own ID and uses its `SUPPORT_END` date when it has no built-in
lifecycle policy. This works even without a numeric `VERSION_ID`. Without a
usable date the audit shows "Not checked".

This detection is best effort. Use a [verified local package](#manual-rpm--deb-download)
on compatible systemd hosts with glibc 2.28 or newer. Check the detected paths
and package coverage before relying on them.

## Online standalone installer

Use the standalone installer when the host has Internet access but cannot use the APT or DNF repository. The installer does this:

1. It downloads the binary and supporting assets from the latest GitHub release.
2. It verifies their checksums.
3. It requires successful Ed25519 signature verification.
4. It installs outside the package manager.

```bash
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  curl -fsSL -o "$work/csm-install.sh" https://raw.githubusercontent.com/pidginhost/csm/main/scripts/install.sh
  sha256sum "$work/csm-install.sh"
  less "$work/csm-install.sh"
  read -rp 'Run this script? [y/N] ' answer
  [ "$answer" = y ]
  sudo bash "$work/csm-install.sh"
)
```

This block downloads the script to a new directory that only you and root can use. It prints the checksum, shows you the script and asks before it runs that same file. A failed download or any answer other than `y` stops it.

The installer auto-detects the hostname and alert email, generates a Web UI token, and prompts before applying. For non-interactive mode, review the script first and set `reviewed_sha256` to the checksum printed then:

```bash
(
  set -eu
  reviewed_sha256=REVIEWED_SHA256
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  curl -fsSL -o "$work/csm-install.sh" https://raw.githubusercontent.com/pidginhost/csm/main/scripts/install.sh
  echo "$reviewed_sha256  $work/csm-install.sh" | sha256sum -c -
  sudo bash "$work/csm-install.sh" --email admin@example.com --non-interactive
)
```

If the published script changes, the checksum no longer matches and nothing runs. Review the new script and update the checksum.

This is not an offline or air-gapped installation path. Mirror the signed packages and repository metadata for disconnected environments.

### How the standalone installer verifies the release

Standalone verification uses one of these, in this order:

1. OpenSSL 3.0 or newer.
2. An already installed CSM build providing `csm verify-release`.
3. `python3-cryptography`.

EL8 and CloudLinux 8 have the last of these, so the standalone path works there even though their OpenSSL 1.1.1 cannot verify Ed25519.

A missing key, a missing current-release signature, an absent verifier, or a failed verification stops the install before executing the binary. See [Release signing](release-signing.md) for the narrowly scoped historical-release exception.

## Manual `.rpm` / `.deb` download

Use this method if you need a specific version or want to install without adding the repository. Verify the package's detached signature before invoking the package manager.

Save the trusted public key from [Release signing](release-signing.md#public-key) as `csm-signing.pub`. These commands require OpenSSL 3.0 or newer. Older hosts should use the signed repository above. Installing a local package does not by itself establish the repository signature chain.

```bash
# RHEL family
curl -LO https://github.com/pidginhost/csm/releases/download/vVERSION/csm-VERSION-1.x86_64.rpm
curl -LO https://github.com/pidginhost/csm/releases/download/vVERSION/csm-VERSION-1.x86_64.rpm.sig
openssl pkeyutl -verify -pubin -inkey csm-signing.pub -rawin \
  -sigfile csm-VERSION-1.x86_64.rpm.sig -in csm-VERSION-1.x86_64.rpm && \
  sudo dnf install -y ./csm-VERSION-1.x86_64.rpm

# Debian/Ubuntu
curl -LO https://github.com/pidginhost/csm/releases/download/vVERSION/csm_VERSION_amd64.deb
curl -LO https://github.com/pidginhost/csm/releases/download/vVERSION/csm_VERSION_amd64.deb.sig
openssl pkeyutl -verify -pubin -inkey csm-signing.pub -rawin \
  -sigfile csm_VERSION_amd64.deb.sig -in csm_VERSION_amd64.deb && \
  sudo apt install -y ./csm_VERSION_amd64.deb
```

Replace `VERSION` with a published version. The package mirror also holds the last five releases, but not the `.sig` files. Its RPMs carry an added repository signature, so the detached signature does not match them.

## Manual (deploy.sh)

Run these commands in a root shell. The first block keeps the script in a directory only root can use, and runs it only after a complete download and your review:

```bash
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  curl -fsSL -o "$work/csm-deploy.sh" https://raw.githubusercontent.com/pidginhost/csm/main/scripts/deploy.sh
  sha256sum "$work/csm-deploy.sh"
  less "$work/csm-deploy.sh"
  read -rp 'Run this script? [y/N] ' answer
  [ "$answer" = y ]
  bash "$work/csm-deploy.sh" install
)
```

After the install succeeds:

```bash
vi /etc/csm/csm.yaml   # set hostname, alert email, infra IPs
csm validate
systemctl enable --now csm.service
csm baseline
```

## Post-install (all methods)

Set infrastructure IPs and confirm the alert address before starting the daemon, whichever method you used.

```bash
sudo vi /etc/csm/csm.yaml              # Set hostname, alert email, infra IPs
sudo csm validate                      # Check config syntax (--deep adds connectivity probes; validates merged conf.d too)
sudo systemctl enable --now csm.service
sudo csm baseline                      # Record current state as known-good via the daemon (must be running)
```

Then open the Web UI at `https://<server>:9443/login`. The baseline is detailed under [Baseline Scan](#baseline-scan).

RPM/DEB packages are the maintained installation path. They include package-manager ownership, integration profiles, UI assets, rules, and the prebuilt PAM module. The standalone installer supplies the runtime assets but does not register them with a package manager.

## Baseline Scan

The `csm baseline` command scans the entire server and records the current state for change tracking. It is required on first install so CSM knows what is normal for your server.

Start `csm.service` before running `csm baseline`. The daemon must be running because the baseline is coordinated through the control socket.

If the store contains history, the command stops and tells you to rerun it with `--confirm`. Use `csm baseline --confirm` only if you intend to replace the baseline.

The baseline accepts the server as it is, so review the open findings before you run it. Later changes are reported as usual. See [Baseline](cli.md#baseline).

### What it does

- It scans all cPanel accounts for malware, permissions, and configuration issues.
- It records file hashes, email forwarder hashes, and plugin versions.
- It writes baseline findings to `state.json` under the state directory. It records integrity hashes in the main config.

Findings that should never be silently trusted, such as non-standard MySQL superusers or WHM root API tokens, can still be reported on this first scan.

### How long it takes

The time depends on server size. A server with 100+ cPanel accounts and thousands of WordPress sites can take 5-10 minutes.

### When to re-run

Run the baseline again:

- after a fresh install,
- after restoring from backup if you intend to replace the restored baseline,
- after an intentional state reset approved by the operator.

You do not need to re-run it for normal deploys or upgrades. The daemon handles incremental state.

## Verifying platform auto-detection

The daemon logs the detected platform at startup. Check it with `journalctl -u csm.service | grep platform:` after starting the daemon. The line looks like this:

```
[2026-04-10 08:13:37] platform: os=ubuntu/24.04 panel=none webserver=nginx
```

After `systemctl start csm.service`, the first line after "CSM daemon starting" reports what CSM detected:

```
[2026-04-10 08:13:37] CSM daemon starting
[2026-04-10 08:13:37] platform: os=almalinux/10.0 panel=none webserver=apache
[2026-04-10 08:13:37] Watching: /var/log/secure
[2026-04-10 08:13:37] Watching: /var/log/httpd/error_log
[2026-04-10 08:13:37] Watching: /var/log/httpd/access_log
```

If any field shows `none` or `unknown` when you expect something, the auto-detect missed it. File a bug with the output of `cat /etc/os-release`, `systemctl is-active nginx apache2 httpd`, and `which nginx apache2 httpd`.

## Rollback to an older version

The APT and DNF repositories keep the last five releases. Check that the version you want is available before stopping CSM.

```bash
# Debian/Ubuntu
sudo apt-cache policy csm              # Show available versions

# RHEL family
sudo dnf --showduplicates list csm     # Show available versions
```

Stop CSM. Before replacing a version that uses the firewall database, run the check with the **installed** binary. Versions through 4.26.0 use the older files directly and have no `prepare-downgrade` command.

```bash
sudo systemctl stop csm
sudo csm store prepare-downgrade
```

- On exit 0, read the message. CSM reports that the copy is current, that there is no database or saved state, or that it must use a copy because the database is damaged or missing. In the last case, check the reported time. Later changes may be missing.
- On exit 1, keep the installed version. Correct the reported problem and repeat the check. If it asks you to start CSM for recovery, review the [firewall alert](firewall.md#the-saved-lists-cannot-be-read) and stop CSM again before retrying.

After a successful check, install the older package and start CSM. For example, use the commands for your distribution.

```bash
# Debian/Ubuntu, replacing <version> with the selected package version
sudo apt install 'csm=<version>'

# RHEL family, for the preceding package
sudo dnf downgrade csm
```

Run `sudo systemctl start csm` and check `sudo csm doctor`. A later upgrade picks up the changes the older version saved. After a power loss, skipping the check can lose the latest changes.

The deploy scripts compare the firewall database formats before a downgrade or automatic rollback. Matching formats need no copy check. If the check fails during a requested downgrade, the script keeps the installed version and tries to restart it. During an automatic rollback, a failed check leaves CSM stopped with the kernel rules in place. Follow the recovery command it prints before installing the previous version.

## Optional system dependencies

The daemon runs as one executable plus packaged UI, rule, profile, and PAM assets. Release binaries require glibc 2.28 or newer, and the package depends on systemd. A few host packages enable additional checks:

| Package | Platforms | Enables |
|---------|-----------|---------|
| `auditd` | All | Recent write access to [watched files](detection-realtime.md#who-changed-a-file) by program and login user, and AF_ALG socket detection without BPF |
| `debsums` | Debian/Ubuntu | Cleaner system binary integrity output vs. `dpkg --verify` fallback |
| `logrotate` | All | Rotation of `/var/log/csm/audit.jsonl`, the archived action log and the PHP Shield event log. The daemon's own log is in the journal: `journalctl -u csm.service` |
| `nftables` | All | The `nft` command, which `csm firewall apply-confirmed` and its rollback need. CSM loads its firewall rules without it |
| `wp-cli` | Optional | WordPress core integrity check; its absence is reported when WordPress sites are found or discovery is incomplete |
| ModSecurity | All | WAF enforcement checks (see platform-specific install below) |

WHM reports root API token changes without a file name. CSM lists write access only when audit records from the preceding hour identify one matching file. The alert still appears if the match is missing or ambiguous.

### Installing ModSecurity

CSM detects ModSecurity but does not install it for you. Use the commands for your platform:

```bash
# Ubuntu/Debian + Nginx
sudo apt install libnginx-mod-http-modsecurity modsecurity-crs

# Ubuntu/Debian + Apache
sudo apt install libapache2-mod-security2 modsecurity-crs && sudo a2enmod security2

# AlmaLinux/Rocky/RHEL + Apache (requires EPEL)
sudo dnf install -y epel-release
sudo dnf install -y mod_security
sudo systemctl restart httpd

# AlmaLinux/Rocky/RHEL + Nginx (requires EPEL)
sudo dnf install -y epel-release
sudo dnf install -y nginx-mod-http-modsecurity
sudo systemctl restart nginx
```

After installing ModSecurity, set `SecRuleEngine On` in its configuration; most packages start with `DetectionOnly`. In Nginx, also turn it on for your sites with `modsecurity on`. Then run `csm webserver-integration modsec install` to add the CSM rules at once, and `csm doctor` to check them. See [Where CSM installs its rules](modsecurity.md#where-csm-installs-its-rules).

## Filesystem layout

The package uses FHS paths for config, state, drop-ins, and shipped profiles. Upgrades keep `/opt/csm/csm.yaml` as a compatibility link for older scripts.

| Concern | Current path |
|---|---|
| Main config | `/etc/csm/csm.yaml` |
| Legacy config link | `/opt/csm/csm.yaml` |
| Drop-in fragments | `/etc/csm/conf.d/*.yaml` |
| State directory | `/var/lib/csm/state/` |
| Shipped profiles | `/usr/lib/csm/profiles/` |
| Shipped config template | `/usr/lib/csm/csm.yaml.default` |
| Audit log | `/var/log/csm/audit.jsonl` |
| Binary | `/opt/csm/csm` |
| Quarantine | `/opt/csm/quarantine/` |
| YARA / signature rules | `/opt/csm/rules/` |

### Removing the package

Removing the RPM or Debian package stops CSM and takes out the forward guard and antispam integration before the executable is deleted. It restores the mail files CSM replaced, like [`csm uninstall`](cli.md#uninstall). Upgrades leave the mail integrations alone.

If a mail change fails, the package stays installed and the package manager shows the reason. It tries to restart a previously running service and leaves a stopped service alone. It then reports the service state or says when it cannot check it.

1. Check `systemctl status csm` and fix the reported problem. Earlier mail changes may already have taken effect.
2. Retry removal. If you keep CSM and it is stopped, run `systemctl start csm` to apply the configured integrations again.

If `/opt/csm/csm` is missing or cannot run while a mail integration is still applied, reinstall the package first, then remove it.

On Debian and Ubuntu:

- Finish an interrupted upgrade with `dpkg --configure csm` before you remove the package. `dpkg` skips the mail step for a version it has not configured, and the removal then prints a warning.
- Removing the package keeps the main config.
- Installing the package again after a removal reads that config and puts the WHM plugin and the other integrations back. The removal disabled the service, so run `systemctl enable --now csm.service` afterwards.
- Purging the package removes the main config and its package-created compatibility link.
- If the main config is a symlink, purge leaves its target in place.

## Details

The sections below are reference material on directory permissions and on upgrades from the legacy layout.

### Directory permissions

| Path | Mode | Reason |
|---|---|---|
| `/etc/csm` | 0750 | The package creates it. The daemon itself cannot write it; see [Service configuration writes](service-confinement.md). |
| `/var/lib/csm` | 0711 | Searchable but not listable, so Exim can reach the email forward guard files below it. |
| `/var/lib/csm/state/` | 0700 | Stays private. |

The systemd unit declares `StateDirectory=csm`, so systemd manages the shared parent at `/var/lib/csm`. The private state directory is below it.

The binary installer and package scripts also keep the shared state root searchable. This includes systemd 239, which does not reset an existing state directory's mode.

### The forward guard and the state root

- Applying the forward guard repairs legacy parent permissions without making private directories listable. It rejects symlinks in those parents.
- Install and `csm rehash` likewise refuse a symlinked `/var/lib/csm`. Relocate state with `state_path` instead.
- Lookup refreshes maintain search access to the lookup directory inside the daemon sandbox. Full guard application runs outside it.

### Migration from the legacy layout

- On upgrade, the package copies a real legacy main config into `/etc/csm/csm.yaml` when needed and points `/opt/csm/csm.yaml` at it.
- On first start, the daemon copies a non-empty legacy `/opt/csm/state/` into `/var/lib/csm/state/`, only when the new directory is empty. It then continues using the FHS state path.

See [Upgrading - FHS migration](upgrading.md#fhs-migration-state-config-drop-ins-and-profiles) for the manual-binary-swap case.

### Refreshing the service unit

When install or `csm rehash` refreshes the service unit, it creates any missing directory the unit requires before replacing the unit.

- Existing modes are preserved, except for the shared state root's required search bits.
- Optional paths and systemd-managed directories are left alone unless needed as parents of a required path.
- If a required directory cannot be created, the refresh fails and the previous unit stays in place.
