# CLI Commands

Packages and the standalone installer expose `/usr/sbin/csm`, which points to `/opt/csm/csm`. Commands that talk to the control socket need the daemon to be running. Direct-store maintenance commands say explicitly when the daemon must be stopped.

## Global flags

| Flag | Description |
|---------|-------------|
| `--config <path>` | Override the main config path. Default: `/etc/csm/csm.yaml`, with fallback to `/opt/csm/csm.yaml` on legacy installs. |
| `--config-dir <path>` | Override the conf.d directory. Default: `/etc/csm/conf.d`. Wins over `CSM_CONFIG_DIR` when both are set. |

A conf.d directory override, from `--config-dir` or `CSM_CONFIG_DIR`, must be absolute, trusted, and not group- or world-writable. Loaded fragments must meet the same write-safety check.

`csm rehash` and `csm capabilities` reject missing option values before recording hashes or printing output. `csm capabilities` accepts but does not read config paths.

## Daemon

| Command | Description |
|---------|-------------|
| `csm daemon` | Run as persistent daemon (fanotify + inotify + PAM + periodic checks). |

### Systemd notifications

- The daemon signals systemd `READY=1` after watchers attach, and pings `WATCHDOG=1` on the configured interval.
- It reads the systemd notification variables once at startup and removes them from the environment, so no command the daemon runs inherits them.
- Notification writes time out if systemd stops reading its socket, so they cannot block the daemon indefinitely.

### ModSecurity rule actions

The daemon checks ModSecurity rule actions every five minutes using file contents, including linked rule files.

- Unchanged rule trees skip parsing.
- If a check finds no rules, or cannot read every rule file, the daemon tries again at the next check.
- If the rule directories it selected stop yielding rules, the daemon detects the web server platform again.
- A temporarily empty tree keeps the last loaded actions until a replacement is available.

## Checks

| Command | Description |
|---------|-------------|
| `csm run` | Run all checks on demand via the daemon and send alerts |
| `csm run-critical` | Run critical checks on demand via the daemon and send alerts. Scheduled runs start every 10 minutes. |
| `csm run-deep` | Run deep checks on demand via the daemon and send alerts. The default interval between scheduled runs is 60 minutes. |
| `csm check` | Run all checks via the daemon, print findings to stdout, no alerts / auto-response |
| `csm check-critical` | Test critical checks only (dry-run via daemon) |
| `csm check-deep` | Test deep checks only (dry-run via daemon) |
| `csm scan <user> [--alert]` | Scan a single account (capped quick scan). `--alert` sends alerts for the findings and exits with status 1 when any alert channel fails. Findings alone, or an alert held back by the hourly limit, do not change the exit status. |
| `csm scan <user> --full [--wait] [--json] [--respect-ignores] [--quarantine]` | Uncapped deep scan of one account, routed through the daemon. Report-only by default. See [Full scans](#full-scans). |
| `csm scan --all --full [--wait] [--json] [--respect-ignores]` | Server-wide uncapped full scan across every account. Quarantine per account after review (`--quarantine` is rejected with `--all`). |
| `csm scan --status [id] [--json]` | List full-scan jobs, or show one job by id. |
| `csm scan --report <id> [--json]` | Print the stored report for a completed full-scan job. Exits with status 3 when that scan did not cover everything. |
| `csm scan --cancel <id> [--json]` | Cancel a running full-scan job. |

### Manual checks and later alerts

A change that `csm check`, `csm check-critical` or `csm check-deep` shows stays new for the scheduled scan, which sends the alert. This covers kernel modules, SSH keys, SSH logins, API tokens, DNS zones, certificates, MySQL superusers, CMS administrators, AF_ALG events, mail forwarders, mail filters and external scripts in WordPress options. Account scans and full scan jobs, from the command line or the web interface, also leave new CMS administrators and external scripts to the scheduled scan. After `csm scan --alert` the scheduled scan can send the alert again. On a new host the first manual check can still record the starting state.

If shutdown interrupts a scan before it can report host changes or SSH logins, the next scan checks them again.

Some deep checks run at an interval, such as the exposed file probe, the performance checks and the mail password audit. A manual check runs them only when they are due, and does not delay the scheduled run. The exposed file probe, the update check and the performance checks also wait out the interval after a manual run before they run by hand again.

### How a scan finds the account home

An account whose home is on an additional home partition is found through the cPanel account list and its passwd home.

Passwd home fallback accepts an account-named directory directly under a sibling home volume, such as `/home2`. It rejects symlinked volumes and homes. Arbitrary passwd locations outside this boundary are not used for account scans.

Server-wide scans and scheduled deep checks follow registered accounts when they move between home partitions. On additional partitions, the default deep scan visits each registered home's `public_html`. An unreadable registry or passwd file makes discovery incomplete. Quarantine and restore on these partitions need a write grant. See [further home partitions](custom-account-roots.md#further-home-partitions).

`csm scan` and `csm check` escape control characters and line breaks in file names and other text from an account, so a file name cannot change what the terminal shows.

### Scans on hosts without a panel

A scan of an account covers its home and the sites it owns in the Apache and Nginx configuration and in `account_roots`. The account needs no home directory. With `--all`, the scan covers every home, every site owner and the sites without an owner. Not every check covers a site outside the home; see [Account scans of found sites](custom-account-roots.md#account-scans-of-found-sites).

If CSM cannot resolve every site, the report shows a discovery warning. That warning does not change the exit status and `--alert` does not send it. Run `csm doctor` for the reasons.

### Full scans

A full scan (`--full`) bypasses the per-account file cap. It also runs the YARA rules over the account's document roots, one file at a time through the YARA worker. The default account scan has no YARA pass.

| Flag | Effect |
|------|--------|
| `--wait` | Polls to completion and prints the report. Exits with status 3 when the scan stopped early, was canceled or failed. |
| `--respect-ignores` | Honors `ignore_paths`. |
| `--quarantine` | Acts on critical file findings the way the scheduled auto-response does. Without it the scan is report-only. |

With `--quarantine`:

- WordPress core, plugin and theme files are cleaned in place, unless cleaning would leave them empty, their release does not ship them, or a plugin [hides an administrator it created](signatures.md#plugins-that-hide-an-administrator).
- A YARA match acts only for [certain shipped rules](signatures.md#yara-matches-that-act-on-a-file). All other YARA matches are left for review.
- Directories, symlinks and lower-severity findings are left for review.

The YARA pass follows these rules:

- Files over `full_scan_max_file_mb` are reported as not scanned.
- Image files are scanned after everything else, so a scan that runs out of time has read the code first.
- It does not follow tenant symlinks.
- It reports unreadable or changed files and directories as coverage gaps.
- It keeps confirmed matches if a later read or worker call times out.

Large worker requests use a private temporary snapshot in the daemon state directory, bounded by `full_scan_max_file_mb`. The snapshot is removed after the request. Failure to create or scan that snapshot is reported as incomplete coverage.

### Exit status 3

Exit status 3 means the scan did not cover everything:

- a check timed out or failed;
- a file was skipped as oversize or unreadable;
- the account was not found, or it has no home and CSM could not resolve every web server site;
- with `--all`, CSM could not read every account home;
- a site directory changed during the scan;
- a check could not read a directory or file in a found site, or did not follow a symbolic link to a directory the PHP check reads;
- not every finding was stored.

On hosts without a panel, a `site_discovery_gap` finding does not change the exit status. It means the account may own further sites that the scan did not cover. Scripts that need to know this must look for the finding in the `--json` report.

## Management

| Command | Description |
|---------|-------------|
| `csm install` | Deploy config, systemd, auditd rules, logrotate, WHM plugin |
| `csm uninstall [--purge]` | Remove the executable and CSM-owned integrations. Config and data are kept unless you add `--purge`. See [Uninstall](#uninstall). |
| `csm baseline` | Full server scan via the daemon, records current state for change tracking. Required on first install. See [Baseline](#baseline). |
| `csm rehash` | Re-record the binary, `csm.yaml` and conf.d hashes without scanning. See [Rehash](#rehash). |
| `csm status` | Show current state, last run, active findings, automation rollout state, and which automatic block paths admission runs or still only previews. Add `--json` for the full health snapshot (watchers, severity counts, store health, blocklist size, capabilities, version, hashes, automation). |
| `csm verify-release <key.pem> <file.sig> <file>` | Verify a release artifact's Ed25519 signature without OpenSSL; the supported verification path on EL8 and CloudLinux 8. |
| `csm systemd-roots` | Print a validated systemd drop-in granting write access to configured account trees and further cPanel home partitions; see [custom account roots](custom-account-roots.md). |
| `csm systemd-roots --found-sites` | Print the grants for [sites found from the web server configuration](custom-account-roots.md#write-grant-for-a-found-site) instead, for a drop-in of their own. Names each site it leaves out. |
| `csm privileges [--json] [--markdown]` | Print every operation that needs privilege beyond reading CSM's own files, with what it writes and the config key that stops it. See [Privileges](#privileges). |
| `csm action show <id>` | Print, as JSON, what CSM recorded for one automatic response or firewall change. Asks the running daemon. See [Action show](#action-show). |
| `csm action undo <id>` | Undo one recorded firewall change, if nothing about its target changed since. See [Undoing a firewall change](firewall.md#undoing-a-firewall-change). |
| `csm actions [--since <when>] [--op <id>] [--limit N] [--json]` | Print what CSM did to this host: quarantines, cleans, process kills and firewall changes, with the digest before and after a file change. Shows the last 50, or with `--since` every one in that window; `--limit` sets another number. Reads the log directly, so it answers after a crash. See [action log](action-log.md). |
| `csm selftest [--json]` | Scan a bundle of samples with known verdicts and report what the installed rules and the built-in PHP analysis catch, including the gaps the bundle records. Reads no account data. See [self-test](self-test.md). |
| `csm doctor` | Sanity check of config, integrity, daemon, watchers and store. Add `--json` for machine-readable output. See [Doctor](#doctor). |
| `csm validate` | Validate config (`--deep` for connectivity probes) |
| `csm config show [--no-redact] [--json]` | Display the redacted config even when callback secrets are set only in the service environment. With `--no-redact`, a missing required callback secret stops the command before it prints the config. Use `--json` for JSON output. |
| `csm config schema` | Print a JSON Schema reflected from the `Config` struct. Use for CI validation of conf.d drop-ins or panel-side editor schemas. |
| `csm config apply-immutability` | Reapply `integrity.immutable` to `/opt/csm/csm`. Package transaction hooks use this after upgrades. See [Apply immutability](#apply-immutability). |
| `csm verify` | Verify binary and config integrity |
| `csm version` | Version and build info |
| `csm capabilities` | Print this build's feature tokens, one per line; `--json` prints a JSON array. See [Capabilities](#capabilities). |
| `csm incidents ...` | List, show, and update correlated security incidents (`list`, `show <id>`, `status <id> <state>`, `bulk-status`). See [Incidents](incidents.md). |
| `csm forensic-snapshot <account> --out <archive.tar.gz>` | Evidence archive for incident handoff (triggers, admins, sessions, file mtimes). |
| `csm support-bundle <path> [--journal-lines N]` | Write a private tar+zstd archive with the recent service log (default 1000 lines), redacted configuration, system versions, integrity results and store diagnostics. See [Support bundles](#support-bundles). |
| `csm webserver-integration <install\|upgrade\|status\|validate\|remove>` | Install, upgrade, or remove the challenge reverse-proxy snippets for the detected web server. |
| `csm pam <install\|uninstall\|status>` | Install or remove the `pam_csm.so` PAM hook (`csm pam --help`). |
| `csm report enroll` | Generate an abuse-reporting node key pair. |
| `csm webui mfa enroll <name> [--replace]` | Enroll an authenticator app for admin token `<name>`. The daemon must be running. See [Two-factor login](webui.md#two-factor-login). |
| `csm webui mfa list` | List enrolled tokens and whether `webui.require_mfa` is on. |
| `csm webui mfa remove <name>` | Remove an enrollment and log out that token's browser sessions. This is the recovery for a lost device. |

For a token name beginning with a dash, place `--` before the name in the enroll or remove command. Put `--replace` before `--` when replacing the authenticator.

### ModSecurity rules

`csm webserver-integration modsec status` reports whether the CSM ModSecurity rules are installed on Apache or Nginx outside cPanel and whether they block. `csm webserver-integration modsec install` installs them at once instead of waiting for the daemon. See [Where CSM installs its rules](modsecurity.md#where-csm-installs-its-rules).

### Uninstall

`csm uninstall` removes the executable and the CSM-owned service, audit, logrotate, webserver and ModSecurity integrations.

Before removing the executable, CSM takes out the forward guard and antispam integration. It restores the newest [mail configuration backups](antispam.md#replaced-files) over files it still owns. It reports copies left for manual recovery. If a mail change fails, the executable stays installed. Earlier changes may already have taken effect.

Uninstall stops CSM first. If it fails before removing the service unit, the error says whether to run `systemctl start csm` or to check the service or executable first.

With `--purge`, CSM first checks for held forwards and backups it cannot restore. It checks again after reverting the mail integrations. If it stops, review the directories it names. Release or delete held messages and move any remaining backups you need before retrying. The shared mail lock and last antispam request stay in place to prevent pending workers from undoing the uninstall.

| Data | Default | With `--purge` |
|------|---------|----------------|
| Config, drop-ins, state, logs, signature rules and quarantine data | Preserved | Removed except for the mail worker records above |
| Operator ModSecurity rules and the ModSecurity user rules file | Never removed | Never removed |

Removing the RPM or Debian package takes out the forward guard and antispam integration the same way. If a mail change fails, the package stays installed. See [Removing the package](installation.md#removing-the-package).

RPM and Debian package removal also keep the ModSecurity user rules file, even when it held only CSM rules. Apache can still load its required include.

Uninstall is intentionally non-destructive unless `--purge` is supplied.

### Baseline

`csm baseline` runs a full server scan through the daemon and records the current state for change tracking. It is required on first install, and the daemon must be running.

- It takes 5-10 min on large servers.
- It accepts what completed checks observe, including privileged MySQL accounts and WHM root tokens. Review the open findings first.
- The next scan reports new changes. Mail audits run again without waiting for their usual interval.
- A skipped or unfinished check keeps its earlier reference. It can then still report a change made before the baseline.
- If the store contains history, add `--confirm` only if you intend to replace the baseline.

### Rehash

`csm rehash` re-records the binary, `csm.yaml` and conf.d hashes without scanning. It also applies `integrity.immutable` to the installed binary.

Run it once after you edit restart-required config, change a drop-in by hand, or replace the binary. A stale hash makes the next restart refuse to start.

`csm rehash --fragment <file>` re-records hashes only when the named conf.d files are the only change. See [conf.d drop-ins](configuration.md#confd-drop-ins) for its exit codes.

Unknown arguments are refused rather than ignored.

### Admission in status

`csm status` lists the automatic blocks admission runs and the ones it previews while legacy blocking handles them. Older daemons may not report range previews. In that case, status marks them as unavailable.

With `auto_response.dry_run` enabled, an active forecast predicts blocks without applying them. If admission reports an interruption, run `csm doctor` for the cause. See [admission owner fields](api.md#owner-the-state-of-the-ledger-owner) for the path names.

### Privileges

`csm privileges` reads nothing from the host, so it answers "what would this do to my server" before installing. See [capability matrix](capability-matrix.md).

### Action show

`csm action show <id>` prints what the admission ledger recorded for one automatic response. The admission ledger is CSM's record of its automatic responses. The output has:

- the candidate with its state, reason and outcome;
- each attempt;
- for a response refused because a block already enforced it, that block.

`<id>` is a candidate ID or the `action_id` of an admission record. See [action log](action-log.md).

For any other firewall change, such as an operator's block or allow, the command prints its record from the firewall journal: the request, its outcome, and the rows it covered before and after. `csm actions` shows the ID at the end of each line.

### Apply immutability

`csm config apply-immutability` reapplies `integrity.immutable` to `/opt/csm/csm`.

| Result | Exit |
|--------|------|
| Unsupported filesystem or missing tooling | A warning and a successful exit. The flag stays unchanged. |
| The container lacks permission to set the flag | A warning and a successful exit. The binary remains unprotected. |
| Permission denied while reading or clearing the flag, or another unexpected error | Failure |

### Capabilities

`csm capabilities` needs no running daemon and no config. An orchestrator can therefore check a token before it writes a key that depends on it.

Tokens for live BPF monitors appear only in the daemon's `GET /api/v1/capabilities`.

### Doctor

`csm doctor` is a sanity check of config, integrity, the daemon, the watchers and the store. It includes service write access for custom account roots and for sites found from the web server configuration. Add `--json` for machine-readable output.

| Check | What it covers |
|-------|----------------|
| Config | Includes the firewall lockout warnings for inbound and outbound policy. |
| Integrity | Reports a binary, `csm.yaml` or conf.d hash mismatch before the next restart refuses to start, with the remedy. |
| Watchers | Includes the YARA-X scanning worker, which fails while it is down or keeps crashing. |

The sections below describe the other lines doctor prints.

#### `firewall copy for older versions`

Doctor warns when an older version could read outdated lists or an outdated firewall clock. This can happen even with firewall management off. Check free space and permissions in the firewall directory. See [The copy for older versions](firewall.md#the-copy-for-older-versions).

#### `web server sites`

On hosts without a panel, doctor reads the configuration of the running Apache and Nginx servers and says how many site directories CSM found. Directories from `account_roots` count too. A pattern that matches nothing does not.

| Status | Meaning |
|--------|---------|
| OK | CSM found at least one site and discovery is complete. |
| WARN | Discovery is complete but found no site, or it is incomplete and some sites may be missing. For example, a path uses a variable, a file cannot be read, a directory is refused, or CSM cannot tell whether a server is running. |

Site discovery never makes doctor fail or changes its exit status. To alert on missing sites, check this line for `discovery incomplete`.

Scans still cover the sites CSM found. To cover a missing site, [add its directory to `account_roots`](custom-account-roots.md#before-you-list-a-site), but only if root alone controls a dedicated directory above it. Discovery stays incomplete while the web server mapping is unresolved.

A `web server site` line follows for each problem, with the file and line when one applies, the reason and the fix. A declared directory that does not exist does not make discovery incomplete. Doctor lists up to 20 problems, those that leave discovery incomplete first, and counts the rest. The daemon log records the number of problems and the first few when the set changes.

The `web server sites: conditional` line names sites declared only in conditional configuration, such as an Apache `<IfModule>` section. CSM cannot confirm that the server uses them. Scans, real-time monitoring and automatic responses are unchanged. Outside `/home`, such a declaration does not authorize manual cleanup or restore: [add the site to `account_roots`](custom-account-roots.md#before-you-list-a-site), but only if root alone controls a dedicated directory above it, and install the [service write grant](custom-account-roots.md#service-write-access). Sites under `/home` need no entry.

The `web server sites: write access` line warns when `csm.service` cannot write to a site that only the web server configuration names, so fixes, quarantine and restore fail there. It never fails. See [Write grant for a found site](custom-account-roots.md#write-grant-for-a-found-site).

Native LiteSpeed configuration is not read, so this check warns while LiteSpeed is the web server. To let scans and real-time monitoring cover its sites, [add each site directory to `account_roots`](custom-account-roots.md#before-you-list-a-site), but only if root alone controls a dedicated directory above it.

See [Sites served by Apache and Nginx](detection-deep.md#sites-served-by-apache-and-nginx) for the directives CSM reads.

#### `php shield: coverage`

With PHP Shield enabled, doctor warns about each place PHP runs without it: an installed PHP version whose configuration does not load the Shield, a PHP-FPM service whose coverage CSM cannot verify, and each `.htaccess` or `.user.ini` whose prepend setting still switches it off. It also warns while the installed Shield is too old to load a security plugin's prelude.

If `open_basedir` or a PHP-FPM `chroot` may keep PHP from opening the Shield, CSM skips that version. Doctor names the files to check. A pool, web server or conditional PHP setting can also override the Shield. Doctor checks Plesk and DirectAdmin PHP even though you set them up by hand. See [PHP versions the Shield covers](#php-versions-the-shield-covers).

Doctor ignores leftover PHP settings only when it can confirm that PHP was removed. It still checks running PHP-FPM services, even when their configuration directories are gone.

Doctor also counts PHP-FPM when every pool sets `auto_prepend_file` to the installed Shield and the workers can read it. A host master must have started after the last configuration change, including changes to the set of included files. A reload keeps the old start time, so restart PHP-FPM after a change. Other PHP handlers that share the same settings still need their own coverage.

When pools are the only evidence of coverage, doctor lists other host PHP-FPM configurations it cannot verify. If they serve sites, check worker access, `open_basedir`, `chroot` and existing prepend settings before enabling the Shield. When doctor detects a PHP installation or Apache's PHP module, it leaves unrelated services such as cPanel's own PHP-FPM out of this check.

Use absolute PHP-FPM include paths. Doctor can follow a pattern such as `/etc/php-fpm.d/*.conf`. It cannot verify a relative include from the configuration filename alone. If a pool name, setting, or include is ambiguous, doctor keeps the warning.

CSM leaves PHP-FPM services with a different root directory from the host's init process out of host checks and restarts. If CSM cannot verify the roots, check the services manually.

Doctor can still count pools in a container that load a matching copy of the Shield. It allows up to 10 seconds after the process starts for the container to finish setup. The allowance ends as soon as the scan finds the running PHP-FPM master.

Only the exact name `auto_prepend_file` counts toward coverage. CSM checks how PHP 7 and PHP 8 read quoted values. If either reading disables the Shield, doctor warns. CSM ignores directives and restore markers that both versions read as quoted text. A heading that starts with `PATH` or `HOST` opens a conditional section, and a later ordinary heading does not end it.

In `php.ini` and `.user.ini`, CSM counts CR, LF and CRLF as line endings. Settings on the same line share its line number. If a setting CSM switches off shares its line with a plugin, both are switched off. Give each setting its own line.

If PHP versions disagree about a prepend override in `.user.ini`, CSM reports a High finding. With automatic cleaning enabled, CSM switches off all overrides in that file, including recognised plugins. It blocks inseparable lines together and leaves independent settings alone. The Shield loads a plugin it switched off only if restoring the site settings would still select that plugin.

Use a literal plugin filename in `.user.ini`. CSM cannot register a plugin from an expression or a variable. Single quotes keep characters such as `&` and `$` literal.

#### `php shield: account overrides`

With PHP Shield and automatic `.htaccess` cleaning on, doctor warns about each home volume where sites can still replace the Shield. It checks installed PHP versions and those still running under PHP-FPM. It also warns when site settings are still locked out after cleaning was turned off. In both cases run `csm enable --php-shield`. See [Locking the setting](detection-deep.md#locking-the-setting).

#### `php shield: Apache module`

Doctor checks the Apache module list, the loaded includes, the protected volumes and the service state. It warns if the lock is missing, outdated, left behind after cleaning or monitoring was disabled, or cannot be verified. This check also runs when the CSM daemon is down. It checks the configuration Apache would load. It cannot verify live workers, individual sites or PHP handlers chosen by a virtual host.

#### PHP Shield on CloudLinux

On CloudLinux with PHP Shield enabled, doctor reports whether the Shield event mount has been applied to the cages.

- It names up to five missing cages and gives per-account remount commands.
- Unresolved accounts appear as `uid:N`. Resolve their account names before remounting.
- For more than five missing cages, it also offers a remount of all cages during a maintenance window.

#### `smtp auth logging`

On Postfix hosts with Dovecot, this line warns when:

- Dovecot does not log rejected logins, which SMTP brute-force detection needs;
- Dovecot logs their passwords;
- its settings cannot be read.

#### `web access log`

Doctor warns when the web access log CSM watches holds no request it can read. Login attacks in such a log are not seen.

#### `haproxy log`

This line appears on hosts where haproxy runs. It warns when CSM cannot see the requests haproxy handles, or sees them without being able to block their senders. Log entries older than the last change to haproxy's configuration are ignored, so after a fix doctor warns until haproxy handles a new request. See [haproxy log source](detection-realtime.md#haproxy-log-source).

#### `alert email relay`

With email alerts on, doctor connects to `alerts.email.smtp` under the TLS rules alert delivery uses, then quits without sending mail. When the relay cannot be reached or fails those rules, doctor names the failed step and suggests a fix. It omits relay reply text and malformed addresses. A relay outage produces a warning and an upgrade can proceed.

#### `scheduled checks complete`

This line warns when three or more scans in a row could not complete a check. It names each check and the number of scans. The earlier findings of such a check stay listed, so a problem that is already fixed can still show.

- Look for a failing disk or mount, a refused permission, or a command that hangs or times out.
- A deep scan that covers a large host in parts is not counted.
- The count starts again when the daemon restarts, and ends at the first scan that completes the check.

#### `sites readable`

This line warns when three or more scans in a row could not read a site or finish checking it. For the phishing and exposed-file checks it names the single file or folder. It shows up to five paths and the checks that tried; `csm status --json` lists all of them under `unread_sites`. An account with more than ten such paths is named by its home directory. Only earlier findings for these paths stay listed; other sites are not affected.

- Look for a document root that is a broken link, a configuration file without a database login, or a database that refuses the login.
- For `phishing`, look for a damaged archive or a file that cannot be read.
- For `exposed_files`, look for a file the web server gives no answer for, an archive CSM cannot read, or a domain without a serving address. A large or slow account that one scan could not finish is named too, and so is an account that several scans in a row had no time for. A document root with more than 4000 files or 4000 folders within the scan depth, or whose folders take over two minutes to list, is named too, because one scan does not cover all of it. Its fixed findings still clear.
- `/etc/userdatadomains` is named when the panel's domain map cannot be read, has a malformed row, or lists no sites while a previously exposed file may still exist. All earlier exposed-file findings then stay listed. A link in the path can prevent CSM from confirming that a file is gone. When the map still lists other sites, findings for removed domains clear as usual.
- When the document root is a broken link, the earlier database and WordPress findings of the whole account stay listed.
- The count starts again when the daemon restarts, and ends at the first scan that reads the path.

#### `correlation attribution`

This line looks at findings in the active set that have no hosting owner.

| Status | Meaning |
|--------|---------|
| WARN | Names the checks whose findings sit in the active set without a hosting owner. |
| OK | Confirms every eligible finding carries one. |

Either way it gives the cumulative count since start.

#### `web client addresses`

This line says what the web server configuration does with client addresses.

| Web server configuration | Status |
|--------------------------|--------|
| Sets no client address rewriting | OK |
| Replaces the logged client address | OK, naming the setting and its file. Web findings then get no automatic response from admission. |
| Cannot be read completely | WARN |

Doctor applies the loaded `web_server:` settings before reading the files. The configuration root selects Apache or nginx, including cPanel LiteSpeed's Apache tree. LiteSpeed XML stays at its standard location.

#### `login sources`

This line names the sources selected for SSH, mail and FTP. A source is one of:

- service journal entries;
- Stalwart's own log;
- untrusted syslog files that only alert (WARN).

Mail selection follows `mail_logs.source`, including journal fallback when an automatic file source is missing. Stalwart uses its own log regardless of that setting.

Missing mail files without a fallback, missing journal units and builds without journal support produce warnings.

Selection does not prove a reader is running. Watcher health reports source availability.

#### Stalwart lines

On Stalwart hosts, doctor prints two kinds of lines:

- The `stalwart API key` line says whether Stalwart accepts CSM's API key from `stalwart.api_key_file`.
- The `stalwart` setup lines check Stalwart's settings, read-only, through that key.

Without a working key, doctor uses an admin login from `STALWART_USER` and `STALWART_PASSWORD` when both are set. Otherwise it does not check the settings.

The key is sent only to an API address on this host whose port belongs to root or Stalwart's service user. For a remote address doctor uses the admin login only.

#### `csm doctor challenge`

`csm doctor challenge` checks challenge public URL, TLS, port gate, webserver snippets, configtest, and the live `/challenge/gate` endpoint.

#### `deploy scripts verify releases`

This check looks for shell scripts with `deploy` in their names in `/opt/csm`, `/root`, `/usr/local/sbin` and `/usr/local/bin`.

| Status | What it lists |
|--------|---------------|
| OK | Copies that match the deploy scripts shipped with this version of CSM. |
| FAIL | CSM scripts with a known legacy signature-skip warning. |
| WARN | Other recognizable CSM copies, including locally edited scripts, and paths doctor could not inspect. |

A failure takes precedence over a warning. Compare nonmatching copies with the release scripts before deploying.

#### Protection queue health

`csm doctor` also lists [protection queue health](api.md#protection-queue-health): waiting and running work, losses and lag.

- A sustained backlog or drop rate fails the named queue check and includes recovery guidance.
- Queues whose work is best effort warn instead of failing, so they never change the exit status.
- While the firewall is disabled, queued automatic blocks pass the check. The check says the blocks are not applied and whether dry run is on.

The same evidence appears in `csm status --json` and the HTTP status response.

#### `backend: <feature>`

Each started live monitor also gets a `backend: <feature>` check naming the backend it runs on, such as `backend: placement`.

A monitor on `none` passes when its `detection.<feature>_backend` is `none`. Otherwise it warns, with a pointer to the startup log. A running monitor that cannot see some of its watch roots also warns and names them.

#### `webui mfa`

With the Web UI enabled, doctor asks the running daemon for its [two-factor login](webui.md#two-factor-login) enrollments. It warns when:

- `webui.require_mfa` is on and no current admin token has a usable enrollment.
- An enrollment is damaged or names a token that is missing or no longer has admin scope.
- `webui.require_mfa` is on and a current unenrolled admin token has no `allowed_ips`. There is one line per token.

It fails when the daemon could not read its MFA state, because admin logins are refused until that is fixed. A daemon that cannot answer the request skips these checks.

### Support bundles

Support bundles use a new filename and mode 0600. Use a directory owned by root or the collecting account, with the same directory protections as `csm store export`.

What goes in:

- The store part needs a running daemon with the `support_bundle.v1` capability. It omits key files and symbolic links.
- CSM checks the decompressed contents for configured credentials and private keys, and verifies the digest of the bytes it includes.

Run the collector with the service's configured secret environment. The running daemon compares its redaction settings with the collector's before releasing diagnostics.

| Case | Result |
|------|--------|
| The redaction settings differ, or a referenced credential is unavailable | The bundle omits the journal and store. |
| The daemon is offline | Journal redaction uses the supplied configuration. |
| A journal request above 16 MiB, a store containing detected credentials, or an unavailable part | The bundle gets a `.err` entry with the reason. |

Review logs and store data for older credentials, embedded backups, account names and addresses before sharing.

## Backup & restore

| Command | Description |
|---------|-------------|
| `csm backup <path>` | Bundle `csm.yaml`, `/etc/csm/conf.d/`, the state directory and the antispam learning directory into a tar.gz at `<path>`. The daemon must be stopped. |
| `csm restore <archive> [--force]` | Validate and stage the archive, then replace the included configuration, state and antispam learning data. Stop the daemon first. |

`csm store export` / `csm store import` (below) is the lower-level alternative: tar+zstd, sha256-verified, finer-grained `--only=` flags. `csm backup`/`restore` is the convenience wrapper most operators want.

### What backup does

- It omits runtime lock files, in-progress export staging, and unconfirmed firewall rollback artifacts.
- It omits extra copies of the state database, including renamed copies and temporary snapshots in subdirectories. A database file it cannot read cleanly is also left out, with a warning on stderr. `csm store export` and support bundles omit them too.
- Backup and store export take a snapshot of the firewall database, including the saved lists, clock and action history. They mark unfinished actions as superseded and clear pending audits in the snapshot. Backup also keeps newer lists or a clock written by an older version.
- Damaged rows, an invalid saved clock or an unsupported database format stop the backup. If the offline backup cannot read the journal structure, it can omit the database with a warning and keep just the files for older versions. Check the warning before relying on the archive. For damage, start CSM to recover the lists, review the [firewall alert](firewall.md#the-saved-lists-cannot-be-read), stop it and repeat the backup.
- It follows a state, `conf.d` or learning directory that is itself a symlink. Inside those directories it skips symlinks with a warning on stderr. A symlink in place of the firewall directory or its journal stops the backup or export.
- It verifies both the control socket and the state lock before reading data.

### What restore does

- It refuses a running or starting daemon.
- It stages all data beside its destination before replacement, so validation failures leave the live installation unchanged.
- Restore and full store import check the archived firewall data, close unfinished actions and clear pending audits. They accept lists from an older version, including changes it saved after a downgrade.
- If an archive has lists but no clock, CSM keeps the host's clock. An archive without saved lists leaves the host's firewall files alone if it has saved lists or a clock. Even a deliberately emptied list counts. On a host that has saved neither, restore can replace the action history alone.
- Restore removes stale state entries and tries to undo failed replacements. After an interruption, CSM finishes pending state replacements on the next start.
- It moves the antispam learning directory it replaces aside instead of deleting it. Restored learning state holds new reports until the daemon has run with learning disabled outside observe mode. See [Antispam](antispam.md#teaching-and-correcting-learning).

Backup and restore use the state lock to exclude daemon access.

### Archive format

Restore accepts the format produced by `csm backup`: one tar archive in one gzip member. The archive must have no data or padding after the tar end markers, and no trailing compressed bytes or additional members.

Restore validates the gzip checksum and length before replacing any destination, and rejects corrupt or truncated archives.

### Size limit

Both commands stream file contents. They limit the total uncompressed tar archive to 16 GiB by default, including headers, manifest and padding. There is no separate limit on a state file.

- Use `--max-bytes <positive byte count>` on both commands to raise or lower the budget.
- Restore also accepts older large backups when they fit the selected budget.
- An over-limit backup fails without replacing an existing archive.
- Restore keeps its manifest read limited to 64 KiB.

### Disk space

Backup checks space before copying the state database and firewall journal snapshots. Restore checks before each staged file and each replacement copy, including copies onto a different destination filesystem. These checks leave 64 MiB free beyond the file being copied.

Allow space for the old installation, the full extracted archive, and a second copy of the restored files during replacement.

Space checks cannot reserve storage against other writers. Write failures still abort staging before live replacement.

If a limit or space check fails, retain the original archive, provision enough storage, and retry with the same or a higher explicit budget.

### Login standing

Login standing is left out of backups and exports, and removed during a restore or a full store import. Addresses earn it again from new logins.

### Web UI MFA enrollments

Web UI MFA enrollments are left out of backups, exports and support bundles, and removed during a restore or a full store import. Enroll admin tokens again afterwards. See [Two-factor login](webui.md#two-factor-login).

### Archives with an older admission ledger

Once this host's admission ledger has started live, restore and `csm store import` refuse an archive whose ledger is behind it. An archive's ledger is behind when it never started live, or when its clock is behind. Restoring it would spend an hour's block budget twice and replay the live start from older blocks.

| Case | Result |
|------|--------|
| `--only=baseline` | Not refused. It leaves the ledger and the firewall state alone. |
| The archive's clock is later than the present, because it was made while the system clock ran ahead | Refused too. |
| The host ledger never started live, or the host has none | Not subject to this comparison. |
| This build cannot read the host ledger, including a truncated database | Not refused, so a restore can repair it. |

Pass `--force` to either command to bypass this comparison.

### Damaged databases

Backup, export, import and restore check snapshots of the main state database before using them. They refuse a damaged snapshot, including one with leaked pages. The firewall database tolerates leaked pages.

When an archive contains antispam learning and omits state, restore also checks the staged copy of the live database before replacing any files. It refuses a damaged database or a broken database symlink, and accepts leaked pages in the live database.

### Store import format checks

- `csm store import` rejects archives that place `csm.db` among state files. The database belongs only in `bbolt.snapshot`.
- `--force` does not bypass either format or checksum validation.
- Baseline imports ignore the unused snapshot.

## Hardening

Operator-driven mitigations applied to the host. Run `csm harden` with no arguments to print the subcommands available on the current host. The audit detects the kernel build, the panel and existing mitigations, and only offers what is relevant. Background, full list, and live-detection details: [CVE Mitigations](cve-mitigations.md).

| Command | Description |
|---------|-------------|
| `csm harden` | Print the hardening menu for this host. |
| `csm harden --copy-fail` | Apply the CVE-2026-31431 (Copy Fail) modprobe mitigation: blacklist `algif_aead` + `af_alg`, unload them. Refuses on built-in-AF_ALG kernels. |
| `csm harden --copy-fail-seccomp [--remove]` | Apply the CVE-2026-31431 seccomp mitigation: write systemd `RestrictAddressFamilies=~AF_ALG` drop-ins for LiteSpeed, Apache/Nginx, every PHP-FPM pool, cron, and mail units. The right path on built-in-AF_ALG kernels (typical cPanel/CloudLinux 8). `--remove` takes the drop-ins out again. If a write or removal fails, CSM still tries to restart the running services it already changed. The command reports failed service queries and restarts by name. |

### Applying fixes from the Web UI

The web UI's Server Hardening page can also apply fixes one section at a time. A failing check that has a safe, mechanical fix shows an **Auto-fix** checkbox.

Five fixes can disrupt a working host. They start unticked and say what they can break:

- strict reverse-path filtering;
- the 200 messages an hour cap;
- blocking mail sent as nobody;
- strict cookie IP validation;
- `MaxAuthTries 4`.

Saved audits also show these cautions without needing a new audit.

**Apply selected fixes** changes only the checked items, then re-runs the audit. The page waits for the worker to finish.

- Only one hardening worker can run at a time, including across daemon restarts.
- The worker uses the daemon's main configuration and drop-in directory.
- Applying fixes requires root and `systemd-run`.

### Applying fixes through the API

For API callers and the root worker, an omitted or empty `names` list applies the section's uncautioned fixes. Cautioned fixes return `skipped` with an explanation. Include their check names explicitly in `names` to apply them. The request and response formats are unchanged.

### What each fix changes

- SSH `MaxAuthTries 4`, `X11Forwarding no` and `UseDNS no` go into a CSM block at the top of `sshd_config`. Other lines you added to the block stay as they are. The file is checked with `sshd -t` before sshd reloads, and restored if the check fails. The previous file is kept as `sshd_config.csm-bak`. If either block marker is missing or repeated, or a `Match` line is above or inside the block, the fix fails and changes nothing. Repair or remove the block, then apply again.
- Kernel settings are set with `sysctl -w` and saved to `/etc/sysctl.d/99-zz-csm-hardening.conf`. A missing drop-in directory stops the fix before kernel settings change.
- `/tmp` and `/var/tmp` become `1777` owned by root. `/etc/shadow` becomes `0600`, or `0640` when the system shadow group owns it.
- WHM tweak settings are changed through `whmapi1 set_tweaksetting`, with 200 for max emails per hour. Compilers are restricted to root, and cPanel updates are set to daily.
- PHP `expose_php`, `enable_dl`, upload progress and fatal error backtraces are turned off in `zz-csm-hardening.ini` in each build's scan directory, and in every SAPI's `conf.d` on Debian and Ubuntu.

After a PHP fix, PHP-FPM restarts, Apache reloads if it is running, and LiteSpeed receives a fresh restart request on each apply. CSM leaves Apache alone when LiteSpeed is the web server.

CSM tests the Apache configuration before reloading. If the test or the reload fails, the fix stays in place and the result says what to do by hand. PHP run by mod_lsapi moves to new workers as for the Shield, with the same exceptions: see [PHP Shield files](#php-shield-files).

The PHP fix has these edge cases:

- If a Debian or Ubuntu web SAPI cannot be updated, the CLI setting stays pending for retry. If CSM already wrote a drop-in, it reloads PHP and reports the reload outcome alongside the write error.
- Linked or unreadable SAPI directories require manual changes.

SSH port, password and root login settings, `disable_functions`, `allow_url_fopen`, and the mail, web server and firewall checks stay manual.

### Undoing a fix

Fixes CSM applied show an **Undo** button. Undo puts back what the last apply of that one fix changed and leaves other fixes alone, including fixes that share its file. The audit then runs again, unless the undo was refused. Like Apply, Undo runs in the root worker and needs root and `systemd-run`.

What undo restores, by fix:

- SSH: the setting leaves CSM's block, or gets back the value the block had, and an empty block is removed. Every line CSM commented out for that setting is enabled again, including lines commented out before the last apply of this fix. As on apply, sshd checks the file before it reloads, and the file before the change is kept as `sshd_config.csm-bak`.
- Kernel settings: the drop-in gets back the lines it had for that key, or loses the key, and `sysctl -w` sets the runtime value back. When the drop-in write failed on apply, only the runtime value is set back.
- `/tmp`, `/var/tmp` and `/etc/shadow` get back their owner and mode.
- WHM tweak settings are set back with `whmapi1 set_tweaksetting`. See [WHM tweaks that cannot be put back](#whm-tweaks-that-cannot-be-put-back).
- Compilers: if the apply changed the compiler's mode, undo puts back its owner and mode. If the apply ran `/scripts/compilers off`, undo runs `/scripts/compilers on`, which sets cPanel's own modes, not the earlier ones.
- cPanel updates: `/etc/cpupdate.conf` gets back its earlier `UPDATES` lines, including any the apply commented out, in their earlier order. Undo refuses if identical comments cannot be distinguished after an edit. Undo preserves all other lines, so saving WHM Update Preferences after the apply does not block undo.
- PHP: each drop-in the apply wrote gets back the key's earlier line, or loses the key, and PHP reloads as on apply.

A CSM drop-in left with only its header is removed.

#### WHM tweaks that cannot be put back

cPanel has no call that clears a value, and cPanel's own checks can refuse an earlier value, such as 0 for max emails per hour. Two kinds of tweak therefore cannot be put back:

- a tweak that had no value or an empty one before the apply;
- a tweak whose earlier value cPanel refuses.

Undo then refuses, leaves the applied value, and asks you to set it back in WHM Tweak Settings.

- When the tweak had no value or an empty one, the apply result says so even on repeated applies. Once WHM shows no value again, the next undo clears the record.
- WHM cannot store a refused value such as 0, so that Undo keeps refusing until the next apply.

#### When undo refuses, fails or has nothing to do

| Case | What undo does |
|------|----------------|
| The setting does not hold what the apply set, because it was changed since | Refuses. A refused undo changes nothing and keeps the record, so the page keeps offering Undo until the next apply replaces the record. |
| The setting is already back to its state before the apply, for example after you reset a tweak that had no value in WHM Tweak Settings | Changes nothing, removes the record and reports the fix undone. |
| The undo fails | Puts back what it had changed and keeps the record, so it can be retried. If that also fails, the message says what is left to fix. |
| An sshd or PHP reload fails | Does not fail the undo. As on apply, the restored settings stay and the result says what to reload by hand. |

SSH counts as already restored only when its global lines are enabled in their earlier order and no line for that setting remains disabled by CSM.

#### Undo records

Applying a fix again keeps the state from before the first apply for each setting that still holds CSM's change. Undo therefore goes back to the state before CSM changed it.

If CSM cannot record the earlier state, the fix still applies, its result says "Undo is unavailable", and it shows no Undo button. Fixes applied by an older CSM have no record either.

The records live in `/var/lib/csm-hardening-undo`, which only root can read or write. `csm uninstall --purge` removes them.

- Each fix has at most one record. Its next apply replaces it, and a successful undo removes it.
- The root worker writes and removes the records.
- The daemon only lists their names to show the Undo button.
- An undo request carries only the fix name.

### When a fix is lost

CSM audits the host once a day. When a setting you fixed from the Server Hardening page is lost, CSM can apply the fix again. See [Lost hardening fixes](auto-response.md#lost-hardening-fixes). A fix you undid is not applied again.

## Remediation

| Command | Description |
|---------|-------------|
| `csm clean <path> [--preview]` | Clean an infected PHP file, or remove malicious directives from an `.htaccess` under a detected or configured account root, or in a [site found from the web server configuration](custom-account-roots.md#sites-without-an-entry) (backs up original). `--preview` prints the change as a unified diff and writes nothing; oversized or binary previews fail without writing. |
| `csm db-clean --option <account> <option_name> [--preview]` | Sanitize malicious WordPress option values (e.g. injected `siteurl` / `home`). `--preview` prints the cleaned value as a unified diff. Apply preserves concurrent edits and reports any retained backup. |
| `csm db-clean --revoke-user <account> <user_id> [--demote] [--preview]` | Revoke or demote a compromised WordPress admin and invalidate their sessions. The preview counts every session stored for the user. On a multisite network `--demote` changes blog roles only. It fails, and says so, when the user is still a network super admin. |
| `csm db-clean --delete-spam <account> [--preview]` | Delete published posts whose title or content matches a high-confidence spam keyword. See [Spam post deletion](#spam-post-deletion). |
| `csm db-clean --drop-object <account> <schema> <type> <name> [--preview]` | Drop a MySQL trigger / event / stored procedure / stored function, after saving its CREATE SQL. Daemon must be stopped. See [Dropping a database object](#dropping-a-database-object). |
| `csm virtual-patch [--apply]` | Re-scan web roots and preview reversible access-file deny rules as unified diffs. Requires root and manual or auto mode. See [Virtual patch](#virtual-patch). |
| `csm enable --php-shield` | Enable PHP runtime protection |
| `csm disable --php-shield` | Disable PHP runtime protection |
| `csm disable --php-shield-overrides` | Put back the website prepend settings PHP Shield switched off (daemon stopped) |

`csm db-clean` and `csm harden` refuse a word they do not know and change nothing, so a mistyped `--preview` or `--remove` stops the command.

### Database ownership

A site's owner can name any database in `wp-config.php`. Before cleanup or preview, `csm db-clean` checks that the login in that file has the required grants on the named database. Automatic object cleanup makes the same check.

- CSM checks the login on the MySQL server it administers and ignores `DB_HOST`. It cleans options, sessions and posts with the site's login.
- Some objects defined by an administrator require administrator access to back up or drop. CSM runs both steps as administrator and stops if the configured server address changes after the login check.
- The server must check the password. CSM requires direct grants on the database. It refuses overlapping grant patterns, active roles, proxy logins and user names containing a single quote, backslash or `@`.
- Option cleanup needs SELECT, INSERT and UPDATE. Session revocation needs SELECT and UPDATE. Spam removal needs SELECT and DELETE.
- `--demote` changes the user's role on the main site and on every site of a WordPress network. If the database holds no role for the user, or refuses a change, the command fails and says that the sessions were revoked.
- Dropping a trigger needs TRIGGER, dropping an event needs EVENT and dropping a procedure or function needs ALTER ROUTINE.
- If the password in `wp-config.php` is out of date, correct it there and run the command again.

### Spam post deletion

`csm db-clean --delete-spam` confirms each match on a Unicode-aware word boundary, so a post is never removed for containing a keyword inside a longer word. Keywords that also occur in ordinary writing are reported by scans but never deleted.

### Dropping a database object

`csm db-clean --drop-object` captures the object's CREATE SQL into the `db_object_backups` bbolt bucket first. The backup includes the object's SQL mode and, for an event, its time zone. A restore from the Web UI uses both. If CSM cannot use these settings for a restore, it refuses the drop and its preview. Backups made by older versions do not hold them and restore under the server's defaults.

- `<type>` must be `trigger`, `event`, `procedure`, or `function`.
- `<schema>` must match a database discovered for `<account>`, and pass the [ownership check](#database-ownership).

### Virtual patch

- A preview that cannot be shown exits nonzero.
- The command scans every account within 30 minutes. Accounts that take longer than two minutes are finished after the others.
- The command reads the sites from the cPanel domain map. If the map is unreadable or lists no sites, the command exits nonzero.
- A partial scan applies only findings already confirmed reachable, names the paths it did not fully check and exits nonzero. An account with more than ten such paths is named by its home.
- A scan is partial when it timed out, when the domain map has a damaged row or no address for a site, when a site has too many files or folders or an unreadable path, or when the web server gives no answer for a suspicious file. Dead or parked domains without such a file do not matter.

### PHP Shield files

Installing, enabling, disabling or uninstalling PHP Shield through the CLI restarts recognized system PHP-FPM services whose Shield setting changed. Disabling and `csm uninstall` remove the setting from every supported PHP installation.

#### PHP versions the Shield covers

| PHP | Covered |
|-----|---------|
| EasyApache, alt-php, LiteSpeed lsphp | Yes |
| Debian, Ubuntu and Sury packages | PHP-FPM, the Apache module, CGI and LiteSpeed. Not the command line. |
| RHEL-family and Remi packages | Yes. Not the command line: the Shield steps aside there. |
| Plesk, DirectAdmin | By hand. Doctor lists the directories. |
| Your own build | By hand. |

If PHP Shield is already on, it can start blocking requests on newly covered PHP versions after an upgrade. Before upgrading, allow `/opt/csm/` in `open_basedir` wherever you use that restriction.

To set a PHP up by hand, write `auto_prepend_file = /opt/csm/php_shield.php` to `zzz_csm_shield.ini` in its ini scan directory, which `php --ini` shows, and restart it. Remove the file before you uninstall CSM. PHP that still loads a deleted script fails every request.

Command-line EasyApache, alt-php and LiteSpeed PHP load the Shield too. It refuses scripts in blocked places, so `php /tmp/job.php` stops working. The same goes for PHP you set up by hand. The command-line exemption applies only to builds compiled to scan `/etc/php.d` or a directory under `/etc/opt/remi/`. Changing `PHP_INI_SCAN_DIR` does not change the exemption.

With SELinux enabled, CSM labels the Shield's event socket for the web server so PHP-FPM can send events. This needs no policy module on stock RHEL-family systems. If SELinux refuses either label, CSM logs a warning and uses the default labels. Check event delivery on that host.

While `php_shield.enabled` is on and the Shield is installed, CSM looks for PHP versions without a Shield setting at startup and every 10 minutes. This includes versions already on the server when you upgrade CSM. CSM adds the setting with the locks the other versions have, restarts every affected PHP-FPM service and reloads Apache.

Automatic setup leaves an existing Shield setting alone, including an edited file or a link. The new setting replaces a global `auto_prepend_file` from `php.ini` or an earlier ini file. CSM skips conflicting site, pool and web server settings. To opt out before setup, put `auto_prepend_file = none` in a later file such as `zzzz-local.ini`. Deleting CSM's file alone does not opt out. Doctor keeps warning about uncovered versions.

PHP that cannot open the Shield fails every request. Workers need search permission on `/opt` and `/opt/csm` and read permission on `php_shield.php`. Reinstalling the script preserves its permissions. When PHP starts as the site account, it must also be able to list the scan directory and read the Shield setting.

For Debian, Ubuntu, RHEL-family and Remi PHP, CSM first reads `php.ini`, handler-specific ini files, the PHP-FPM pools and Apache and nginx settings, including `PHP_VALUE` and `PHP_ADMIN_VALUE`. CSM skips a version if `open_basedir` excludes the Shield, a pool uses `chroot`, a file is unreadable or a variable hides the settings. A restriction in one version skips every version sharing its scan directory. Run `csm enable --php-shield` to see which files to check. Allow `/opt/csm/` in `open_basedir` and run the command again.

Automatic setup does not check included files outside the standard directories, web servers other than Apache and nginx, or an `open_basedir` set in `.user.ini` or `.htaccess`. Allow `/opt/csm/` there before you enable the Shield.

#### Restarts, removal and settings

RPM and Debian package removal also clear PHP ini settings and warn if removal fails. They keep the Shield script and leave PHP workers running. Restart PHP to stop workers that still load the Shield.

For Apache's PHP module, CSM manages `csm-php-shield.conf` and `csm-php-shield.inc` in Apache's standard `conf-enabled` or `conf.d` directory. It leaves edited files alone. CSM checks the configuration and requests a graceful reload on changes. If either step fails, CSM tries to restore the previous settings and reports any failure. A failed Apache unlock stops disable, uninstall and package removal. Fix the reported problem before retrying.

If CSM cannot verify the lock at Apache server scope, check that the main Apache configuration loads the include outside every section. If a reload fails, check the Apache service and run its configuration test before retrying.

If Apache runs outside systemd, stop it before removing its lock. CSM keeps the script and plugin registrations if it cannot verify that Apache stopped. Retry removal before starting Apache again. If another PHP Shield command is in progress, let it finish and retry.

When a setting changes, CSM uses `web_server.type`. If the setting is empty or CSM cannot load the configuration, it detects the web server. On LiteSpeed it requests a graceful restart of detached PHP workers.

Otherwise, even behind nginx, CSM checks the Apache service through systemd. It checks `httpd` on cPanel and RHEL systems and `apache2` on other Debian and Ubuntu systems. If the service is running, CSM tests the configuration and requests a graceful reload. On cPanel it sends `SIGUSR1` to the Apache parent through systemd. A stopped service stays stopped. Reload any Apache managed outside systemd yourself.

With mod_lsapi, PHP can keep running through an Apache reload or stop. cPanel's own mod_lsapi package is set up this way. Before checking Apache, CSM removes old `lsapi_*.sock` sockets directly inside `/var/mod_lsapi`. Running requests finish, and new ones use the new setting. This also works when Apache is stopped or fails its configuration test.

CSM does not follow symbolic links or a custom `lsapi_socket_path`. If you moved the sockets or CSM reports a cleanup error, stop the `lsphp` processes yourself. CSM reports Apache reload failures separately. If you use `lsapi_criu`, delete its saved images as well.

If CSM cannot load the configuration, `csm install --php-shield` and `csm install --php-shield-only` warn and continue without changing monitoring, allowed IPs or exemptions. If the old Shield still honors account opt-outs that need migration, both commands leave it in place. Correct the configuration and repeat the same command.

Install, enable and disable report an error if CSM cannot identify or restart an affected PHP-FPM service, request a LiteSpeed PHP restart, check the Apache service state or request its reload. Restart the affected PHP workers manually and run `csm doctor`. Repeating a command with unchanged settings does not request another restart.

If `csm uninstall` cannot check or remove a Shield setting, it keeps the script and reports the error. It still requests restarts for the settings it removed. Once all settings are gone, a failed restart or reload only produces a warning and uninstall deletes the script. Restart any workers still loading it immediately. Their requests will fail until then.

Installing or enabling PHP Shield creates `/opt/csm/shield.conf.php` only when it is missing, so your edits survive. Update its allowed IPs by hand after changing `infra_ips`. Disabling keeps the file. Uninstalling removes it.

A PHP pool with `open_basedir` must allow `/opt/csm/`. If it does not allow the Shield script, PHP fails every request. If it allows only the script, the Shield ignores `/opt/csm/shield.conf.php` and uses its defaults.

To exempt an account from PHP Shield blocking, list it as root in `php_shield.exempt_accounts` (Settings, PHP Shield) and restart CSM. The Shield then lets that account's scripts run and reports each one it would have blocked as a Warning finding, without blocking the visitor's address. An unreadable or tenant-writable list exempts no one. A script reached through a symlink must also resolve inside the same exempt home. If CSM cannot verify a reported exemption, it rates the event Critical.

CSM reports website settings that replace PHP Shield. With `auto_response.enabled` and `auto_response.clean_htaccess` on and `auto_response.dry_run: false`, CSM switches off eligible settings and lets the Shield load recognised plugins after its checks. Conditional plugin settings and rules with other effects need operator review. See [PHP Shield prepend settings](detection-deep.md#php-shield-prepend-settings).

Disabling the Shield restores the marked plugin and cleared-value lines when CSM restarts. Uninstall and package removal restore them before removing CSM. With the daemon stopped, `csm disable --php-shield-overrides` restores them using the configured state directory.

If a PHP installation is unreadable, `csm disable --php-shield` reports the error and removes the settings it can reach. It edits only `csm.yaml`. If a conf.d file still sets `php_shield.enabled`, the command reports an error because CSM would add the Shield again. Changing `php_shield.enabled` alone leaves the Apache lock in place. Run `csm disable --php-shield` to remove it before restoring site settings.

With `auto_response.enabled` and `auto_response.clean_htaccess` on and outside observe mode, `csm enable --php-shield` also stops sites from replacing the Shield. Before it does, it checks every site and makes the Shield load the security plugins it recognises. It then lists the settings that no longer apply. Run the command again after changing these options or adding a home volume. An upgrade does not change it. See [Locking the setting](detection-deep.md#locking-the-setting).

If `csm install --php-shield` cannot load the configuration, it keeps existing locks and applies them to newly detected PHP versions. Install and enable do the same if plugin registration fails, then report the error.

Shields before 2.2.0 let any account switch the Shield off with a `.csm-shield-disable` file in its home. Replacing a Shield that honored these files moves each such account into `php_shield.exempt_accounts`, prints the names for review, and deletes the files. Fresh installs and later updates ignore these files. After a package upgrade, or if an older deploy script deferred the migration until after rehash, run `csm install --php-shield-only`. `csm doctor` warns while the old Shield is installed.

## State database

| Command | Description |
|---------|-------------|
| `csm store compact` | Reclaim unused space in the state and firewall databases (atomic rename over the live files). Requires the daemon to be stopped (`systemctl stop csm`) because bbolt holds an exclusive file lock while running. |
| `csm store compact --preview` | Stop CSM first. Print the sizes before and after compaction and leave a preview file beside each database. The live files stay in place. |
| `csm store export <path>` | Write a tar+zstd backup containing the bbolt store, the state directory, and the signature-rules cache. Daemon must be running. See [Store export](#store-export). |
| `csm store import <path>` | Restore from a backup archive. Daemon must be stopped. Default restores everything. See [Store import flags](#store-import-flags). |
| `csm store reset-bot-verify` | Drop cached bot PTR verification results and missing-PTR records so the next scan re-runs reverse DNS checks. Requires the daemon to be stopped because bbolt holds an exclusive file lock while running. |
| `csm store reset-clock` | Print the saved admission clock beside the system time. Add `--confirm` to set the saved clock back, and `--force` on a host without time sync. Requires the daemon to be stopped. See [Resetting the saved clock](#resetting-the-saved-clock). |
| `csm store prepare-downgrade` | Stop CSM first. Refresh and verify the lists and saved clock for older versions. Exit 0 can also mean there is no database or only a recovery copy is available. Read the message before proceeding. On exit 1, correct the error and retry. See [Rollback to an older version](installation.md#rollback-to-an-older-version). |
| `csm export --since <when>` | Dump audit-log events for SIEM backfill. Daemon must be running. See [Audit export](#audit-export). |

### State compaction

At startup CSM uses the saved free list to decide whether to compact the state database. If the list is missing, CSM checks the database before counting unused pages. Both automatic and manual compaction check the full database before writing a replacement or preview. If CSM finds damage, it leaves both files alone.

### Resetting the saved clock

CSM saves the latest system time it admitted blocks at and never lowers it by itself. Otherwise someone who can set the clock back could free up block budget. If the clock ran ahead and was then corrected, automatic blocks wait until the system time passes the saved time. `csm doctor` says so and for how long.

Check that the system clock is right, then:

```bash
systemctl stop csm
csm store reset-clock            # shows both clocks before a new reset
csm store reset-clock --confirm
systemctl start csm
```

- Every time the admission ledger recorded moves back with the clock. Blocks end after the time they had left. The hourly budget is not refilled.
- Firewall blocks written while the clock was ahead move too, including those saved for a pending rollback. Temporary allow rules keep their original deadlines. Check an address with `csm firewall lookup <ip>`.
- The command refuses when the system clock is not behind the saved time.
- With `--confirm` it also refuses while the system clock is not synchronised. A clock that is behind by mistake would end every temporary block once it is corrected. On a host without time sync, check the clock yourself and add `--force`.
- With `--confirm`, the [action log](action-log.md) records the result and both times when available.
- If the command is interrupted, even a preview finishes the previous reset first. The daemon stops at startup if it cannot finish the reset.

### Store export

`csm store export` omits private in-progress staging files and unconfirmed firewall rollback artifacts. A sibling `<path>.sha256` companion file holds the archive hash for verification.

Choose a private destination outside the state and rules directories. CSM writes the archive and checksum to new files so anyone holding the old files open cannot read the new backup.

Leave room on the state volume for temporary database copies, even when the backup goes to a network share. CSM keeps the copies together in a private directory beside the database. After an interruption, CSM removes them the next time it opens the store. It leaves loose files and directories with unrelated contents alone. CSM logs cleanup errors and still opens the store.

### Store import flags

| Flag | Effect |
|------|--------|
| `--only=baseline` | Restores state files such as the baseline file hashes. Leaves the databases, the saved blocks and allows, and the signature cache alone. |
| `--force-platform-mismatch` | Allows restoring an archive captured on a different OS / panel / web server. |
| `--force` | Allows an admission ledger behind this host's live one (see Backup & restore). |

A full import replaces the main database and any archived firewall lists together. An archive without saved lists leaves the host's firewall files alone. An older archive with lists but no firewall database restores those lists without action history. If the import is interrupted, the next start finishes the pending replacements. Import skips other entries that point to either database, including copies in the signature cache.

`--only=firewall` is refused. It would separate the blocks from the record of how they were made. Use a full import.

### Audit export

`<when>` is RFC 3339 (`2026-04-01T00:00:00Z`) or a duration relative to the current time (`24h`, `7d`).

`csm export` prints one JSON event per line on stdout, in the same `v=1` schema the live audit_log sinks emit. Pipe to a file or directly into a log shipper.

## Updates

| Command | Description |
|---------|-------------|
| `csm update-rules` | Download latest signature rules |
| `csm update-geoip` | Update MaxMind GeoLite2 databases |
| `csm update-bot-ranges` | Refresh built-in AI-crawler IP ranges from vendor feeds |

## PHP-relay (mail abuse, cPanel only)

Operator controls for the email PHP-relay detector. They talk to the daemon's control socket, so the daemon must be running. See [Real-time detection](detection-realtime.md#php-relay-mail-abuse-cpanel-only) for what the detector fires on, and [Auto-response](auto-response.md#actions) for the freeze action.

| Command | Description |
|---------|-------------|
| `csm phprelay status` | Print the detector's current state as JSON. Use to confirm the watcher is wired on a fresh install. |
| `csm phprelay ignore-script <scriptKey> [--for-hours N] [--persist] [--reason ...]` | Suppress every path for a `host:/path` scriptKey. Default TTL 168h (7d). `N` must be above zero. |
| `csm phprelay unignore <scriptKey> [--persist]` | Remove an active ignore. `--persist` also deletes the bbolt row. |
| `csm phprelay ignore-list` | List all active ignores as JSON: scriptKey, expiresAt, addedBy, reason. |
| `csm phprelay dry-run on\|off\|reset [--persist]` | Override the auto-freeze dry-run state at runtime. See [Dry-run override](#dry-run-override). |
| `csm phprelay thaw <msgID>` | Manually thaw a frozen Exim message. |

Flags can come before or after the key or mode.

### Status output

`csm phprelay status` reports:

- enabled;
- platform;
- effective dry-run + source (runtime/bbolt/csm.yaml);
- Path 2b effective account limit;
- scripts/IPs/accounts tracked;
- msgID-index size;
- active ignores.

### Ignoring a script

`<scriptKey>` is the value the daemon prints in `email_php_relay_abuse` and `email_php_form_relay_script` findings, for example `shop.example.com:/wp-admin/admin-ajax.php`.

`--persist` writes to the bbolt `phprelay:ignore` bucket, so the suppression survives daemon restarts. Without it the entry is in-memory only.

### Dry-run override

| Value | Effect |
|-------|--------|
| `on` | Freeze findings are emitted but no `exim -Mf` runs. The audit log lists the messages queued when the finding was raised, not those sent later. |
| `off` | Live freezes. |
| `reset` | Clears the runtime override and falls back to bbolt or `csm.yaml`. |

Precedence: runtime > bbolt > yaml.

`--persist` writes the `on`/`off` choice to the bbolt `phprelay:settings` bucket, so it survives restarts. On `reset --persist` the bbolt row is also deleted.

### Thawing a message

`csm phprelay thaw` wraps `exim -Mt` with msgID validation: it rejects anything that isn't `[A-Za-z0-9-]{16,32}`. It writes a `thaw` entry to the auto-freeze JSONL audit at `/var/log/csm/php_relay_audit.jsonl`.

## Antispam learning (cPanel only)

Teaches or corrects [learning from Spam folders](antispam.md#teaching-and-correcting-learning). Runs as root against the running daemon while learning is enabled. Observe mode refuses it.

| Command | Description |
|---------|-------------|
| `csm antispam learn --spam <file>...` | Learn each saved message as spam; every cluster it matches gains one operator mark. |
| `csm antispam learn --forget <file>...` | Remove the learned clusters each message matches, including every account's contribution to them. |
| `csm antispam learn --status [<request-id>...]` | Show what the daemon recorded for request IDs, including clusters still publishing; without an ID, list unfinished requests. |
| `csm antispam learn --fresh-namespace` | With learning disabled, move the learning keys and stored messages aside and empty the learning state; the next enable starts a new namespace. |

Each file gets a request ID, printed before it is sent. `csm actions --op integrate.antispam_learn --json` shows its recorded outcome and full digests.

A lost or truncated reply is retried once with the same ID and snapshot.

The exit status is 0 only when every file was learned, already learned, forgotten or matched nothing.

## Stalwart

Prepares a Stalwart mail server for CSM through its admin API. See [Preparing Stalwart](detection-realtime.md#preparing-stalwart).

| Command | Description |
|---------|-------------|
| `csm stalwart setup [--dry-run] [--password-file PATH \| --password-stdin] [--url URL] [--account-domain NAME]` | Configure Stalwart's logging, bans, webmail client addresses, CSM's API key and the `CSM_IP` spam rule. Prints each step as `name: state: detail`. |

### What setup changes

- It makes Stalwart log failed logins and the mail its spam filter rejects or discards.
- It sets Stalwart's ban periods to CSM's block length, so its bans end when CSM's blocks do.
- It makes Stalwart use the client address the web server in front of it reports for webmail logins. CSM's port lock protects that listener, so only the web server can reach it.
- It creates the role `CSM response`, the service account `csm-response` and its API key. See [The service account and its key](#the-service-account-and-its-key).
- It adds the spam rule `CSM_IP`. See [The `CSM_IP` spam rule](#the-csm_ip-spam-rule).

Setup also prints whether the spam filter is on and its scores. An unreadable spam filter status warns without stopping setup.

### The service account and its key

The API key works only from this host and is written to `stalwart.api_key_file`. The `csm-response` account has no password and can receive mail.

- The key steps run only when the API address is on this host.
- A role that lacks CSM's permissions is reset to CSM's list, dropping permissions added by hand.
- A key Stalwart accepts is kept while it is the account's only key. To rotate it, delete the key file and run setup.

Setup refuses an existing `csm-response` account that:

- has a password or another sign-in credential;
- has sign-ins stopped;
- holds keys without CSM's role.

`--account-domain` names the account's domain on a server with several. On a server with tenant administrators, use a domain only the server administrator controls, since whoever can edit the account could give it a password.

### The `CSM_IP` spam rule

`CSM_IP` scores senders on CSM's address list. More of their mail then goes to Junk, or is rejected or discarded at the scores set in Stalwart.

It is the one step that changes how mail is handled. Switching the rule off in Stalwart stops it.

### Admin login

| Source | How setup reads it |
|--------|--------------------|
| Environment | The user from `STALWART_USER` and the password from `STALWART_PASSWORD`. |
| `--password-file` | The password from the first line of the file. |
| `--password-stdin` | The password from the first line of stdin, with the user from `STALWART_USER` or `admin`. |

On a terminal:

- Setup prompts for missing values and hides password input, even with `--password-stdin`.
- When you enter both values, the username is hidden too.
- Press Enter at the user prompt for `admin`.
- Ctrl-D at an empty prompt cancels setup.

Without a terminal, setup reads stdin only with `--password-stdin`.

`--url` overrides `stalwart.api_url`. Before sending the login to an address on this host, setup checks that every socket listening on that port belongs to root or Stalwart's service user. It checks the same for the accepting end of each connection it opens. If setup cannot read who owns them, it does not send the login.

### Setup exit codes

| Exit | Cause |
|------|-------|
| 1 | A setting is unsafe, other Stalwart settings cannot be read, the key file cannot be used or checked, or a change failed. |
| 2 | A usage or config error, an API address that is refused, a missing or refused login, a port held by another user, or a host that is not a Stalwart host. |

## Firewall

See [Firewall](firewall.md) for the full reference.

```bash
csm firewall status
csm firewall deny <ip> [reason]
csm firewall allow <ip> [reason]
csm firewall tempban <ip> <dur> [reason]
csm firewall deny-subnet <cidr> [reason]
csm firewall grep <pattern>
csm firewall flush
csm firewall apply-confirmed <minutes>
csm firewall confirm
csm firewall restart
csm firewall rollback status|confirm|revert
# ...
```

`flush`, `restart`, `confirm` and `rollback status|confirm|revert` take no arguments. With `--help` they print their usage and change nothing. Any other argument is refused with exit status 1. To unblock one address, use `csm firewall remove <ip>`.

`csm firewall apply-confirmed` and `csm firewall restart` refuse a pending CLI confirmation window and say whether waiting for its rollback still helps. `csm status` and `csm doctor` show the window.

If startup cannot read the window's saved configuration, rollback restores the kernel ruleset and state, and the window stays pending. Once that restore is recorded, later restarts keep the blocks added since and apply the configured settings. You then have two ways to end the window:

- Inspect the current firewall, then run `csm firewall confirm`. It accepts the current ruleset and engine configuration. It does not recover unreadable settings.
- Repair the saved configuration and restart the daemon, which restores it and rebuilds the ruleset with the current blocks.

Removing the saved configuration does not end a recorded window, even one whose marker was empty or corrupt.

See [CLI confirmation window](firewall.md#cli-confirmation-window). The separate Web UI config timer uses `csm firewall rollback`.
