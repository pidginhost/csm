# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases before 4.20.0 are archived: [4.10 to 4.19](docs/changelog/4.10-4.19.md), [4.0 to 4.9](docs/changelog/4.0-4.9.md), [3.40 to 3.43](docs/changelog/3.40-3.43.md), [3.30 to 3.39](docs/changelog/3.30-3.39.md), [3.20 to 3.29](docs/changelog/3.20-3.29.md), [3.10 to 3.19](docs/changelog/3.10-3.19.md), [3.0 to 3.9](docs/changelog/3.0-3.9.md), [2.x](docs/changelog/2.x.md).

## [Unreleased]

### Added

- Each release page now links verified test counts, suite and gate results, tested platforms and kernels, and any waiver.
- CSM lists pending system security updates and keeps earlier warnings when a package query fails.
- CSM warns when a newer installed kernel needs a reboot unless KernelCare covers it.
- Audit logs and exports now list MITRE ATT&CK techniques supported by each check.
- The audit log guide now shows how to read CSM findings in Wazuh 4.14 and 5.0.
- `csm doctor` and the status API name checks that several scans in a row could not complete.

### Security

- CSM reports repeated system changes even after a dismissal, an interrupted scan or a restart.
- After a baseline, CSM reports new changes even when scans overlap or a check could not finish.
- After you dismiss an alert about changed firewall rules, or accept it with a baseline, CSM reports the next change to the rules.
- Scans and re-checks keep alerts for linked, misplaced or unverified WordPress files.
- With automatic permission fixes on and dry run off, CSM removes unexpected setuid and setgid bits from packaged files unless you suppress the finding.
- Quarantine now removes confirmed malicious files more reliably, also while they are in use, and restores them with their latest permissions, owner and modification time.
- Automatic file response now pauses less often because of a single account.
- With automatic .htaccess cleaning on, sites can no longer switch off PHP Shield on most PHP setups. Run `csm enable --php-shield` once to apply it.
- One site can no longer stop CSM from restoring PHP Shield on other sites.
- PHP Shield now reads site PHP settings files the way PHP does and reports the correct line.
- Doctor now warns when PHP versions disagree about whether PHP Shield is active.
- PHP Shield no longer loads a different plugin when a site uses an expression for its filename.
- PHP Shield no longer loads a plugin that a later site setting overrides.
- Dropped mail and YARA worker alerts no longer delay the next alert about the same problem.
- After a restart, CSM now reads the log lines written while it was down and reports what they show with the original time.
- Old log entries no longer trigger automatic responses after a restart.
- CSM now detects more unsafe settings in site PHP configuration files.
- CSM keeps alerting on unverified HAProxy and Nginx destinations.
- CSM keeps security plugins active when PHP Shield coverage is uncertain.

### Added

- CSM reports lost hardening settings daily and can retry fixes you applied from the web UI.
- CSM reports unverified proxy destinations even during shutdown.
- Scheduled scans catch more hidden PHP commands and avoid false alarms in plugins.
- Some crafted PHP files no longer hold up scheduled content scans.
- Critical alerts now stay listed when a later scan could not read what it needed, instead of clearing as if the server were clean.
- One account can no longer keep old web shell, phishing and `.htaccess` alerts of other accounts listed.

### Changed

- A change to system passwords, SSH server settings, system cron jobs or root's crontab now raises one alert instead of two or three.
- The setting for automatic permission fixes now appears in the web UI on servers without PHP too.
- The Findings page groups findings on the same file in one expandable row.
- `csm selftest` now also measures the built-in PHP analysis, separately from the rule sets.

### Fixed

- Existing configurations with shared YAML settings keep their previous values and validation results.
- Scans keep findings for sites they could not verify and clear resolved findings for sites they checked.
- After `csm baseline`, CSM no longer reports conditions as new that existed when you ran it.
- Bulk actions on the Findings page respect account groups, filters and page changes during confirmation.
- Refreshing Findings keeps open rows, keyboard focus and selections on unchanged findings.
- PHP files cleaned after detection no longer use automatic response capacity when their permissions or timestamps change.
- When the firewall is off, CSM reports leftover rules or says when it cannot check them.
- CSM no longer reports an unexpected setgid bit on the `wall` command on Debian 11 and 12 and Ubuntu 20.04 to 23.10.
- If CSM cannot undo its mail changes, package removal stops and CSM tries to resume monitoring.
- On Debian and Ubuntu, CSM keeps its service settings and web server rules after a failed upgrade or package conflict.
- Verified Nginx backends, HAProxy backend hostnames and HAProxy health checks now raise fewer outbound alerts.
- Removed PHP versions no longer trigger false warnings or prevent PHP Shield from protecting sites.

## [4.22.0] - 2026-12-23

### Highlights

- On hosts without a panel, CSM now finds the sites in the Apache and Nginx settings and scans and monitors them. Expect new findings after the upgrade.
- Web UI fixes and restores in those sites need a write grant outside `/home`: `csm doctor` names the sites, `csm systemd-roots --found-sites` prints the grant. It also lets automatic quarantine act there.
- On hosts without a panel, CSM warns when a site it used to scan is no longer found.
- On Plesk, WordPress sites are now checked for outdated and vulnerable plugins.
- With automatic `.htaccess` cleaning on, malicious directives are removed when they are written, not at the next scan.
- System package checks cover more login, privilege, cron, shell and crypto packages, and report added setuid and setgid bits.
- CSM no longer installs audit rules for account commands and programs run from temporary directories. Add your own if you search for them.

### Added

- On hosts without a panel, scans and real-time monitoring now cover sites CSM can identify from Apache and Nginx settings.
- On hosts without a panel, `csm doctor` lists the web server sites it could not resolve, with the file, line and fix.
- On hosts without a panel, account scans now cover the sites an account owns, even without a home directory, and `csm scan --all --full` covers sites without an owner.
- On hosts without a panel, `csm clean`, scans with quarantine, re-checks, restores and some performance fixes now work in sites found from the web server settings.
- On hosts without a panel, `csm systemd-roots --found-sites` prints write grants for sites found from the web server settings, and `csm doctor` warns where one is missing.
- On hosts without a panel, CSM now warns when a site it used to scan is no longer found, with the reason and what to do.

### Changed

- On hosts without a panel, WordPress performance findings now name the account that owns the site, or the site directory when no account owns it.
- At boot, CSM now starts after Apache, Nginx and LiteSpeed, so it recognizes the web server in use.
- With auditd running, alerts about changed login, SSH, cron, root API token and CSM files now list who recently had write access.
- CSM no longer installs audit rules for account commands and programs run from temporary directories. Add your own if you search for them.

### Security

- WordPress plugin checks now verify the hosting account of a site before they run.
- On hosts without a panel, old cPanel settings no longer authorize performance fixes outside configured sites.
- Mail password spray alerts now catch attempts split across equivalent spellings of the same mailbox.
- With automatic `.htaccess` cleaning on, malicious directives are now removed when they are written, not at the next scan.
- Realtime scanning, scheduled scans and alert delivery now cope better with unusual files in accounts.
- Cron, mail filter and forwarder files too large to check are now reported.
- Incomplete package scans and re-checks now keep earlier findings about changed programs, libraries and unexpected privileges.
- System package checks now cover more login, privilege, init, cron, shell and crypto packages, and report added setuid and setgid bits.
- System package checks now report a packaged program that was replaced by a link.

### Fixed

#### Sites and account scans

- On hosts without a panel, the web UI now accepts account names with dots or hyphens for quick scans.
- On Plesk, WordPress sites are now checked for outdated and vulnerable plugins.
- On hosts without a panel, a scan that cannot read a site no longer clears its WordPress performance and running program findings.
- Apache audits keep virtual hosts separate across broken snippets and skip relative includes when the server root is unknown.
- Account scans now reject names made entirely of dots.

#### Automatic file response

- CSM warns when it skips a file in a read-only directory and keeps automatic file response running for other accounts.
- Automatic `.htaccess` cleaning now leaves directives covered by a suppression rule in place.
- Automatic quarantine now leaves a PHP file in place when it was cleaned after the scan that flagged it.
- A refused file response in one account no longer pauses automatic responses for the others.

#### Alerts

- Mail password spray alerts no longer treat logins typed without a domain as attacks on one shared mailbox.
- Realtime alerts dropped under heavy load no longer delay the next alert about the same file or problem.

#### Antispam

- Antispam learning requests that finish just as their time runs out are now reported as finished, not failed.
- If an antispam learning request times out partway through a message, the reply shows which clusters finished and which are pending.
- The Spam folder watcher no longer resubmits reports already accepted for learning when publication fails.

## [4.21.0] - 2026-12-20

### Highlights

- `csm doctor`, `csm validate --deep` and the Web UI firewall save now warn when the firewall policy would cut connections open on the host.
- PHP Shield changes and Server Hardening PHP fixes now reload Apache, so they take effect without a manual restart.
- `csm uninstall` and package removal no longer leave PHP sites failing.
- Connections to local containers and HAProxy backends, and CSM's own firewall kernel modules, no longer raise false alerts.
- Slow web login attacks are now blocked even when the client returns before the scan.
- The Web UI can jump to pages and accounts from the navigation and is easier to read in both themes.

### Added

- `csm doctor`, `csm validate --deep` and the Web UI firewall save now warn when the firewall policy would refuse connections open on the host, including idle HAProxy ports.
- `csm validate` now warns about an `infra_ips` range that covers every address. Settings refuses to save one.
- CSM's ModSecurity rules now refuse listed AI and SEO crawlers on shop cart and wishlist action links.

### Changed

- Installing, enabling, disabling or uninstalling PHP Shield now reloads Apache if it is running and takes effect for PHP run by mod_lsapi.
- You can jump to pages and accounts from the Web UI navigation and clear table searches without losing other filters.
- Web UI controls and status labels are easier to read in both themes, and filters fit on smaller screens.

### Security

- CSM no longer treats a client as direct when a forged or proxied visit falls on the verification window's boundary.
- CSM can block slow web login attacks even when the client returns before the scan.
- Realtime scanning now detects a PHP `open_basedir` bypass variant it used to miss.

### Fixed

#### Firewall and blocking

- Scheduled WAF scans now respect per-rule firewall escalation exclusions.
- Delayed web crawl checks now recognize direct visits from clients that also used a proxy.
- The admission preview records a longer block once per run when the legacy writer placed it first.

#### Alerts

- Connections to containers on the same host and HAProxy connections to its configured backends no longer raise outbound connection alerts.
- Starting the CSM firewall no longer raises High alerts for the kernel modules its own rules load. They are now Warnings.
- The PHP test runner in container images and diagnostics screens that read `open_basedir` no longer raise an `open_basedir` bypass alert.
- An alert about a program running from `/tmp` inside a container or jail now says how to find the program from the host.

#### PHP and hardening

- PHP fixes in Server Hardening, and undoing them, now take effect on cPanel and RHEL sites that run PHP through Apache, and report reload problems.
- `csm uninstall` no longer leaves PHP sites failing, and package removal now also takes PHP Shield out of CloudLinux and LiteSpeed PHP.

#### Web UI

- Findings now keeps bulk actions and exports for active rows off the History tab.

## [4.20.0] - 2026-12-17

### Highlights

- CSM now starts and scans on AlmaLinux, Rocky Linux and RHEL 9 and 10 with SELinux enforcing.
- Starting the firewall for the first time no longer freezes SSH sessions that are already open.
- A timed firewall rollback now restores only CSM's own rules and no longer disturbs Docker's published ports or other tools' rules.
- CSM now detects and blocks login attacks on sites behind haproxy. Run `csm doctor` to see whether your haproxy log needs changes.
- Malicious scripts, phishing pages and phishing kits in `.config` folders now raise an alert as soon as they are written.
- FTP password attacks stay blocked after cPanel updates.
- `csm validate` now warns about `infra_ips` entries CSM cannot use. Check yours after upgrading.

### Security

- Malicious scripts, phishing pages and phishing kits in `.config` folders now raise an alert as soon as they are written.
- FTP password attacks stay blocked when a cPanel update writes the FTP server settings again without changing them.
- A process that writes a system file in many small steps now raises a few alerts instead of thousands, and no longer crowds out alerts about other files.

### Added

- CSM now detects and blocks WordPress, XML-RPC and admin panel login attacks that pass through haproxy. `csm doctor` says what to change when it cannot see them.
- `csm doctor` now warns when the web access log holds no request CSM can read.
- `csm status` now shows which automatic block paths admission runs, which it only previews or forecasts, and when admission is held.

### Changed

- Incident and spray blocks now wait for fresh attack evidence, including when a previous block expires.

### Fixed

#### Platform

- CSM now starts and scans on AlmaLinux, Rocky Linux and RHEL 9 and 10 with SELinux enforcing.
- Stopping CSM no longer logs a Web UI error.

#### Firewall

- Starting the firewall for the first time no longer freezes SSH sessions that are already open.
- A timed firewall rollback now restores only CSM's own rules and no longer disturbs Docker's published ports or other tools' rules.
- CSM no longer reports a successful firewall rollback when the saved snapshot is empty.
- `csm validate` now warns about `infra_ips` entries that are not an address, range or hostname. Settings refuses to save them.
- Invalid infrastructure addresses no longer hide SSH and web UI lockout warnings.

#### Automatic response

- When several block requests for one address wait together, the block now lasts as long as the longest request.
- An incident whose queued block is never applied now asks for the same block again when the attack continues.
- The admission preview now records a longer block requested while another block for the same address is waiting.
- The admission preview comparison now accepts the output of `csm status --json`; it used to refuse every real status file.
- `csm status --json` now lists enabled mail spray, ASN crawl and netblock range previews, and the comparison report checks their coverage.
- CSM no longer repeats the same skipped subnet message in its log every few seconds.

#### Findings and alerts

- Clean PHP cache files in an account's private CageFS temporary folder no longer raise critical alerts. Malicious files there still do.
- CSM no longer reports a critical response as withheld when an address it already answered shows up again in the same logs.
- Alerts about changed system files are now kept and sent later when CSM is too busy to send them at once.
