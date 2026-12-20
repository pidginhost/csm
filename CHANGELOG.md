# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases before 4.10.0 are archived: [4.0 to 4.9](docs/changelog/4.0-4.9.md), [3.40 to 3.43](docs/changelog/3.40-3.43.md), [3.30 to 3.39](docs/changelog/3.30-3.39.md), [3.20 to 3.29](docs/changelog/3.20-3.29.md), [3.10 to 3.19](docs/changelog/3.10-3.19.md), [3.0 to 3.9](docs/changelog/3.0-3.9.md), [2.x](docs/changelog/2.x.md).

## [Unreleased]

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

## [4.19.0] - 2026-12-16

### Highlights

- Hosting accounts can no longer switch PHP Shield off; only root can exempt one. On package installs, run `csm install --php-shield-only`.
- Blocked addresses are now also dropped on traffic the server forwards, such as ports published by containers.
- Web UI logins can require a code from an authenticator app, enrolled per admin token on the server.
- WordPress comments and reviews carrying script payloads are now refused, and comment floods are detected and answered.
- CSM detects backdoor loaders in account shell startup files and removes them, keeping a backup.
- On cPanel, web attack detection now also reads plain-HTTP site traffic. Busy hosts may need a higher site log limit in Settings.
- New installs open SSH port 22 in the default firewall port list, so turning the firewall on no longer cuts SSH.
- `csm uninstall` removes mail integrations and restores your mail settings, including Roundcube.

### Security

- CSM is now built with Go 1.27.5, which fixes memory and CPU exhaustion flaws in web form, upload and JSON handling.
- Hosting accounts can no longer switch PHP Shield off; only root can exempt one, and the Shield then reports what it would have blocked. On package installs, run `csm install --php-shield-only`.
- CSM reports website settings that disable PHP Shield and can restore protection while keeping supported security plugins active.
- Blocked addresses are now also dropped on traffic the server forwards, such as ports published by containers.
- CSM detects backdoor loaders in account shell startup files and removes those lines, there and in user crontabs, keeping a backup.
- WordPress comments and reviews carrying script payloads are now refused.
- CSM detects WordPress comment and review floods and can challenge or temporarily block the sending address.
- On cPanel, web attack detection and WordPress loopback warnings now also read plain-HTTP site traffic. Busy hosts may need a higher site log limit in Settings.
- Database scans now catch more disguised forms of character-code script obfuscation.
- On cPanel, scans and file actions no longer reach system files through jailed-shell directories.
- A mail login that follows failed passwords no longer counts as a recent customer login, so it neither withholds blocks nor excuses reputation listings.
- A mailbox flagged as compromised loses customer standing at once, so its addresses no longer hold back automatic blocks.
- Stalwart failed-login bans now block addresses whose only recent customer login came over FTP or after failed passwords.
- A repeat Stalwart failed-login ban can now block a different address in the same customer IPv6 network.
- A challenge for a local attack now still ends in a block on timeout when central intelligence or a bot check challenged the same address.
- With `auto_response.permblock` on, repeat offenders still get long blocks when many other addresses have been blocked.
- ASN crawl blocks no longer cover CDN edges or visitors behind trusted proxies, and address floods can no longer aim them at proxied crawlers.
- Quoted recipient addresses no longer trigger false cPanel mail hold alerts or hide genuine holds.
- Antispam refuses to reload Exim when the rebuilt configuration would skip spam scanning or ignore an account's spam settings.
- Firewall validation warns when the passive FTP range exposes a restricted port to the public.
- Backups, exports and support bundles omit extra copies of the state database even when renamed or stored in subdirectories.

### Added

- Web UI logins can require a code from an authenticator app; enroll each admin token on the server with `csm webui mfa enroll`.
- Status now names the automatic block paths still previewed beside the legacy writer, so each can be judged before admission runs it.
- The unban API lists every subnet block that kept or released the address.
- The docs now compare CSM with Imunify360, BitNinja, CSF, Fail2ban with ClamAV, and CrowdSec, including where CSM is weaker.
- The docs now publish the format 2 central protocol and its test vectors, ahead of CSM support.

### Changed

- New installs open SSH port 22 in the default firewall port list, so turning the firewall on no longer cuts SSH.
- PHP Shield changes restart affected PHP-FPM services, request a LiteSpeed PHP restart and report when a manual restart is needed.
- Blocks based on central intelligence alone keep their normal lifetime and count toward repeat-offender and subnet blocks only after a local detection requests the block.
- Automatic blocks run by admission that rest only on outside intelligence are now withheld for addresses with a recent customer login, and a High alert names the account.
- While admission enforces blocks, one /24 or /64 can no longer use up the hourly automatic block limit.
- Range blocks run by admission skip ranges holding infrastructure, allowed addresses, trusted proxies, CDN edges or verified bots.
- Automatic range blocks replace covered address blocks that expire no later, and the action log lists each confirmed replacement.
- Addresses covered by a longer subnet block no longer get their own admission block, so removing the subnet reopens them until detected again.
- With `auto_response.dry_run` on, forecasts show which mail spray and ASN crawl ranges fit, which are already covered and which are withheld.
- With `netblock` on, live admission now previews netblock subnet blocks while the legacy writer still applies them.
- With subnet blocking on, `csm doctor` warns when `netblock_window` is longer than the 7 days admission counts over.
- Spam learning now also runs on rspamd 4.3.

### Fixed

#### Automatic response

- Fewer automatic blocks are lost when a scan finds many attackers at once.
- Automatic blocks queued as CSM shuts down stay queued for the next start.
- IP reputation blocks are no longer refused as invalid when a later scan sees the same access again.
- Blocks for attacks seen moments earlier are no longer refused as dated in the future while CSM is busy queuing or applying other blocks.
- Mail spray subnet blocks no longer cover a CDN edge or a trusted proxy's clients while admission only previews them.

#### Firewall

- Firewall changes made from the CLI or Web UI now show where they came from, even with a custom reason or after an undo.
- The firewall check no longer reports a confirmation-window rollback as an outside change, and still catches real outside edits.
- After rollback, IPv4 subnet changes still work and IPv6 blocks and allows follow the restored settings.
- Turning IPv6 filtering or country blocking off now takes effect with `csm firewall restart`.
- Operator subnet blocks replace automatic blocks of the same range and keep the longer remaining lifetime. Repeat an operator block made before upgrading if it still shows as automatic.
- The SSH lockout warning no longer misses an SSH port that no allowed source can actually reach.

#### Findings

- WordPress login, XML-RPC and user enumeration alerts no longer repeat every scan for attacks that stopped hours ago.
- Pages whose own script spells out an ampersand, quote or line break no longer raise a database injection finding.

#### ModSecurity

- On cPanel, ModSecurity findings now show the hosting account that owns the site, so account history search finds them.
- On LiteSpeed, each ModSecurity match now counts once toward automatic blocking and no longer adds a second finding without its client or site.
- A ModSecurity finding without an identifiable client no longer implicates the requested site in an account compromise.

#### Antispam

- Antispam can now be installed and updated on cPanel hosts with SRS turned on.
- Spam learning no longer warns that its audit is overdue while learning is off or just after it resumes.
- Spam learning no longer stalls on a learned message whose score rspamd can no longer check.

#### Uninstall

- `csm uninstall` removes mail integrations and restores your mail settings, including Roundcube.
- `csm uninstall --purge` stops if held forwards or mail configuration backups still need your attention.
- If uninstall fails before removing the service, CSM tells you how to restart it or what to check first.

## [4.18.0] - 2026-12-06

### Highlights

- Automatic permanent blocks now last 30 days and renew on repeat offenses. Daily summary webhooks report them under 30-day; update consumers that read permanent.
- Email alerts can trust a private CA or a self-signed relay certificate, and relays on port 465 now use implicit TLS.
- A failed alert email now raises a High finding naming the relay.
- Scans and monitoring cover additional cPanel home partitions. For quarantine and restore there, install the drop-in that `csm doctor` flags.
- Releasing a suspended mailbox now treats it as compromised unless you choose False alarm.
- A Java application running as root that starts a shell, downloader or network tool is now reported.

### Security

- A newly recognized proxy stays protected when admission cannot accept a derived block.
- A restored incident now waits for a new finding that identifies the address as a threat before requesting its next automatic block.
- A shared device's mail login advisory no longer hides a later suspicious login to the same mailbox.
- With `auto_response.dry_run` off, hosts where sshd logs to the journal now block a threat-listed address seen in a recent SSH login.
- When admission enforces blocks, repeated incidents keep CDN edges and proxied visitors protected from long incident blocks, even after a restart.
- Unexplained-root alerts stay Critical after the tracking table fills; only a thread CSM could not record is reported as High.
- A Java application running as root that starts a shell, downloader or network tool is now reported like one running as an ordinary user.
- Scans, real-time monitoring, brute-force detection and forensic snapshots cover additional cPanel home partitions. For quarantine and restore, install the `csm systemd-roots` drop-in flagged by `csm doctor`.
- Forensic snapshots refuse an unavailable account home and keep evidence outside both the current and original home.
- Releasing a suspended mailbox now treats it as compromised unless you choose False alarm, so a returning attacker is flagged again.

### Added

- Email alerts can trust a private CA or a relay's self-signed certificate listed in `alerts.email.smtp_ca_file`, and relays on port 465 use implicit TLS.
- `csm doctor` connects to the alert email relay with the same TLS checks as delivery and warns with the fix when it fails.
- A failed alert email now raises a High finding naming the relay, so the Web UI, history and webhooks show that email is down.
- The Email Queue tab can retry, return, delete or thaw several picked messages at once.

### Changed

- Malware scans now use YARA-X 1.25.0 and produce the same matches with the shipped rules.
- Dry-run forecasts now show each automatic block with its own lifetime instead of cutting it to the default block lifetime.
- With repeat-offender blocks enabled, `csm doctor` now warns when the counting window exceeds the available admission history.
- Automatic permanent blocks now last 30 days and renew on repeat offenses; operator blocks can stay permanent. Daily summary webhooks report them under 30-day, not permanent.

### Fixed

#### Automatic response

- While admission enforces blocks, a disabled automatic response no longer blocks through the older path.
- A threat-listed address seen only in log records older than a day no longer triggers a reputation alert or block.
- A mail login after a few failed attempts now raises a High alert instead of blocking the address or counting as an attack.
- A threat-listed IPv4 address that logged in to cPanel in the last day is no longer challenged or blocked for that listing.

#### Mail

- Alert email through a local relay is no longer sent twice when the relay drops the connection after accepting it.
- A mailbox that sends once a month from the same country, such as a payroll run, is no longer suspended as compromised.

#### Findings

- Findings name the account that owns the affected file, even when their message mentions another account's home.

#### Kernel protection

- The AF_ALG write protection no longer reports or refuses host root, so its kernel crypto use stops raising false Critical alerts.

## [4.17.0] - 2026-12-03

### Highlights

- A new Critical alert, on by default, reports a process that gains root without sudo, su or another legitimate route, the usual sign of a kernel exploit.
- Email alerts through a remote relay now need STARTTLS with a trusted certificate. Enable it before upgrading, or those alerts stop sending.
- Kernel exploit protections now show as off where the kernel cannot run them, as with Ubuntu's default boot settings; `csm doctor` names the setting to change.
- On observe-mode hosts, AF_ALG socket attempts are now reported instead of refused.
- New checks report Java runtimes exposed to Java4Shell, Java applications that start a shell, and hosts where any local user can create user namespaces.
- A new kernel protection reports zero-copy writes into AF_ALG sockets, the Copy Fail exploit path.

### Security

- Server Hardening flags hosts where any local user can create user namespaces, which many kernel root exploits need.
- CSM reports running Java runtimes exposed to Java4Shell (CVE-2026-114938) and names the fixed update and a startup flag that blocks it meanwhile.
- Findings hide credentials in quoted and escaped HTTP headers, cookies and bearer tokens.
- Kernel protection stays active when a livepatch report fails or lists a different vulnerability with a similar identifier.
- Email alerts require verified TLS unless both the configured relay and the connected address are loopback. Enable STARTTLS with a trusted certificate on remote relays.
- Installers and upgrades require release signatures and asset checksums even when newer version numbers contain unusually large components.
- Upgrades reject older releases even when their version numbers differ in length.
- On servers whose kernel cannot run them, kernel exploit protections now show as off, file watchers in automatic mode try their fallback backend, and both say why.
- Existing socket restrictions stay in effect while CSM checks kernel protection.

### Added

- CSM reports a Java application that starts a shell, downloader or network tool, the usual first step after a Java exploit.
- A new kernel protection reports zero-copy writes into AF_ALG sockets, the Copy Fail exploit path, including from root.
- Operators can disable all catalog protections or set how the new write protection responds.
- Status and doctor show each kernel mitigation's mode and explain why it is off or limited to reporting.
- Critical alert when a process gains root without sudo, su or another legitimate route, or the kernel runs a helper from a user-writable file.
- The audit log records the attacker address, the account and mailboxes a finding names, and the reader that saw it. Response replays use them.

### Changed

- On observe-mode hosts, AF_ALG socket attempts are now reported instead of refused, so observe mode no longer changes how the host behaves.

### Fixed

#### Kernel protection

- Repeated AF_ALG socket attempts by one user now raise one alert and a summary per minute instead of an alert per attempt.
- AF_ALG alerts omit executable paths the kernel could not read in full.

#### Automatic response

- Automatic subnet blocks no longer cut off verified search and AI crawlers such as Googlebot, GPTBot or ClaudeBot.

#### Findings

- Site login pages with a "Continue with Google" button are no longer flagged and quarantined as Google phishing.

#### Install and upgrade

- Installers and upgrades stop when they cannot confirm the user is root.
- Removing CSM on cPanel through the CLI or package manager keeps the ModSecurity user configuration that Apache needs to start.

#### Web UI

- The dashboard queue, incident details and ModSecurity tables keep the latest results when earlier requests finish late.
- Applying a saved view now loads exactly its filters on Findings, Firewall and Incidents; the ModSecurity pages no longer offer saved views they cannot restore.
- A failed save of a view or of preferences shows one error with the reason instead of two.
- Double-clicking a copyable value copies the value and no longer leaves "Copied!" in the cell.
- After a failed undo the next undo banner works again, failures say why, and the countdown shows the real time left.
- The / shortcut focuses the visible search box, and g b opens the Firewall blocks view.
- The command palette no longer opens over a dialog or the detail panel, and screen readers announce its selected entry.
- Keyboard focus stays on the pager after a page change, and a link past the last page opens the last page.
- Clicking a toast or the undo banner no longer closes the detail panel.
- Printed pages are stamped in the time zone chosen in preferences.
- A saved table search comes back as typed instead of lowercased.
- The login page and the dashboard keep working when the browser blocks site storage.
- The dashboard priority queue, Challenges and Components cards show a load error with Retry instead of an all-clear when their data fails to load.
- The dashboard priority queue and Settings offer Retry for incomplete replies, and the dashboard keeps the last known daily counts.
- Dashboard day deltas say they compare today with yesterday, and Accounts at Risk links only to accounts that have an Account page.
- The Findings page keeps its page and page size across actions, refreshes and grouping.
- Account scans started from the Findings page wait for the scan to finish instead of timing out.
- Finding details open the exact finding and label check-wide history as such, and partly failed bulk fixes list the reasons.
- The incident Correlated tab loads from timeline links, closing a panel clears its link, and capped timeline searches say so.
- Incident kinds read the same on the Incidents page and the dashboard.
- The incident and account tab lists support arrow keys, and dashboard range toggles expose the selected button to screen readers.
- The firewall IP check shows a temporary subnet block as temporary with the later expiry, and keeps the address's own block reason.
- Firewall unblock, block, allow and whitelist actions confirm their result and show Cloudflare and covering-subnet warnings.
- Firewall activity search and filters query the whole log and match the words the table shows.
- Expires and Score columns sort by value, and Export current view follows the table's search and filters on Firewall, Threat Intel and Email.
- Threat Intel row actions refresh the attackers table and stats.
- The Flush blocked IPs prompt uses a red Flush button.
- Firewall loading spinners and the verified bot editor fields are labelled for screen readers.
- A backscatter flush that removed some messages, or could not confirm the result, no longer reports that nothing changed.
- On the Email page the Suspended count and abuse times stay current, abuse block failures say why, and tooltips show local dates.
- Email lists show their own load error instead of repeating an error toast on every refresh.
- Email forwarders keep their search and filter in the address and name the provider on destination badges.
- ModSecurity counts include only request denies and matches, the header Refresh reloads every list, and capped lists and statistics say so.
- The Rule button in a ModSecurity block opens the rules page filtered to that rule, and the rules table sorts by Enabled and Escalate.
- The Rules page shows Retry when suppression rules fail to load, and Import State is reachable from the keyboard.
- Rules and Cleanup History keep the latest list when refreshes overlap, and Retry keeps old rows and counts off screen.
- Opening an incident from a link preserves the list and its Retry button.
- Performance can turn off PHP error display for sites with commas in their paths.
- The dashboard reports when the browser cannot enable desktop alerts.
- Performance findings use the same severity colours as other pages, and the RAM bar warns at the same level as its number.
- Settings keeps a stored choice that is not in its option list, and save and tentative apply show the server's warnings and errors.
- After a tentative firewall apply signs everyone out, signing in again opens the Firewall settings with the Confirm banner.
- Hardening Run Audit waits for a long audit, and its category headers open from the keyboard.
- The Audit Log shows its entry count, marks a capped list, and shows tooltip times in the chosen time zone.
- The account page and the Quarantine account filter cover every account root, and the account page hides files already restored unchanged.
- Restoring a quarantined file asks as a dangerous action, and its row buttons carry the same icons as Cleanup History.
- A failed DB backup preview shows one error, and the Sessions table matches the other tables.
- Loading placeholders use the same spinner on every page, and load errors are announced to screen readers.
- The sign-in page no longer puts the cursor in the token field on load, so screen readers start with the page heading and any sign-in error.
- Screen readers now name the setting for each value in the firewall configuration summary.

#### Mail

- Hosts without cPanel mail no longer run exim queue reads on every Email page refresh.

## [4.16.0] - 2026-11-24

### Highlights

- Run `csm doctor` after upgrading: SSH, mail and FTP log lines any local user could forge now only alert, and its login sources row shows how to keep blocking.
- The daemon can no longer write its own configuration; settings saved from the Web UI go through a separate sandboxed helper.
- On Apache and cPanel LiteSpeed hosts that read client addresses from a proxy header, the new CSM web peer log lets CSM block direct web attackers again.
- Registry installs between releases are signed and checked, and `csm doctor` flags deploy script copies that still accept unsigned builds.
- Automatic mailbox suspensions need stronger evidence, pause after several in one account, and can be turned off with `auto_response.suspend_mailboxes`.
- Hosts that leave `auto_response.max_blocks_per_hour` unset allow up to 1000 automatic blocks an hour.
- New: scheduled state backups, `csm support-bundle`, Undo on the Server Hardening page, and diff previews for cleanups and virtual patches.

### Security

- Stalwart setup and `csm doctor` refuse forwarded webmail addresses when site code can run as a user the webmail port lock admits, or this cannot be checked. Run `csm doctor` to see what runs as a shared user.
- The daemon can no longer write its configuration directory; settings it saves are written by a separate helper sandboxed to that directory.
- SSH, mail and FTP log lines that any local user could forge no longer trigger automatic blocks, mailbox suspensions or count as customer logins; they still alert.
- FTP findings only alert when logged to files or when a running pure-ftpd server with name resolution disabled cannot be confirmed. Set pure-ftpd's `DontResolve yes` and restart it to keep FTP blocks.
- Registry builds between releases are always signed, the registry installer refuses unverified ones, and `csm doctor` flags deploy script copies that differ from the release.
- State backups skip symbolic links inside the state and rules directories.
- A feed-listed address is excused from reputation blocking only by an IPv4 mail login the mail service recorded in the last day.
- `csm webserver-integration peer-log install` adds the CSM web peer log on Apache and cPanel LiteSpeed; `csm doctor` shows whether it is active.
- With the CSM web peer log, CSM alerts when the web server logs a client address chosen by a local process or an untrusted peer.
- With `auto_response.dry_run` off and the CSM web peer log, proxy-header hosts block direct web attackers, only challenge proxied clients and never block an address they cannot verify.
- With `auto_response.dry_run` off, web findings no longer firewall-block an address the web server took from a proxy header, untrusted PROXY protocol or request data; challenges still apply.
- With `auto_response.dry_run` off, admission now blocks web attackers on nginx hosts that take client addresses only from Cloudflare's header and ranges or trusted PROXY protocol.
- With `auto_response.dry_run` off, a refused address is never blocked by the older path, except proxy-header clients on Apache without the web peer log or on nginx.
- A known CDN edge is never blocked automatically, including when a forwarded header names it or the web server rewrites client addresses.
- Automatic blocks and the Web UI Block button now use only the address a check parsed from its log line, never one quoted in a finding's message.

### Added

- A new `auto_response.suspend_mailboxes` setting, on by default, stops automatic mailbox suspensions while keeping every finding and incident.
- A shell left by a web request that keeps returning after CSM stops it now raises a Critical finding and queues a malware scan of the account.
- `csm support-bundle <path>` packs store diagnostics, the recent service log, redacted configuration and versions into one archive.
- A new `backup` setting has the daemon export its state on a schedule, delete archives past retention, and warn when an export fails.
- `csm clean --preview`, `csm virtual-patch`, `csm db-clean --option --preview` and dry-run virtual patches show the change as a unified diff; `csm clean` also cleans `.htaccess` files.
- The Server Hardening page can undo applied fixes unless the setting changed since; some WHM tweaks must be reset in WHM instead. Fixes applied before upgrading show no Undo button.

### Changed

- Automatic mailbox suspensions on login evidence pause in a hosting account after several in one hour, with one Critical alert; sending abuse always suspends.
- A mail login after a few failed logins no longer suspends the mailbox or holds the account by itself; one after a brute-force run of failures still does.
- Slow failed mail logins from an address that regularly logs in to that mailbox now alert without blocking it, and a later login no longer suspends the mailbox.
- Where syslog goes through journald, CSM reads SSH, pure-ftpd and, with `mail_logs.source: auto`, mail logins from journal entries; `csm doctor` shows each source.
- FTP logins no longer count as known customers in block alerts.
- Hosts that leave `auto_response.max_blocks_per_hour` unset now allow at most 1000 automatic blocks an hour instead of 2000; `csm doctor` warns only below 1000.
- Findings for a removed file written back now say how it came back and that restoring it from the Quarantine page stops CSM removing it again.
- The Server Hardening page leaves fixes that can disrupt a working host unticked and says what each can break; applying a whole section skips them.
- Database cleanup refuses to change a WordPress option without a saved backup, and leaves it alone if the site changed it after the preview.
- `csm webserver-integration` rejects unknown flags, extra words and missing configuration arguments, and honors configuration overrides in both spaced and equals forms.
- JavaScript scans now detect keystroke leaks in modules with import or export attributes, destructured arrow defaults, and statements with semicolons after newlines.
- Malware scans now use YARA-X 1.24.0 and produce the same matches with the shipped rules.

### Fixed

#### Automatic response

- `csm doctor` and the Critical response gaps summary no longer count a refused block of a protected or allowlisted address as a missed response.

#### Mail

- A forward that keeps a copy of the mail no longer counts toward suspending the mailbox unless something else corroborates it.

#### Findings

- Dismissed findings no longer count toward the coordinated attack and shared malware alerts across accounts while they stay unchanged.

## [4.15.0] - 2026-11-20

### Highlights

- With dry run off and the firewall outside observe mode, admission now applies automatic IP blocks. Once it has, roll back no further than 4.14.0.
- Signs of a stolen mailbox now add up per mailbox: CSM suspends it once they do and sends one alert listing the evidence.
- Server Hardening flags hosts where local users can get the kernel SCTP module loaded, a path to root on unpatched kernels.
- The Server Hardening page can apply safe fixes one section at a time.
- Debian and Ubuntu package upgrades no longer stop to ask whether to replace the CSM configuration file.

### Security

- Server Hardening now flags hosts where local users can get the kernel SCTP module loaded, a path to root on unpatched kernels.
- Server Hardening flags password hashes readable by an unrelated group and removes that access when you apply the fix.
- Webmail logins from a new country are now checked like IMAP and POP3 logins.
- Mail sent through webmail can now be traced to a recent login, and sends from a new country count as compromise evidence.
- Provider refusals of an outbound address for its reputation now go to the daily summary, naming the mailbox that sent most of the refused mail as compromise evidence.
- A new Sieve redirect is now found within the hour instead of at the next daily audit, and counts as compromise evidence for its mailbox.
- Authenticated sends as a domain the mailbox's account does not own, or to many recipients at once or within an hour, now count as compromise evidence.

### Added

- Signs of a stolen mailbox now add up per mailbox: CSM suspends it once they do and sends one alert listing the evidence, rather than one per sign.
- `csm stalwart setup` takes the admin password from stdin with `--password-stdin`, and on a terminal asks for a missing login without echoing it.
- Admission status now lists which automatic IP block sources the host's settings let it run.
- The Server Hardening page can apply safe fixes one section at a time, with a checkbox per fix, then re-runs the audit.

### Changed

- With `auto_response.dry_run: false` and the firewall on outside observe mode, admission now applies automatic IP blocks, within the hourly ceiling and free temporary slots.
- Once admission has applied blocks, roll back no further than 4.14.0; older builds keep admission stopped and leave blocking to the legacy path.
- Temporary blocks that admission applies are never promoted to permanent blocks by repeat-offense escalation.
- Automatic block metrics now include the challenge, central and incident IP blocks admission applies, not only scan blocks.
- `finding-stream compare` now reports each daemon run apart and passes the current run once it covers every block source the host's `csm status` lists.
- Mail logins from a new country now go to the daily summary as compromise evidence instead of raising an alert each.
- The Email page Rejects, Sending accounts and Suspended tabs now share the Held mail layout, with a search box and larger pages.
- On a host without PHP, the Web UI hides the PHP settings and the Performance page's PHP cards; PHP running in a container counts.

### Fixed

#### Automatic response

- Admission dry-run status no longer reports the comparison as incomplete after every daemon restart; only lost records mark it incomplete now.

#### Connection alerts

- Knot DNS servers no longer raise connection alerts for their own zone transfers.
- chrony no longer raises connection alerts when it reaches Network Time Security servers.

#### Packages and upgrades

- A package upgrade that loads the kernel's crypto socket modules now raises a warning instead of a HIGH incident.
- Debian and Ubuntu package upgrades no longer stop to ask whether to replace the CSM configuration file.
- Package upgrades stop with a clear error when the main configuration file is missing.

## [4.14.0] - 2026-11-18

### Highlights

- On Stalwart hosts CSM can suspend a hacked mailbox, lift Stalwart's own bans and score senders on its address list. Run `csm stalwart setup` again after upgrading.
- Backup, export, import and restore now refuse a damaged state database instead of crashing or hanging CSM.
- At the temporary block limit, automatic blocks no longer replace an operator's temporary block, and new blocks never go in above the limit.
- After a firewall rollback, temporary blocks end at the time shown.
- Automatic and manual fixes now act only on the file a finding names.

### Security

- Backup, export, import and restore now refuse a damaged or malformed state database instead of crashing or hanging CSM.
- At the temporary block limit, automatic blocks no longer replace an operator's temporary block, and are refused when only those, or blocks saved before 4.10.0, remain.
- Automatic and manual fixes now act only on the file a finding names. Before, some paths led a permission fix to a different file or to none.

### Added

- On Stalwart hosts CSM now suspends a hacked mailbox's sign-ins, listed with Release on the Email page. Run `csm stalwart setup` once to enable it.
- Unblocking an address in CSM on a Stalwart host now also lifts Stalwart's own automatic ban of it, once `csm stalwart setup` has run.
- `csm stalwart setup` now creates the Stalwart API key CSM uses to suspend mailboxes and lift bans, stored in a root-only file.
- On Stalwart hosts, setup adds a spam rule that scores senders on CSM's address list; run setup again after upgrading, and switch the rule off in Stalwart to stop it.
- CSM keeps its address list in Stalwart up to date every 10 minutes and warns when Stalwart's spam filter is off or the list cannot be written.
- `csm doctor` on Stalwart hosts now checks that Stalwart adds spam score to senders on CSM's address list, and warns when it does not.

### Changed

- On Stalwart hosts, spam evidence is no longer recorded for senders already on CSM's address list, or at all while Stalwart's spam filter is off.
- `csm doctor` on Stalwart hosts now checks Stalwart's settings with CSM's own API key, with no admin login needed.
- In dry-run mode, the hourly action log no longer predicts that a block would replace another while the firewall holds automatic blocks with an unproven outcome.

### Fixed

#### Firewall and blocking

- With IPv6 filtering turned off, saved IPv6 blocks no longer cause new temporary blocks to be refused at the temporary block limit.
- At the temporary block limit, a new block now replaces a block still in the firewall or is refused, instead of going in above the limit.
- After a firewall rollback, temporary blocks end at the time shown instead of staying blocked for as long again as the confirmation window was open.
- Saving attack records after a burst of new or dropped addresses no longer takes minutes on slow disks, which had delayed shutdown and `csm threat forget`.

#### Mail

- `csm doctor` on Stalwart hosts no longer warns about Stalwart delivery, DKIM and reverse DNS log lines CSM reads correctly.

## [4.13.1] - 2026-11-18

### Fixed

- Package upgrades, integrity checks and redacted config displays now work when callback secrets are set only in the service environment.

## [4.13.0] - 2026-11-15

### Highlights

- Executables in temporary directories are now always reported. System maintenance such as cPanel updates and kernel installs shows as one warning per work directory.
- Automatic responses now need a local attack before acting on an outside reputation match, and no longer challenge or block addresses in `web_server.trusted_proxies`.
- `firewall.tcp_in_allow` opens one TCP port to listed addresses or ranges. Remove the key from `csm.yaml` before rolling back to 4.12.0, which does not start with it.
- On Stalwart hosts CSM now shows what the spam filter did with inbound mail and which addresses deliver spam. Run `csm stalwart setup` again on hosts set up earlier.
- On Postfix servers Email Security lists rejected mail and sending mailboxes, and servers without cPanel no longer show cPanel-only pages and settings.
- Spam evidence is now bounded: IPv6 senders are tracked per /64, spam-only addresses are forgotten after about seven weeks, and their number is capped.
- `csm doctor` now warns when `auto_response.max_blocks_per_hour` is below 2000, which includes the value of 50 shipped until now. Blocking is unchanged; remove the setting to clear the warning.

### Security

- `csm store import --only=baseline` now rejects archives that would replace the database, and checks the database checksum when the archive carries firewall state.
- Command-and-control connection alerts now name the local socket, user and process, and automatic response forecasts include connections this server opens.
- Central intelligence, incident blocking and subnet or permanent block escalation no longer treat a listed command-and-control server as an attacker; only the C2 check blocks it, when auto_response.block_ips is on.
- Automatic response forecasts now also refuse web findings when an Apache log file is named through a variable CSM cannot resolve.
- Requests and probes for flagged webshells through encoded slashes now count as callers, even when the server returns not found.
- A client seen only through a trusted proxy's forwarded address is no longer firewall-blocked when its challenge times out.
- Automatic responses no longer challenge or block an address listed in web_server.trusted_proxies, such as a proxy in front of cPanel logins.
- Central intelligence and incident responses no longer act on an outside reputation match alone; a local attack from the same address is now required.
- Executables in temporary directories are now always reported, whatever their owner or file name; trusted maintenance is grouped into one warning per work directory.

### Added

- The firewall can open one TCP port to listed addresses or ranges with `firewall.tcp_in_allow`; those sources keep reaching that port while blocked.
- On Postfix servers, Email Security now lists rejected mail and the mailboxes that send mail.
- `csm stalwart setup` now makes Stalwart log the mail its spam filter rejects or discards and reports the filter's state. Run it again on hosts set up earlier.
- On Stalwart hosts the Email page now shows inbound mail delivered, filed to Junk, rejected and discarded by Stalwart's spam filter.
- On Stalwart hosts CSM now records which addresses deliver spam, shown in the Threat page Spam column and in IP lookup.
- `csm doctor` on Stalwart hosts now warns when the spam filter's DNS blocklists get no answers, and says when its classifier is still learning.
- The threat statistics API and the daemon's attack DB log line now show how many records hold only spam evidence.
- The status API now shows whether automatic response admission has completed a turn since the daemon started.
- The Web UI now shows a CSM icon in browser tabs and bookmarks.

### Changed

- On servers without cPanel, the Web UI hides cPanel-only Email Security tabs, cPHulk actions and settings, and shows Email Security only when a mail server runs.
- Spam evidence about IPv6 senders is now recorded and listed per /64 network, so a sender rotating addresses builds one score. Older per-address IPv6 scores fade out; new verdicts count toward the /64.
- CSM now forgets an address known only for spam once its evidence has faded, about seven weeks after a single message, instead of keeping it 90 days.
- CSM now caps how many addresses it remembers only for spam, dropping single-message evidence from the most crowded network first and raising a warning when it does. The cap has no setting; hosts already over it drop their weakest evidence.
- New installs leave `auto_response.max_blocks_per_hour` unset; hosts that set it keep their value, and `csm doctor` warns when it is below the admission default of 2000.
- A negative `firewall.deny_temp_ip_limit` still means no limit, and config validation and `csm doctor` now warn about it.
- `csm restore` and `csm store import` now need `--force` to put back a backup older than this host's live admission ledger; other hosts are unaffected.

### Fixed

#### Firewall

- On newer kernels CSM no longer reports its firewall rules as modified, or its port locks as missing, when nothing changed.

#### Realtime protection

- After a burst of renames, realtime protection rechecks only watched locations, so unrelated system directories no longer slow the recheck of sites.

#### Web server

- On nginx servers CSM now refreshes its challenge snippet after an upgrade instead of leaving it stale with a configtest warning.

## [4.12.0] - 2026-11-13

### Highlights

- Realtime protection removes more webshells on its own: shells that run commands from the request body, files cleaning would empty, and files planted at WordPress core or plugin paths.
- When a file CSM removed comes back, CSM alerts and responds again, and with process killing on it stops the writer and shell loops left by web requests.
- Challenge pages now work on HTTPS sites on cPanel and on Apache without cPanel. Run `csm webserver-integration upgrade` once if `csm doctor challenge` warns about sites.
- Visitors who pass a challenge are no longer hard-blocked after they leave, and passes are logged and counted.
- Stalwart mail servers are supported: CSM detects password guessing, stolen logins and hacked mailboxes, and `csm stalwart setup` prepares the server.
- A cracked mailbox password now suspends that mailbox's logins and outgoing mail under auto-response; the Email page lists suspensions with a Release button.
- CSM is built with Go 1.27.4.

### Security

- Challenge pages now also appear on HTTPS sites on cPanel servers. Run csm webserver-integration upgrade once if csm doctor warns about HTTPS sites.
- Challenge pages now work on Apache servers without cPanel after the setup steps, and doctor warns about sites missing challenge coverage.
- Realtime PHP alerts that cannot be confirmed now get the scheduled scan's verdict right away, so a Critical file is removed within moments.
- Realtime protection now quarantines PHP shells that run commands from the raw request body or sit after a backtick command, and scans report more of their variants.
- Files that cleaning would leave empty, and files planted at WordPress core or plugin paths their release does not ship, are now quarantined instead.
- A file CSM quarantined or cleaned now raises a Critical alert and gets the same response again when it comes back, including after a restart.
- With process killing on, CSM now stops a process that writes back a file it removed, when a web request started it or it runs detached.
- CSM now reports processes a web request left running in the background, and stops shell loops among them when process killing is on.
- Realtime protection now checks files renamed or hard-linked into a site, where the kernel supports it.
- CSM reports recent requests to suspected webshells, including removed files, and summarizes widely requested content without naming individual clients.
- New and changed PHP files anywhere in a site, including WordPress core folders and links, now take priority in scheduled content scans.
- Scheduled PHP scans keep earlier alerts when a file cannot be read.
- A mailbox whose password is cracked by brute force now has its logins and outgoing mail suspended under auto-response; a cracked cPanel account password holds the account's outgoing mail.
- IMAP and POP3 password spray alerts now count upper and lower case spellings of a mailbox as one target.
- Mail subject credential alerts now detect credentials after quoted text and ignore matching text elsewhere in the message.
- High mail volume alerts and the Web UI top senders list now count senders with quoted addresses and no longer count delivery failures as sent mail.
- Request text in ModSecurity logs can no longer change an alert's rule, site or attack confidence, so attackers cannot dodge repeat-offender firewall bans.
- Crafted or malformed cPanel session log entries can no longer fake or hide logins and password changes.
- Realtime WHM login alerts and the tokenless WHM request alert for CVE-2026-41940 now fire on the lines cPanel writes to its own access log.
- A user name containing a quote can no longer hide a cPanel or WHM request from realtime alerts.
- Alerts and reputation checks for requests through cPanel service subdomains no longer block, score or exempt the unverified client address cPanel logged.
- cPanel API failure alerts now cover every API and token endpoint, including encoded requests, and no longer count page requests from expired cPanel or webmail sessions.
- cPanel API failures answered with 403 now alert even right after the account password changes.
- A dismissed malware finding now alerts again when the file's content changes, and a dismissal is refused when the file changed after the page loaded.
- `.htaccess` checks now report suspicious handler extensions listed after a `#` on the same line, which Apache still applies.
- CSM now raises a High alert while it skips unusable trusted proxy entries.
- CSM is now built with Go 1.27.4, which fixes a crash in HTTP servers that limit request body size.

### Added

- On Stalwart mail servers CSM now reads Stalwart's log to detect password guessing, stolen logins and hacked mailboxes, and blocks addresses Stalwart bans; map other listener ports in stalwart.ports. Run csm stalwart setup to see failed logins.
- New `csm stalwart setup` command prepares a Stalwart server: it logs failed logins, makes Stalwart's bans expire with CSM's blocks, and trusts webmail addresses behind CSM's port lock.
- csm doctor warns when Stalwart trusts forwarded webmail addresses without CSM's port lock, and checks Stalwart's settings when given the admin login.
- The Email page has a Suspended tab listing the mailboxes and accounts CSM suspended, with their live status and a Release button.
- The firewall can limit which local users may connect to a port on this host; set it in firewall.local_port_locks.
- Challenge passes are now logged and counted in the challenge stats.

### Changed

- ModSecurity repeat-offender alerts now include the rule, message and site of the request that triggered them.
- Account-wide outgoing mail holds now appear in the action log with the command that releases them.
- Automatic response forecasts refuse web findings when Apache, nginx or LiteSpeed rewrites logged client addresses or CSM cannot read that setting, and `csm doctor` reports it.
- Omitted backdoor port and SMTP sender lists now use packaged defaults; explicitly empty lists stay empty.

### Fixed

#### Challenges

- Visitors who pass a challenge are no longer blocked or named in distributed attack alerts for requests they already answered.
- Certificate validation requests are no longer sent to the challenge page.

#### Scanning

- Ordinary PHP files, such as WP Toolkit and translation files, no longer raise suspicious file alerts for a word inside their names.
- Japanese SEO and post spam alerts no longer fire on ordinary words that contain a spam keyword, such as in plugin translation files.
- Deep scan findings for files that were rechecked and found clean now clear on large servers instead of staying listed indefinitely.

#### cPanel logins and alerts

- API-created cPanel sessions and logins from the server itself no longer raise account hijack alerts or count toward multi-address login alerts.
- cPanel login checks now read session logs written without a time zone, so logins and multi-address logins on those servers are reported.
- Realtime cPanel login alerts no longer report logins from the server itself or entries without a client address, matching the scheduled scan.
- cPanel, WHM and webmail access alerts no longer fire on text in referers or user agents, and webmail alerts count only login attempts.

#### Mail

- Outbound mail from Stalwart's service account, or from users listed in `firewall.smtp_allow_users`, no longer raises a High direct SMTP egress finding.
- BPF enforcement no longer blocks outbound mail from users listed in `firewall.smtp_allow_users`.
- Restoring a mail message quarantined from a phishing finding now returns the whole message to the mail queue instead of failing, and a failed restore can be retried.
- On servers whose Exim log adds a time zone or process ID, the deferral report now lists deferrals and outbound mail checks see delivered messages and real send times.

#### Web server and settings

- On nginx hosts, `web_server.config_dir` now also sets where CSM reads the nginx configuration, as documented.
- The web server hardening audit reads Apache continuations, section comments and include names correctly, and warns when its configuration cannot be read completely.
- Settings saves no longer fail when the edited setting is left blank in the configuration file.

## [4.11.0] - 2026-11-10

### Highlights

- Security fixes harden CMS database scans, PHP webshell and phishing detection, mail checks, unban requests and challenge admin sessions.
- `trusted_proxies` entries that cover every address or an address of this host are no longer trusted; `csm validate` and `csm doctor` warn about them.
- PrestaShop shops are now scanned for injected script and new or promoted SuperAdmins.
- A finding cleared by Fix, Re-check or a rule update now alerts again if the same detection returns.
- Mail that crashes or stalls the attachment unpacker is now deferred instead of delivered unscanned, even with `email_av.fail_mode: open`.
- Automatic response forecasts refuse HTTP, cPanel and IP reputation findings from known CDN and website firewall edges.
- `csm scan --full` with `--wait` or `--report` exits with status 3 when a scan did not cover everything.

### Security

- With `web_server.trusted_proxies` or `challenge.trusted_proxies` set, HTTP checks no longer count requests against a trusted proxy whose forwarded header is missing or unreadable, and read past further trusted proxies in it.
- A `web_server.trusted_proxies` or `challenge.trusted_proxies` entry covering every address is no longer trusted: visitors cannot forge their address through it, and forwarded requests count against nobody.
- Addresses of this host in `challenge.trusted_proxies` are no longer trusted, so local accounts cannot pose as visitors; the challenge page refuses requests through them, so use the challenge socket.
- Joomla, Drupal, Magento and OpenCart re-checks look at every site on the account with its own database login, so a clean main site no longer clears another site's finding.
- Joomla, Drupal, Magento and OpenCart database scans and re-checks now catch script tags split by a tab or line break in the stored value.
- Joomla, Drupal, Magento and OpenCart scans keep checking the remaining tables when one table returns too many rows, so a flood of rows no longer hides an injection.
- A finding cleared by Fix, a performance fix, Re-check or a rule update now alerts again if the same detection returns.
- PHP and phishing checks now read `${'_POST'}` and `$GLOBALS['_POST']` as request input, so these spellings no longer hide a webshell or phishing kit.
- `challenge.verified_session` no longer issues admin sessions to this server's own addresses, so local accounts cannot guess `admin_secret` from loopback.
- Mail that crashes, exhausts or stalls the attachment unpacker is now deferred instead of delivered unscanned, even with `email_av.fail_mode: open`; observe mode still delivers it.
- A remote sender can no longer get a hosted mailbox reported as compromised through the wording of an email subject.
- The per-account PHP mail volume alert now counts each account's real outbound mail, and an email's subject or sender can no longer raise it.
- A crafted Message-ID can no longer hide or invent recipients in the stolen-mailbox and PHP mail volume checks.
- An unban request for one address no longer lifts a subnet block an operator added, and says when the address stays blocked or a subnet cannot be removed.

### Added

- PrestaShop shops are now scanned for injected script in settings, pages, products and categories, new back-office employees and new or promoted SuperAdmins (Critical); turn off with `disabled_checks: [db_content_prestashop]`.
- The challenge server can listen on a Unix socket that only your proxy's group can open, for a proxy on the same host.
- Admission refusal summaries explain missing address attribution, clients behind a trusted proxy and later refusals of queued responses, including disabled responses and lost queue positions.

### Changed

- HTTP checks and the challenge server now trust proxies listed in either `web_server.trusted_proxies` or `challenge.trusted_proxies`, and the challenge server refuses overlong forwarded chains.
- `csm validate` and `csm doctor` now warn about empty, unreadable or catch-all `trusted_proxies` entries, which CSM skips, and Settings refuses to save them.
- An address of this host listed in `web_server.trusted_proxies` is no longer trusted, so requests through a local proxy count against nobody; `csm validate` warns about such entries.
- `csm scan --full` now scans images last, and `--wait` and `--report` exit with status 3 when a scan did not cover everything, including skipped oversize files.
- New hosts set up with `csm install` now start from the packaged config, so they filter IPv6 and match the package's alert and detection settings.
- Automatic response forecasts refuse HTTP, cPanel and IP reputation findings from known CDN and website firewall edges, including networks in `thresholds.http_asn_crawl_reverse_proxy_asns` when the ASN database is loaded.
- Automatic response forecasts now include scheduled security scans, Exim history, IP reputation findings with recent local sightings and SMTP password sprays seen in a Postfix mail log.
- Automatic response forecasts reject unverified PHP relay addresses and never read a trusted proxy as the client; previews reject subnet targets from checks that only attribute single addresses.

### Fixed

#### Scanning

- Joomla, Drupal, Magento and OpenCart scans skip suspended accounts, so their checks complete again and earlier findings for those accounts clear on the next scan.
- JavaScript served through PHP no longer raises a Critical WSO or FilesMan webshell alert because a variable name contains "filesMan".
- Goto-obfuscated PHP, the shape licence-protected commercial modules also ship, is now reported for review instead of quarantined the moment it is written.
- Framework classes that handle admin uploads no longer raise Critical dropper alerts.
- JavaScript scans with widespread analysis failures use less memory, report truncated coverage details, and keep earlier detections visible.
- Realtime scanning skips files CSM already moved to quarantine, so a quarantine no longer logs a refused response or counts twice against the automatic response limit.

#### Mail

- Phishing sent from hosted accounts is now reported, stays open while still queued, and can be quarantined from its finding.

#### Blocking and challenges

- Realtime web, ModSecurity and cPanel API checks and the ModSecurity audit scan no longer block, score or report configured trusted proxies; informational events stay visible.
- Dry run no longer removes automatic subnet blocks from the firewall when the daemon starts.
- Scan findings no longer produce duplicate termination attempts or action log entries, including when termination fails or is refused.
- Incident correlation now follows `reputation.whitelist` changes on reload, and matches IPv6 entries however the address is written.
- Addresses the firewall never blocks, such as `firewall.infra_ips` entries and infra hostnames, are no longer sent to the challenge page.
- `csm doctor challenge` no longer fails the gate check, or asks for listener TLS and the port gate, behind a remote trusted proxy or the challenge socket.

#### PHP Shield

- PHP Shield no longer logs an `open_basedir` warning on every request to sites whose PHP pool cannot see the account's home folder.
- Re-running `csm enable --php-shield` or `csm install --php-shield` keeps your edited PHP Shield config; update its allowed IPs by hand after changing `infra_ips`.

#### Install and system

- Audit rules now load in full on servers without cPanel, so cron, account, temporary-folder execution and CSM tamper watches work there.
- Log rotation no longer skips CSM's own logs on servers installed from the package.

## [4.10.2] - 2026-11-08

### Highlights

- Crafted mail logins, FTP logins and web requests can no longer get unrelated addresses blocked.
- Scheduled scans see ModSecurity denials only in error logs CSM knows; list custom error logs in `modsec_error_log` or `web_server.error_logs`.
- `challenge.trusted_proxies` now accepts CIDR ranges, and visitors behind trusted proxies can no longer obtain challenge passes for other addresses.
- Ordinary server errors no longer appear as ModSecurity attacks or trigger false blocks.
- The malware scanning engine moves to YARA-X 1.23.0; shipped rules compile and match as before.

### Security

- An attacker can no longer get an unrelated address blocked, or exempt its own address from reputation blocks, through crafted mail login attempts.
- An attacker can no longer get an unrelated address blocked, or shown as the attacker in the Web UI, through crafted web requests that ModSecurity denies.
- An attacker can no longer get an unrelated address blocked through crafted FTP login attempts.
- Visitors behind trusted proxies can no longer obtain challenge passes for unrelated addresses or shared proxies.
- Crafted web requests can no longer hide ModSecurity denials from scheduled error-log scans; list custom error logs in `modsec_error_log` or `web_server.error_logs`.
- A hosted site can no longer get its visitors blocked by writing fake ModSecurity messages to the server logs.

### Changed

- The malware scanning engine moves to YARA-X 1.23.0, which fixes crashes on some third-party rules; shipped rules compile and match as before.
- Go dependencies are updated to their current releases.

### Fixed

#### ModSecurity and challenges

- `challenge.trusted_proxies` now accepts CIDR ranges, as documented.
- ModSecurity detections now name an IPv6 client by its own address on Apache and Nginx hosts.
- Ordinary server errors no longer appear as ModSecurity attacks or trigger false blocks.

#### Blocking and alerts

- Admission status lifetime counts now include responses refused or dropped before they reached the queue.
- Known-customer block emails no longer list a compromised mail or FTP login that caused the block, even when the block comes later.
- The known-customer block email now says that allowing an address trusts it on every port.
- A file quarantined by realtime protection no longer raises a second Critical self-deleting dropper alert.

#### Web UI and configuration

- The Performance page shows n/a for Redis when CSM cannot read it, and the API and MCP tool return null instead of zero.
- Reloading CSM no longer causes a false tamper alert after a config edit that changes no setting, or after a reload that fails partway.
- A config reload during a Web UI settings save no longer overwrites the saved settings.

## [4.10.1] - 2026-11-07

### Security

- PHP relay detection now counts form mail arriving through Amazon CloudFront, Fastly and BunnyCDN by default.

## [4.10.0] - 2026-11-07

### Highlights

- Alert email and the alert webhook now send each finding once, and attacks CSM already handled move to one daily summary that replaces the hourly block digest email.
- An automatic block that hits an address with a recent customer login now alerts at once, so you can release a real customer.
- The setting that hid alerts for blocked addresses is removed and ignored; `csm doctor` warns until you delete it from the config.
- Mail login spray detection for SMTP, IMAP and POP only reports until you switch on blocking.
- Detection of bots abusing website forms only reports until you switch on challenges.
- The firewall now drops incoming IPv4 TCP packets that carry IP options, which blocks the CVE-2026-98432 attack on unpatched kernels.

### Security

- The firewall now drops incoming IPv4 TCP packets that carry IP options, which blocks the CVE-2026-98432 attack on unpatched kernels.
- FTP log text crafted to look like a successful login no longer counts as one.
- PHP relay detection no longer lets forged forwarding headers split one script's mail history or trigger false multi-script abuse alerts.
- PHP relay detection now attributes mail to the server-observed address when the mail header lists more than one address.
- Mail login tracking no longer attributes incomplete or ambiguous log identities to a mailbox.
- Successful mail logins no longer excuse earlier attacks against other mailboxes or downgrade their compromise alerts.
- Mail subjects or greetings made to look like failed logins or rejected recipients no longer block a sending server, raise alerts or count as failed logins.
- Repeated logins with a cracked mail password no longer restore trust or exempt later password guessing from blocking.
- IMAP or POP logins during a mail backend outage no longer earn the standing that keeps an address from brute-force blocking.

### Added

- SMTP, IMAP and POP login protection catches slow password sprays across many sources and days, including logins to missing mailboxes, and forgives mistyped addresses; it only reports until switched on.
- Mail login sprayers stay blocked longer and are blocked again on return; customer unbans keep failure history, while operator releases and flushes clear it.
- CSM now alerts at once when an automatic block hits an address with a recent customer login, and one stale mail password no longer raises compromise alerts.
- CSM now reports bots that abuse website forms to mail strangers and names the form to fix; once switched on, it also challenges them.
- Support agents can read status, findings, mail, firewall and WAF data over a read-only MCP endpoint, off by default, that uses its own tokens on the Web UI port.
- Findings now warn when spam source reports wait because the list of shared mail services cannot be refreshed.

### Changed

- Alert email and the alert webhook now send each finding once, and attacks CSM already handled arrive in one daily summary that also replaces the hourly block digest email.
- The setting that hid alerts for blocked addresses is removed and ignored; doctor warns until you delete it from the config.
- CSM now starts when email and webhook alerts are both off; findings then show only in the Web UI and API.
- Forged mail that fails the sender domain's DMARC reject policy now lands in the Spam folder more often.
- Dry-run forecasts show new attacks rotating out older equal-priority blocks, and status and diagnostics show rotations, waits and scope shares.
- Admission previews and dry-run forecasts cap block lifetimes at the configured expiry, or at a replaced forecast block's end for returning addresses, and settings help states shipped limits.
- When spam learning stops because its records disagree with its storage, the CSM log now says what disagreed.

### Fixed

#### Email and antispam

- Legitimate bulk and transactional mail is less likely to be marked as spam when listed on URIBL's grey list.
- Antispam no longer overrides spam weights you set yourself in rspamd.
- Spam learning no longer stops for every report when rspamd hashes one learned message differently; only that message's learning is dropped.
- Mail from large shared services such as Gmail no longer crowds other senders out of spam source detection on busy hosts.

#### PHP relay detection

- PHP relay detection keeps its proxy exemptions when a policy file update is invalid.
- PHP relay detection now skips visitors arriving through Cloudflare and known payment services even when no policy file is installed.

#### Automatic response

- Admission previews and dry-run forecasts no longer start a new attack episode early when the system clock jumps forward.

#### Tools and CLI

- Doctor no longer reports CSM's own scan workers as CloudLinux cages missing the PHP Shield event mount.

[4.10.2]: https://github.com/pidginhost/csm/compare/v4.10.1...v4.10.2
[4.10.1]: https://github.com/pidginhost/csm/compare/v4.10.0...v4.10.1
[4.10.0]: https://github.com/pidginhost/csm/compare/v4.9.0...v4.10.0
