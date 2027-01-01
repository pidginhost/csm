# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases before 4.20.0 are archived: [4.10 to 4.19](docs/changelog/4.10-4.19.md), [4.0 to 4.9](docs/changelog/4.0-4.9.md), [3.40 to 3.43](docs/changelog/3.40-3.43.md), [3.30 to 3.39](docs/changelog/3.30-3.39.md), [3.20 to 3.29](docs/changelog/3.20-3.29.md), [3.10 to 3.19](docs/changelog/3.10-3.19.md), [3.0 to 3.9](docs/changelog/3.0-3.9.md), [2.x](docs/changelog/2.x.md).

## [Unreleased]

### Highlights

- Dry run now also holds quarantine, cleaning, process, permission, WP-Cron and database changes. If your server relies on them, set `auto_response.dry_run: false` and reload.
- If PHP Shield is on, it can start blocking requests on PHP from Debian, Ubuntu, RHEL-family and Remi packages. Before upgrading, allow its directory in `open_basedir`.
- On Debian and Ubuntu servers with the PAM hook, run `csm pam install` once after upgrading, so system updates no longer break cron jobs and password logins.
- Before a package downgrade, stop CSM and run `csm store prepare-downgrade`, or the older version can miss your latest blocks and allows.
- GeoIP lookups and updates now need root and systemd, and stop working on RHEL 8 with SELinux enforcing. Country blocking keeps its current lists there.
- With automatic quarantine on, CSM now quarantines more PHP web shells, droppers and WordPress plugins that create a hidden administrator.
- CSM now checks WordPress plugins, Composer packages and npm packages against daily advisories by default and emails critical alerts for active plugins.
- Travel, satellite or in-flight internet and Outlook's cloud sync no longer suspend a mailbox only because it was used from two new countries.

### Security

#### Malware and file changes

- With automatic quarantine on, CSM now quarantines WordPress backdoor plugins that create a hidden administrator. Delete the unknown administrator yourself.
- With automatic quarantine on, CSM now quarantines more PHP web shells and droppers that match its shipped YARA rules. Plugins that only store malware signatures stay in place.
- CSM now reports small web shells that run a function or shell command chosen by the visitor, and quarantines them when automatic quarantine is on.
- CSM catches more web shells in large PHP files and leaves uncertain matches for review without quarantining the file.
- PHP content checks now report a web shell at the end of a large file, also after a long string, a comment or any heredoc.
- PHP content checks now read files in any text encoding.
- CSM reports more `.htaccess` rules that send only search engine crawlers to another site.
- The priority PHP scan catches files changed during a clock correction across a container restart.
- CSM now checks the address of a served WordPress site even when an unused copy shares its database.
- Sensitive file alerts keep the right file name and writer through replacements, swaps and link changes, and tell control panel changes from others.
- CSM reports users' own crontab edits at the next refresh and identifies who changed other sensitive files at the same time.
- Realtime protection now checks files moved or linked into sites and temporary folders on the root disk, and `csm doctor` lists folders it cannot watch.

#### PHP Shield

- PHP Shield now also blocks scripts that copy, pad or pipe a function name from the visitor before calling it.
- CSM keeps security plugins active when it cannot confirm that PHP Shield will load them on every PHP version.

#### Mail

- Mail filter checks now also report filters that send a copy of incoming mail outside in a new message or an automatic reply.
- Forwarder checks now read the lists that aliases include and report external addresses and commands in them. Review any include reported as unchecked.
- Mail scanning no longer mistakes text that the mail server stores with a queued message for its headers.
- After a restart, old mail no longer triggers another suspension, and new abuse still counts after a clock change or a release outside CSM.

#### Login attacks

- CSM keeps separate PAM login failures distinct across container restarts even when their timestamps match.
- In containers, CSM only alerts on FTP failures until it can confirm that pure-ftpd read the current settings.

#### GeoIP, upgrades and exports

- GeoIP updates and lookups now require root and systemd, with database parsing under an unprivileged account. They do not work on RHEL 8 with SELinux enforcing.
- Standalone upgrades no longer wait for or stop unrelated programs that look like the CSM daemon.
- Exports leave your previous backup and saved state intact if the destination is unsafe or the archive cannot be built.
- Nginx configuration errors in CSM no longer expose directive values.
- Install and deploy instructions now download scripts to a new private folder and run only a complete copy you reviewed.

### Added

- CSM checks WordPress plugins, Composer packages and npm packages against daily advisories by default and emails critical alerts for active plugins. Set a public key for custom mirrors.
- PHP Shield now covers web PHP from Debian, Ubuntu, RHEL-family and Remi packages, including versions installed later. Before upgrading with it enabled, allow its directory in `open_basedir`.
- `csm action undo <id>` reverses a firewall change if nothing about its target changed since; `csm actions` shows the IDs.
- Backups and store exports keep the history of firewall changes, and after a crash CSM tells you whether an interrupted change took effect.
- `csm doctor` warns when the PAM hook makes the server refuse correct passwords, or could after a system update.
- The daily summary counts each mailbox's first use of satellite, in-flight or Outlook networks without suspending mail or blocking addresses.
- A public advisory page now lists CSM security problems with severity, affected and fixed versions, and what to do. Release pages link to it.

### Changed

- Dry run now also previews file, process, permission, WP-Cron and database responses instead of making the change. To keep them active, set `auto_response.dry_run: false` and reload.
- A downgrade now checks that the older version keeps your blocks and allows. For package downgrades, stop CSM and run `csm store prepare-downgrade` first.
- If an automatic rollback cannot keep your blocks and allows, CSM stays stopped, its firewall rules stay active and it prints what to run.
- `csm store import --only=baseline` no longer changes blocks and allows, and `--only=firewall` is refused. Use a full import to restore them.
- Stop CSM before editing its saved blocks and allows by hand. A running CSM overwrites the edit.
- CSM warns when a firewall change or restart took effect but its log record is still pending.
- The CSM packages now recommend `nftables`, which `csm firewall apply-confirmed` and its rollback need on minimal servers.
- `csm disable --php-shield` now reports an error when a drop-in file still enables PHP Shield. Set it to false in that file.
- CSM reports each new mailbox country once across logins and sends, even when the activity spans midnight.
- While GeoIP lookups do not work, CSM reports cPanel logins from countries in `trusted_countries`.

### Fixed

#### Firewall and blocking

- CSM no longer sends a critical alert every minute when two detections block the same address within seconds.
- Restarting a container or resetting the saved clock no longer delays automatic blocks or ends temporary blocks early.
- During a GeoIP outage, CSM briefly holds automatic web blocks that could hit a CDN edge and lists the addresses in the log.
- GeoIP reloads keep the latest locations, and updates leave unrelated files in the database folder alone.

#### Backups and saved state

- Damaged firewall data no longer means starting without blocks and allows when CSM can restore them from its copy. A critical alert says so.
- Backups and interrupted restores keep firewall blocks, allows and expiry times together with the matching admission history.
- A firewall change in progress can no longer overwrite the blocks and allows restored by a rollback.
- Backups and restores stop if the firewall database contains damaged address lists, an invalid clock or an unsupported format.
- A clean stop preserves the latest firewall changes for older versions, and CSM warns if the lists or clock fall behind.
- After an interrupted export, CSM reclaims temporary database copies at startup and leaves similarly named files alone.
- Compaction now leaves the state database and any previous preview untouched when it finds damage.

#### Mail and mailboxes

- Travelling, satellite or in-flight internet and Outlook's cloud sync no longer suspend a mailbox only because it was used from two new countries.
- After you release a mailbox, mail from a webmail session opened before the release no longer counts that old login as new evidence.
- Mailbox alerts now follow the times in the mail logs and keep new incidents separate from released ones.
- During short GeoIP interruptions, CSM no longer attributes webmail sends to a previous login.
- Mail alerts report the same local delivery for every recipient of a large mailing list.
- CSM no longer reports an empty mail queue or confirms removals when it cannot read the queue.

#### Logins and logs

- On Debian and Ubuntu, system updates no longer break cron jobs and password logins on servers with the PAM hook. Run `csm pam install` once.
- On a quiet server, a mail, SSH, FTP or haproxy journal entry is no longer sometimes held back until another program logs something.
- After a reboot and a clock correction, CSM no longer counts journal entries twice or misses new login attempts while catching up.

#### Malware scans and findings

- CSM reports watch folders whose paths are too long to open any file inside.
- Realtime protection no longer checks the same file twice when its hard link count changes during a lookup.
- CSM no longer raises critical malware alerts for the public PHP developer tools PHPStan, ApiGen and Deployer.
- CSM quarantines fewer clean large PHP files whose strings or page text near the end only look like a web shell.
- CSM no longer quarantines plugins just for checking a callback or letting visitors choose between fixed commands.
- CSM no longer pairs crawler checks with unrelated redirects in other sections.
- One domain name that CSM cannot decode no longer keeps fixed findings listed on every account, and the scan warning now names the domain.
- Older WordPress plugin findings now clear when their site checks clean, even if CSM cannot read another site.
- In dry run, the action log lists each package permission fix once a day instead of at every scan.

#### PHP Shield

- PHP Shield lets more legitimate requests through when plugins store callbacks for later or reuse names in separate functions.
- Enabling or disabling PHP Shield restarts all affected PHP-FPM services that share their settings.
- With SELinux enforcing, requests that PHP Shield blocks under PHP-FPM now raise findings.
- CSM restarts only PHP-FPM services it can confirm belong to the host.
- `csm doctor` no longer warns about PHP-FPM in containers or CSM's own download workers, and counts PHP-FPM pools that load PHP Shield themselves.

#### Web server and ModSecurity

- With SELinux enforcing, CSM now detects ModSecurity on Apache and Nginx and installs its rules, and web server configuration errors show their reason.
- If configuration reports are missing, unclear or inconsistent, CSM keeps working ModSecurity rules and retries at the next check.
- CSM no longer reports valid nginx configurations with empty map keys or empty MIME types as malformed.

## [4.26.0] - 2026-12-30

### Highlights

- With `permblock` on, an address that keeps coming back can now get a 30-day block with default settings. If your config still sets `permblock_interval` to `24h`, follow the advice from `csm doctor`.
- With `netblock` on and `mail_spray_mode: enforce`, mail password spray blocks now count toward blocking an IPv4 subnet, unless a known customer uses it.
- A suppression rule that mutes a whole mail check now also stops its mailbox suspensions and outgoing mail holds. Review these rules before upgrading; new rules can name one mailbox or domain.
- A suppression rule now also stops quarantine and other automatic changes for the findings it mutes, while address blocks continue. Review rules that mute a whole check.
- Suppression rules no longer stop abuse reports. If you send reports, put addresses you want left out on the allow list.
- Abuse reports now also cover webmail attacks, mail server bans and mailbox logins after password guessing. Web firewall attacks stay out until you add `web_attack`.
- If sites run on Apache's PHP module, run `csm enable --php-shield` after upgrading so accounts cannot replace PHP Shield.

### Security

#### Suppressions and automatic response

- Suppressed mail findings no longer suspend mailboxes or hold outgoing mail, also when you add the rule while the response is pending. Check existing rules that mute a whole mail check.
- Suppressed findings no longer trigger quarantine, loader removal or virtual patches, while other checks can still protect the same file.
- Suppressions saved during a scan or while alerts are queued can stop pending file, process and database changes, including hardening audit repairs.
- While suppression rules are unreadable, automatic responses to file, process, database and some mail findings pause with an hourly warning.
- CSM retries pending preload checks once it can read suppressions again.
- Muting alerts for one site no longer hides alerts about other sites hit by the same scanner.
- Muting a compromise alert no longer keeps login standing on the mailbox, and no longer removes customer standing from its addresses.
- Scan previews leave kernel hardening settings and web firewall files unchanged.

#### Blocking and login attacks

- With `permblock` on, addresses that resume attacks after each block now qualify for longer blocks by default. Follow the advice from `csm doctor` if your settings prevent longer blocks.
- A burst of blocks from one kind of attack no longer holds up blocks for other attacks.
- An address that guessed or cracked mail passwords no longer gains customer standing from a later mail, webmail or cPanel login.
- Webmail sessions opened on someone else's behalf or without a valid login time no longer excuse addresses from reputation checks.
- IMAP and POP3 compromise alerts now cover alternate cPanel logins and respect disabled brute-force limits and alert quiet periods.

#### Mail queue

- Removing a PHP script exemption no longer freezes mail from a released hold when the script exceeded several limits.
- After a restart or a pause, CSM freezes queued mail only for eligible scripts still over their sending limit.

#### Malware and file changes

- CSM reports the last suspicious file change after the cooldown and keeps protecting identical copies without repeating the notification.
- File alerts held during startup respect dismissals, and past quarantine decisions no longer block PHP checks on newer writes.
- After restart, queued file rewrites respect newer dismissals and baselines without duplicating alerts in history.
- Concurrent edits during website configuration cleanup no longer pause automatic file protection for other accounts.
- PHP scans now report downloaded text used to define a function's parameters as well as its body.
- JavaScript scans follow computed keyboard event names and flag possible gaps when object conversions or class methods could expose keystrokes.

#### PHP Shield

- PHP Shield blocks more web shells that let a request choose which PHP function runs.
- Accounts can no longer replace PHP Shield on sites served by Apache's PHP module when the lock is enabled.
- CSM explains why it cannot disable PHP Shield on Apache and keeps registered security plugins active.

#### CMS and databases

- CMS scans and rechecks follow operator links to account homes while keeping customer links within the account.
- Database scans and rechecks now cover nested CMS sites under both panel and account document roots.
- CMS findings keep the correct account on newly mapped volumes and stay open while a site alias is unreadable.
- CSM still reports new CMS administrators after a database host spelling change, even when older administrator lists disagree.
- WordPress scans list affected Elementor post IDs and rate scripts from suspicious hosts more severely than scripts from other unfamiliar hosts.
- Unreadable CMS settings now affect only the checks for that CMS at that site.

### Added

- Suppression rules for mail checks can name one mailbox or domain, so a false positive can be muted without affecting other mailboxes.
- CSM can report web attack sources to abuse collectors. Add `web_attack` to the report classes to turn it on.
- Fedora Server has an experimental signed RPM repository and DNF5 security update checks.
- CSM recognizes Oracle Linux, Amazon Linux 2023 and compatible derivatives using their own distribution IDs and support dates.
- Fedora and Oracle Linux hosts get a warning when a newer installed kernel, including Oracle's Unbreakable Enterprise Kernel, waits for a reboot.

### Changed

- With subnet blocking on, mail password spray blocks now count toward blocking an IPv4 subnet unless a known customer uses it.
- Customer addresses that only fail on several mailboxes are reported instead of blocked in `enforce` mode.
- Customer addresses keep the ordinary block length across retries and restarts, also when a subnet block for a distributed crawl covers them. Incidents show when the block ends.
- Brute force abuse reports now include webmail attacks, mail server bans and mailbox logins that follow password guessing.
- Suppression rules no longer stop abuse reports. To keep an address out of reports, add it to the allow list.
- Blocking or unblocking one address with `csm firewall` now waits until a running Web UI action finishes.

### Fixed

#### Firewall and blocking

- The Web UI now warns when an address you unblocked is still dropped by a blocked subnet.
- The Threat page now warns when Cloudflare still carries web traffic from an address you blocked.
- Unblocking an address no longer hides evidence of a new automatic block on the same address.
- A slow Web UI request no longer delays other firewall actions.

#### Abuse reports

- SSH and FTP brute force and credential stuffing now reach the abuse database, as the documentation says.
- Updates about known attackers keep going out after a server reaches the abuse database's daily limit for new addresses.
- Abuse reports about attacks found in older log lines now give the time of the attack.
- Abuse reports now include attacks found while CSM starts.

#### PHP Shield

- PHP Shield no longer blocks some plugins that keep form data and a fixed callback name in one list.
- Requests blocked by PHP Shield get the 403 page on every PHP version, also when the server disables some PHP functions.
- Apache sites can enable PHP Shield when other settings load from the same directory.
- PHP Shield uses less memory when checking deeply nested lists of form fields.

#### Scans and findings

- After a timeout, phishing and exposed-file scans clear fixed findings only for completed accounts and resume with the remaining accounts.
- Phishing and exposed-file findings stay visible if the daemon shuts down while saving scan progress.
- Account scans triggered by recurring shell processes now keep suppressed findings visible and explain why CSM skipped quarantine.
- Cross-account scan summaries now exclude muted findings.
- A failed quarantine now counts once when several alerts report the same PHP file change.
- WordPress posts whose scripts only print the current date no longer raise an injection alert.

#### System audit

- The security update check no longer calls a repository outdated when its last refresh found nothing new.
- The service audit no longer suggests disabling firewalld.

## [4.25.0] - 2026-12-28

### Highlights

- With automatic quarantine on, CSM now also moves or cleans web shells and droppers that only its built-in YARA rules confirm. `dry_run` does not prevent this.
- With `smtp_block` on, accounts can no longer send mail directly on hosts without an outbound port list; a firewall warning names the users CSM saw sending.
- With automatic response live, a mailbox password guessed over SMTP can now suspend the mailbox. Set `auto_response.suspend_mailboxes: false` to prevent that.
- On cPanel with Apache, CSM's ModSecurity limits for WordPress login, XML-RPC and REST batch requests now take effect. Behind a CDN, set up `mod_remoteip` so visitors do not share one limit.
- Suppression rules with a path now match process findings only when the server's own program at that path runs. Review rules that name a script or argument.
- If you mirror CSM's signature rules, update CSM and the rules together to avoid false alerts. `csm update-rules` now needs root and systemd.
- Rotate the GitLab deploy token on shared hosts, and replace webhook and heartbeat addresses if you shared the CSM log.
- `csm virtual-patch` now exits with status 1 when it could not check every site. Scripts that call it may need a change.

### Security

#### Blocking and web attacks

- Changing the challenge port keeps the previous port protected until the firewall switches over.
- An address already on the challenge list through a proxy is now blocked when it then attacks sites directly and does not pass the challenge.
- Website accounts can no longer get addresses blocked, or hide attacks from CSM, by writing their own access logs.
- CSM now reports web login attacks also when a proxy or request header supplies a loopback address.
- Web attackers no longer stay unblocked for hours after a flood of alerts dropped the one that would have blocked them.
- Web attacks and logins logged while the server is still switching to a new log file after rotation are now detected.
- CSM now detects short bursts of URL scanning that fall between two scans.
- CSM now detects more login attacks, XML-RPC and comment floods and user enumeration attempts in web requests with encoded addresses.
- CSM now detects WordPress user enumeration when each request names more than one user.
- Login attacks on phpMyAdmin and Joomla that post to the admin directory are now detected and blocked.
- The ModSecurity limits for WordPress login, XML-RPC and REST batch requests now work with Apache on cPanel, and `csm doctor` warns when they cannot.
- CSM's ModSecurity rules now recognise more spellings of the same address, including WordPress REST addresses, and more SQL injection attempts.
- After a reboot, a clock that is briefly far ahead no longer stops automatic blocks or changes when they end. If blocks still wait, `csm doctor` shows how long and what to do.
- CSM now blocks an address again on its next attack when its earlier block expired while the server was down.
- A solved challenge can no longer be sent again to pass a later one; a challenge page left open for hours needs a reload.
- Challenge pages now refuse oversized form posts, which could fill the temporary disk space of the server.
- With the challenge port gate on, the challenge port is no longer open to everyone when `infra_ips` entries overlap or the gate cannot be installed.
- A program that takes the challenge port before CSM is no longer reachable from everywhere, and `csm firewall restart` no longer opens a challenge port without its gate.
- A client that sends its request slowly no longer holds up block, allow, unblock, undo or settings saves from other operators.
- Expired temporary allows and timed range blocks now always leave the firewall at the next cleanup, within about 10 minutes.
- After a restart, CSM now removes saved DynDNS allows for addresses that no configured hostname uses any more.
- An address listed by a public threat feed counts as known bad again as soon as its temporary whitelist entry ends.
- `csm firewall restart` and `apply-confirmed` now also apply added and removed hostnames in `infra_ips` and `dyndns_hosts`, so a removed hostname loses its access.

#### Mail

- Mail protection stays active when login names resemble backend errors, and administrators who pass a challenge avoid an unwarranted block.
- `smtp_block` now stops accounts from sending mail directly also on hosts without an outbound port list.
- An SMTP client can no longer get another address blocked, or hide its password guessing, through the greeting it sends to Exim.
- CSM now blocks password guessing over IMAP and POP also when the same address keeps logging in to a mailbox of its own.
- A mailbox password guessed over SMTP now gets the same alert, block and mailbox suspension as one guessed over IMAP or POP3.
- Email AV now warns when one of its two scan engines is down, instead of only when both are.
- Email AV now scans recovered attachments even when an incomplete scan defers delivery.
- With `email_av.fail_mode: tempfail`, malware is now reported and quarantined also when the other scan engine fails on the same message.
- Email AV now starts using ClamAV when ClamAV starts later than CSM on another protected socket path, without a CSM restart.
- Email AV now scans attachments behind malformed, repeated or unusual message headers, and reports a message it cannot read in full as incompletely scanned.
- Email AV now also scans attached messages, mail digests and messages that are a single named attachment.
- The outbound email check now reads encoded text and attachments, attached messages, mail digests and messages with malformed or repeated headers.
- The forward guard now also holds forwarded mail from IPv6 senders with a bad reputation.
- PHP relay detection now counts messages that reach a new mail queue folder before CSM starts watching it, and no longer needs a restart to watch it.
- Changes to mail forwarders made during a large burst of changes are now checked at once instead of at the next scheduled scan.
- PHP relay detection now counts a message whose script header was added twice under the hosting account, and no longer trusts its client address.
- With PHP relay freezing on, CSM now keeps freezing a script's mail for as long as its hosting account stays over a relay limit.
- PHP relay limits now count each script separately for every hosting account.
- Mail from other servers no longer raises PHP relay alerts and can no longer get a hosted site's queued mail frozen.
- Hosting accounts can no longer get each other's mail frozen when sites send it by SMTP to `localhost`.
- After a restart, CSM now reports a mailbox abused from several cloud addresses even when it sent more mail from one address in another hour.
- When a mailbox is abused from cloud servers, a restart no longer blocks an address that only sent mail after the attack.
- Mail forwarder checks and the Web UI forwarder list now find forwards and pipes in more of the alias file layouts that Exim accepts.
- Mail filter checks now find forwards, pipes and commands in more Exim and Sieve filters, including disguised ones and addresses held in variables.
- An outside mail forward is now Critical when its filter may discard the mailbox's own copy, instead of a warning for review.
- Mail filter checks now also recognise an outside forward that is hidden by a second rule delivering the same mail locally.
- Spam filter history can no longer clear an address that your upstream reputation service lists.
- Mail log lines written just before log rotation are no longer missed.

#### Malware and quarantine

- Automatic quarantine can now move or clean more PHP web shells and droppers.
- Quarantine leaves the original in place when CSM cannot verify its contents during a concurrent write.
- A repeated alert for a PHP file no longer keeps CSM from checking and quarantining the file after a new detection.
- CSM refuses YARA Forge updates that refer to other files.
- CSM now refuses a YARA Forge release older than the installed one and raises a critical finding.
- PHP Shield now blocks more kinds of small web shells under `wp-content`, including ones padded with filler.
- Scheduled scans now find more web shells written as Bash, Perl and Python CGI scripts.
- When a file matches several signature rules, the realtime alert and automatic quarantine now follow the most serious one.
- Malware scans now find more disguised PHP web shells, and realtime protection quarantines more PHP files that hide an encoded payload.
- Known CGI web shells saved in image, style or script folders now raise a signature alert and can be quarantined automatically.
- A mild realtime alert no longer mutes a more severe alert for the same file, for example when a web shell replaces a harmless script.
- A decoy comment or a sensitive folder no longer keeps a PHP web shell from signature checks and automatic quarantine.
- Realtime protection now scans PHP files, web pages, images and archives that were given a temporary file name.
- Realtime protection now finds web shells in web pages, scripts and archives that a site runs as PHP, also when the file is marked executable.
- CSM now checks every HTML page of a site against its malware signatures as soon as the page is written, with or without a login form.
- After a burst of file changes, CSM now also re-checks new files that carry an old modification date and files that a site runs as PHP under another extension.
- A re-check no longer clears a malware finding on an unchanged large file, web page or file run as PHP, or on a file that changed during the scan.
- PHP taint analysis now finds more downloaded code that a script stores, cuts up, prints or passes between functions before running it.
- PHP taint analysis now finds more scripts that save downloaded code to a file, in one step or several, and then include that file.
- Crafted PHP files and systemd units can no longer hold up a scan.
- One PHP file that keeps stopping the taint analyzer no longer pauses analysis of other accounts.
- The deep scan now finds many more JavaScript keyloggers, including ones built from closures, classes, promises, callbacks, shared helpers or renamed functions.
- The deep scan now also finds JavaScript keyloggers that run on page events, send keys in headers or form data, or hide in text a timer runs.
- The deep scan now names JavaScript files it could not analyze fully instead of counting them as clean.
- A small crafted JavaScript file can no longer hold up the keylogger scan or use gigabytes of memory; it is reported as not analyzed.
- Special files inside a phishing directory no longer stop its quarantine.

#### Websites and databases

- An empty domain list no longer clears exposed-file alerts when the web server may still reach a file through a link.
- CSM now finds hidden links anywhere in large WordPress posts and settings, not only near the start or end.
- CSM now finds hidden links that involve domain names with underscores or unusual hyphens.
- One unusual domain name on a server no longer stops the check for foreign WordPress site addresses on every account.
- CSM now distinguishes similar WordPress host names across accounts and keeps earlier findings when it cannot verify domain ownership.
- CSM now reports a site PHP configuration file that switches off the `open_basedir` restriction with a word such as `none`.
- CSM now reads `.htaccess` files more like Apache does, so it finds more malicious redirects, crawler cloaks, headers, access grants, prepend settings and handlers.
- CSM now reports every kind of `.htaccess` redirect and error page that leads to a spam domain. Redirects between an account's own domains stay quiet.
- CSM now finds more redirects that send search crawlers to other sites.
- CSM now reports and cleans `.htaccess` prepend settings that load a security plugin's file name from a temporary directory.
- CSM now reports `.htaccess` rewrite rules that run images or other files as PHP, and scans those files as PHP.
- CSM now reports injected tracking headers in `.htaccess` whichever way the header is added.
- CSM now raises a critical alert when ModSecurity is switched off for the whole server, and a high one when only some sites turn it on.
- CSM now also sees ModSecurity switched off in an included Apache or Nginx file on servers without cPanel.
- Exposed-file virtual patches now stay in the checked directory and report a failure when the account replaces that directory meanwhile.
- One account can no longer hold up the exposed-file check for other accounts, or keep their fixed phishing and exposed-file findings listed.
- `csm virtual-patch` now names the sites and files it could not check and exits with an error, instead of reporting a finished scan.
- The exposed-file check and `csm virtual-patch` now also cover wildcard subdomains that have their own document root.
- Pages that only show a phishing site in a full-screen frame, or send their form to one, are now found however the HTML is written.
- Stolen logins that a phishing kit stores on a site are now reported as soon as they are written, also when saved in a web page.
- WordPress settings saved as a text file or under another backup name are now reported when anyone can download them.
- CSM now reports a WordPress administrator added after its first scan of the site, whatever registration date the account carries.
- A new administrator or external script in a site database is still reported when the scan that found it was interrupted.
- CSM now reports new Joomla, Drupal, Magento and OpenCart administrators also on sites with a lot of content.
- Database scans and re-checks now always read the database that the site itself uses, whichever way its configuration writes the database host.
- Re-check no longer clears a database injection that is still present when its option or setting name contains unusual characters.
- Database triggers, events and routines that give a WordPress user the administrator role are now reported as Critical in more forms, and removed when database cleaning is on.
- CSM now finds more injected scripts in OpenCart pages, products and settings and in the Drupal configuration.
- CSM now reports new WordPress network super admins, and those with disposable email addresses, even without a role on the main site.
- CSM now finds more unexpected administrators in WordPress networks, and reports when a network opens to public sign-up.
- WordPress database checks now find an injected script behind any number of harmless ones, and one endless site can no longer hold up the others.
- CSM now warns when a new domain on a cPanel host gets its first AutoSSL certificate, and stays quiet about renewals.

#### Server and accounts

- A root or account password change is now reported even when your own systems also changed another account.
- A preload library can no longer keep its place by faking a package owner, and CSM now says when it cannot verify who owns a new preload entry.
- CSM reads downloaded central lists and signature rules in a locked-down process instead of as root. `csm update-rules` now needs root and systemd.
- With automatic process termination on, CSM now stops reverse shells that run through the system's own shell.
- With automatic process termination on, CSM can now stop Python scripts on EL8 that keep putting removed malicious files back, and shells such scripts leave running.
- CSM now detects more forms of reverse shell scripts.
- CSM now finds backdoor loaders and hidden background programs in shell startup files, also among normal lines or behind NUL bytes.
- Changes to system files and programs in temporary folders now keep their full severity unless the panel or package manager process behind them, and everything below it, runs as root.
- Suppression rules with a path now match process findings only when the server's own program at that path runs; review rules that name a script or argument.
- CSM now reports every account with root's user ID except root itself, also when it uses the name of a stock system account.
- CSM now reports hidden programs in temporary directories also when they are named like system files.
- CSM now reports DNS connections of hosting accounts named like a DNS server, and of other programs that run as a DNS server's account.
- CSM now reports site links that reach another account or a protected system file through other links, linked folders, long paths or open process files.
- CSM now reports an account whose links take too long to follow, keeps its earlier link alerts, and goes on with the other accounts.
- One hosting account with very many dangerous links can no longer push the alerts of other accounts out of the findings list.
- CSM now reports site links that expose the whole server or all accounts through a parent directory.
- An account's shell startup files can no longer replace the WP-CLI program that the WordPress plugin checks run.
- Scheduled scans now report more suspicious systemd units, including commands on continued, quoted or very long lines and commands around the main one.
- CSM now also reports and stops PHP scripts in system temporary directories that are reached through a link or have a long path.
- Scheduled checks for command servers, backdoor ports and unknown DNS servers now also cover IPv6 connections.
- Crontabs that pipe a download or decoded text into a shell are now reported, and encoded commands are found in more forms.
- CSM now reports accounts without PHP isolation when their `open_basedir` setting is inactive or restricts nothing.
- Saving one setting in the Web UI no longer turns off dry run, signed callback replies, the YARA sandbox or vulnerability data when csm.yaml leaves them out.
- CSM now masks more passwords, passphrases, authorization headers and URL credentials in the command lines it records.
- Webhook and heartbeat addresses no longer appear in the log. If the log was shared, replace those addresses.
- A Web UI or MCP token written in `conf.d` where the token list belongs is no longer printed in the log.
- `csm scan` and `csm check` now escape control characters and line breaks in reported text, so a file name cannot alter the terminal output.
- The GitLab deploy script no longer exposes its access token to other local users while it downloads or saves it. Rotate the token on shared hosts.

### Changed

- WordPress plugin checks no longer read the server's shell profile files, so `PATH` or proxy settings in `/etc/profile.d` have no effect on them.
- Systemd unit, phishing and crawler redirect rules now need this CSM version to judge a match. If you mirror the signature rules, update CSM and the rules together.
- Addresses that repeatedly trip web application firewall rules now appear on the Threat page with an attack score.
- Real-time YARA findings now name the strongest matching rule and use its severity instead of always being critical.
- A process whose command line only looks like a reverse shell or GSocket is now a High finding instead of Critical.
- Demoting a WordPress user now removes the role on every site of a network, and the command fails when it changed no role.
- PHP cleaning now keeps a site's own code beside an injection and no longer turns a file into plain text. Files it cannot judge stay for review, including some plugin and theme files.
- Email passwords that contain a year are now checked again each year, so one that has become easy to guess is reported.
- Weak email passwords now stay reported until they are changed, instead of disappearing after the next audit.
- The hardening audit now reports MySQL on a public address when it also listens on a local one.
- Per-port flood limits now count each IPv6 /64 as one source. Raise `firewall.port_flood` limits if many legitimate clients share one.
- Longer second blocks of an incident now count toward the hourly limit on automatic blocks.

### Fixed

#### Firewall and blocking

- Normal phpMyAdmin and Joomla administrator work no longer gets an address blocked; only far heavier use is stopped, with a challenge page first where enabled.
- After a firewall rollback, `csm status` and `csm doctor` warn while the settings on disk still differ and would apply at the next start.
- `smtp_block` no longer stops the host's own Postfix, Exim or Stalwart server from sending mail when its user is not listed.
- WordPress sites that read another site's API or feeds are no longer reported as User-Agent spoofing and blocked by default.
- Visitors above the ModSecurity login or XML-RPC limit can now pass the challenge instead of getting blocked in the firewall.
- The challenge page now shows the configured CAPTCHA when a browser cannot finish the normal check, for example over plain HTTP.
- Reloading CSM now turns kernel blocking of direct SMTP on or off, and CSM no longer reports it as active when it cannot be set up.
- CSM now warns when the direct SMTP port list is too long for kernel blocking, and names the affected ports.
- Kernel blocking of direct SMTP now exempts loopback and configured relay addresses without changing separate firewall restrictions.
- CSM now retries a failed firewall settings rollback, and a failed `csm firewall apply-confirmed` rollback also raises a Critical finding, until it succeeds or you confirm.
- A failed confirmation of firewall settings in the Web UI now leaves the rollback timer running.
- An unconfirmed `csm firewall apply-confirmed` now rolls back after a power loss or with a wrong clock, and a full disk no longer damages the saved blocks and allows.
- A confirmed firewall change now stays confirmed after a power loss, and `csm firewall confirm` fails when it cannot save the confirmation.
- Firewall changes applied with the rollback timer are refused when drop-in files make them invalid, and undone even if the daemon cannot start.
- Restarting or reloading the firewall now keeps the Cloudflare allow ranges, so visitors of proxied sites are no longer limited or dropped until the next refresh.
- DynDNS hostnames that share an address keep their access when one of them moves, and a hanging lookup no longer delays the others.
- CSM starts with any Cloudflare refresh interval in an existing config and warns when it is too long.
- Firewall lookup, restart and confirmed apply now report an unreadable saved state. They used to crash or give no answer.
- Firewall lookups now find an IPv6 address however it is typed, in the CLI and over MCP.
- Firewall remove and file imports now exit with an error when an address fails. Confirmed apply refuses an invalid number of minutes.
- `csm firewall tempban` and `tempallow` now refuse zero, negative and out-of-range durations. They used to create permanent entries.
- `csm firewall audit` now refuses a limit that is not a positive number. It used to show the default 50 entries.
- `csm firewall flush`, `restart`, `confirm` and `rollback` now show their usage for `--help` and refuse other arguments instead of running anyway.
- With verified crawlers enabled, a slow DNS resolver no longer delays or fails requests from visitors who have no challenge pending.
- CSM now retries when the web server cannot get or load its challenge list, and `csm doctor` reports the failure.
- Bulk-closing incidents now resets their block history, so a reopened incident starts again with the shortest block.
- Visitors whose challenge is extended can still reach the challenge page on older kernels, instead of being locked out when the first challenge would have ended.
- IPv6 visitors can reach the challenge page when `tcp6_in` is set, instead of timing out and being blocked.
- Block replies and alerts no longer say web traffic is still accepted from Cloudflare addresses after Cloudflare support is turned off.
- After a restart, new findings from a returning source join its most recent open incident again, so repeat blocks keep getting longer.
- Automatic subnet blocks no longer cut off visitors behind a trusted proxy or a known CDN edge, and existing ones that do are removed.

#### Mail

- One wrong mail password right after an outage of the mail login service no longer gets a customer or their network blocked.
- The Email page now shows the outbound mail restriction the firewall applies, and says when the setting is on but not applied.
- The Email page now shows ClamAV as down whenever the email scanner cannot reach it.
- The outbound email check no longer raises a phishing alert for a single kind of warning sign repeated across message parts.
- Messages an operator releases from the email quarantine are now delivered instead of being quarantined again.
- Outgoing mail refused because of this server's address, or by an SPF or DMARC policy, is now reported for encrypted and unencrypted connections alike.
- Infected mail is quarantined again after a crash interrupted an earlier attempt, and unfinished quarantine entries are removed after the retention period.
- Email quarantine cleanup now keeps a message whose release stopped halfway, and logs an error until an operator releases or deletes it.
- Weak email password findings now name the right account and mailbox on servers with nested account home locations.
- Outbound mail from senders such as a purchase department is no longer reported as impersonating a bank.
- Delayed mail that stays queued for hours no longer raises a PHP relay alert or gets frozen when Exim updates its queue file.
- After a restart, PHP relay freezing starts with new mail, and frozen, thawed or delivered messages no longer raise a failure alert.
- PHP relay detection now reads the recipients and freeze state of a queued message also when the mail server keeps empty variables with it.
- SPF and DMARC rejection findings now name the sender's domain instead of the recipient's or the forwarding mailbox's.
- The live forwarder watcher follows changes to the known forwarders list after a reload, without a restart.
- A mail attachment scan timeout of zero or less no longer turns scanning off. CSM uses 30 seconds instead and warns about the setting.
- On cPanel hosts, spam learning now forgets folders of deleted mailboxes and accounts after 90 days, which frees their share of the message limit.
- On Postfix hosts, antispam changes now apply with a long `exempt` list. `csm validate` warns when the list is too long to apply.
- On Postfix hosts, the rspamd outage alert now says whether mail may be delivered unfiltered, deferred, rejected or held.
- `csm antispam learn --status` no longer lists deferred requests as unfinished; look one up by its ID.
- On Postfix hosts, CSM accepts rspamd's milter socket when one side names it under `/var/run` and the other under `/run`.
- `csm antispam learn --status` now shows a request that failed as failed, instead of listing it as unfinished forever.
- Mail filter and forwarder checks no longer report some filters that keep mail in the mailbox, local addresses written with a name, or addresses inside rejection messages.
- The Web UI forwarder list now names the domains whose forwarders it could not read, instead of leaving them out silently.
- Mail filter findings now name the mailbox on servers with several account home locations, so campaigns across mailboxes are recognised.
- PHP relay detection now works with every Exim queue layout and applies every accepted hourly limit.
- The mailbox password audit now warns when it cannot read its weak-password list, and checks those mailboxes again once it can.

#### False alerts

- CSM no longer stops a LiteSpeed PHP listener when its arguments include a temporary file.
- Automatic process termination no longer stops customer programs with suspicious-looking command lines or PHP workers that have moved on to normal work.
- Automatic process termination no longer stops Celery workers; CSM now reports them for review as High instead of Critical.
- On Plesk, one HTTPS request no longer counts twice toward login, flood, scanner and other web attack alerts.
- CSM no longer reports a WHM password change or account action when WHM refused the request.
- A full disk or a restart during a scan no longer makes old PHP files count as new ones and get quarantined.
- Account changes made by a control panel no longer raise false high alerts on the system user and group files. Alerts for replaced system files now name the process.
- Successful webmail logins no longer count as brute force, and failed webmail and cPanel API logins count only when close together.
- Ordinary client connections that happen to use a listed backdoor port number no longer raise backdoor alerts.
- Editors who repeatedly open posts by the same authors no longer raise WordPress user enumeration alerts.
- Logins to one cPanel account from many addresses no longer raise a new alert on every scan.
- Renaming a large directory outside every site, such as a backup rotation, no longer raises a high alert about an unfinished directory check.
- Sustained high load, or too many PHP processes, no longer raises a new alert on every scan.
- SSH logins, WHM actions and web requests that come from the server itself, also over IPv6, no longer raise attack or unknown address alerts.
- The DNS connection check now recognizes resolvers whose address follows a tab in the resolver configuration.
- BIND on Debian and Ubuntu no longer raises DNS connection alerts for its normal lookups.
- The hardening audit no longer warns about Postfix setups that refuse all other relaying or list only modern TLS versions.
- Fewer clean plugins and themes are now reported as web shells or malicious uploaders.
- Realtime scans no longer quarantine or report clean PHP files because of method names, names ending in `eval`, or commands built from server paths.
- Ordinary words, service files, blocklists, search indexes and hash settings are no longer reported as miners, drug spam or remote access tools.
- Booking links, crawler blocks beside redirects, and ordinary Chinese or Japanese pages are no longer reported as gambling, redirect or search spam.
- Network clients, backup scripts and normal shell startup commands are no longer reported as reverse shells or backdoors.
- PHP taint analysis raises fewer false alerts for scripts that only store or compare downloaded data.
- The deep scan no longer reports ordinary event dispatchers, event queues and shortcut handlers as JavaScript keyloggers.
- CSM no longer reports or removes an `.htaccess` error page that points to one of the account's own domains.
- Delivery instructions, payment help and calls to a site's own API alone no longer trigger phishing alerts.
- Tools shipped as a PHP archive are no longer reported because of unrelated bundled libraries, and findings name the bundled file that matched, compressed ones included.
- Automatic process termination now leaves more of a site's own PHP scripts running and reports them for review instead.
- After a burst of file changes, CSM no longer follows links during recovery. Links to system programs no longer raise false critical alerts.

#### Cleaning and fixes

- Cleaning an `.htaccess` file no longer leaves rewrite conditions or partial directives behind, which could break permalinks or the whole site.
- When the WP-Cron fix cannot read or install cron jobs in time, it now reports a failure and leaves WP-Cron on. Jobs it cannot read are kept.
- Sites that explicitly enable scheduled tasks can now switch to system scheduling, and ambiguous settings are left for manual review.
- Automatic database cleanup now acts on the site named in the finding when sites share a database, including secondary sites of a WordPress network.
- CSM now leaves serialized WordPress settings for manual cleanup so removing a script cannot corrupt the rest of the setting.
- CSM now reports when it could not read or end the login sessions of a compromised WordPress site, and names users who stay logged in.
- CSM now says when a malicious script may remain in a WordPress option it could not read or clean, and gives the reason.
- `csm db-clean --revoke-user` now counts every open session of the user, not only the first.
- Applying an SSH hardening fix now keeps an administrator's own settings, and stops when the markers around CSM's settings are damaged.
- `csm harden --copy-fail-seccomp` now fails and names the affected services when one does not restart in time or does not come back.
- The hardening audit now names services whose Copy Fail protection it could not check, instead of leaving them out.
- If Copy Fail protection changes only partly succeed, CSM still tries to restart the affected services and reports failures.
- The fix for a phishing directory now moves it to quarantine when CSM runs as a service, and the directory can be restored.

#### Scans and checks

- Findings now name the current account when a new account gets the user ID of a removed one.
- A scan worker that passes its memory limit only for a moment is no longer stopped.
- On cPanel, WordPress plugin checks now run with the PHP version set for each site, so they cover more sites with an old WordPress.
- On cPanel servers with LiteSpeed, CSM again reports PHP versions that run through slow CGI, and doctor no longer lists that check as incomplete.
- The next scan still reports host changes and SSH logins found by a scan interrupted during shutdown.
- Invalid cPanel update times no longer lower the severity of password change alerts.
- A manual `csm check` no longer delays the next scheduled run of checks that run at intervals, such as the mail password audit.
- Reloading CSM now turns the automatic kill for kernel crypto socket use on or off without a restart.
- Changing a live monitor's backend, poll interval or dropper settings now reports that a restart is needed. Before, a reload accepted the change without applying it.
- Scan jobs started after a reload now use the new thresholds, ignore paths and retention without a daemon restart.
- A scan of one account that hits an internal error reports it in that scan instead of restarting CSM.
- CSM now reports outdated plugins whose version is a single number.
- A cPanel update window that runs past midnight now applies to the system password file alert.
- The hardening audit now reports a distribution as end of life from the day its vendor's security support ends, including Ubuntu 20.04 and Debian 11.
- CSM's own MySQL checks keep working after the MySQL root password changes, without a daemon restart.
- Fixed link alerts now clear while the folder of another account cannot be read.
- Signature rules with a file size limit now count the whole web page or script, as they already did for PHP files.
- `csm doctor` and the status API now name the files, folders and sites that the phishing and exposed-file checks could not finish.
- The exposed-file check now covers a very large or slow account over several scans.
- Findings about exposed version-control folders now clear after the folder is removed or blocked.
- A YARA Forge update that does not load now leaves the previous rules in place, and missing rules are downloaded again at the next update.
- Signature and YARA Forge updates run at their configured interval and no longer skip one.
- Changes first seen by a manual check, an account scan or a full scan job are still alerted by the next scheduled scan.
- After a burst of file changes, CSM now re-checks only the original directories and counts files it could no longer reach as missed.

#### Reputation and GeoIP

- CSM now warns when a single public threat feed stops updating, and names it.
- A shared threat-intel server now gets one lookup per address within the cache time, and CSM pauses lookups while that server is failing.
- The central address list recovers by itself after the central database is restored from a backup, without a CSM restart.
- GeoIP updates now replace missing or damaged databases, and address lookups, login alerts and trusted countries now use paid databases too.

#### Alerts and logs

- The mail server no longer refuses an alert email because of the text a finding quotes.
- When the mail server refuses one alert recipient, the others still get the alert. CSM reports the refused address.
- A webhook address that redirects to a login or landing page now counts as a failed delivery, so its alerts are not lost silently.
- Large alerts and daily summaries now reach Discord, long daily summaries reach Slack, and finding text can no longer mention people in either.
- A full disk or a crash during a write no longer makes the next record in the audit and action logs unreadable.
- History and the last automation action in status now include automatic quarantines, process kills and database cleanups; fixes applied at startup are always reported.
- Syslog over UDP or a datagram socket now shortens an oversized audit event, marks the cut and keeps sending the rest.

#### Web UI and settings

- Settings shows which fields drop-ins set, reset or extend and which switches are enabled by default.
- Bulk whitelisting and undo now name each address they skip or the firewall refuses, and undo restores earlier blocks and keeps older allow rules.
- Applying ModSecurity changes keeps other administrators' changes and rejects empty requests.
- The Settings page now refuses numbers outside a field's limits and names the field. Clearing a field that has a default no longer fails.
- An empty section or comment-only file in `conf.d` no longer resets settings from `csm.yaml`; write `null` to clear a list there.
- Settings now warns when a drop-in file keeps a saved change from taking effect, instead of reporting it as applied.
- GeoIP credentials can now be saved in Settings before the databases exist. The save warns about missing databases instead of refusing.
- `csm rehash`, reloads and Settings saves now work on a config file that has no integrity section.
- Settings can now save values missing from the config file, and lists or sections written on one line, across several lines or without indentation.
- Saving a setting keeps comments beside the value and on list entries you keep.
- Settings refuses an edit that would also change another setting.
- Settings waits for a save to finish before switching sections.
- After a hand edit of the configuration, verified bots and the firewall rollback timer refuse a save from an outdated page and accept it once reloaded.
- Saving verified bots in the Web UI no longer drops crawlers defined in drop-in files until the next restart.
- Settings and Verified Bots keep your edits when a save is refused because the configuration changed, and say what to do next.
- Settings saved or reloaded while `csm baseline` runs now stay in effect after it finishes.
- A slow or hung cPanel command no longer blocks other Web UI block, unblock, whitelist and undo actions.
- The Web UI can now unblock, unban or remove private addresses that the firewall lists as blocked or allowed.
- Incident searches match equivalent IP addresses and no longer confuse accounts, mailboxes or domains with similar names.
- The Rules page and the state export now report suppression rules that cannot be read, instead of showing none.
- Adding, deleting or importing a suppression rule now fails with an error when the saved rules cannot be read, and leaves them untouched.
- The Audit Log export now holds every loaded entry that matches the filters, not only the page you are on.
- The Audit Log page, search and incident timeline keep showing older actions after the log rotates, and the page reports a log it cannot read.
- The firewall IP lookup and the dashboard trend chart now always show what you picked last.
- The Saved views menu and the incident panel now say when and why something could not be loaded.
- The Performance page shows the current account names for PHP load after accounts are added or removed.
- The account page and the finding panel now find older history entries on busy servers, and say when more exist than they list.
- Suppressing a process finding in the Web UI now offers the program that runs and says when the rule covers every script of an interpreter.
- A hanging ModSecurity reload command is now stopped after 30 seconds, so the ModSec Rules page no longer hangs with it.

#### Command line and installation

- Restoring a firewall profile now changes only the firewall settings. Alert recipients, tokens and other settings stay as they are.
- `csm backup` now includes the state and drop-in directories when they are symlinks. It names any symlink inside them that it leaves out.
- `csm db-clean` and `csm harden` now refuse words they do not know. A mistyped `--preview` or `--remove` used to run the opposite action.
- `csm phprelay` now accepts its flags after the script key or mode, as documented, and refuses an ignore time that is zero, negative or too large.
- Reinstalling the Debian package after removing it now restores the WHM plugin and tells you to enable the service.
- Upgrades and `csm rehash` now keep a log rotation config you edited, with a warning. Your own retention settings used to be overwritten.
- The installer now says that CSM's log is in the systemd journal. It used to name a file that never appeared.
- The GitLab deploy script reports failed downloads and keeps the previous access token if it cannot save a replacement.
- `/opt/csm/deploy.sh` now says when a download breaks off, and `check` leaves no temporary files behind.
- `csm actions --since` now shows every recorded action in the window instead of only the last 50.
- `csm scan --alert` now exits with status 1 when sending an alert fails, so scripts and cron jobs notice.

#### Storage

- Restore, compaction and daemon starts that happen at the same moment can no longer change the state database together.
- One damaged attack or sending history record no longer stops CSM from saving new events or removing old ones.
- CSM saves large bursts of attack events in groups, so a flood no longer slows the state database or delays a restart.

## [4.24.0] - 2026-12-26

### Highlights

- Country blocking now works with the default list folder. Before upgrading, check that `firewall.country_block` names only countries you want blocked.
- Country blocking now uses MaxMind GeoLite2. Automatic downloads require a free MaxMind account.
- CSM's ModSecurity rules have new numbers. If your own configuration excludes one, `csm doctor` names the file to update.
- WordPress database checks now use each site's own login. `csm doctor` names a site whose login keeps failing.
- With file quarantine on, CSM takes new libraries that no package owns off the system preload list.
- CSM now installs its ModSecurity rules on Apache and Nginx servers without cPanel, where ModSecurity is in use.
- `csm doctor` warns about missing vulnerability data until an advisory feed is set up. Set `advisories.enabled: false` to turn the warning off.
- CSM reports changes to root startup files, scheduled jobs, login settings and system services, including changes made while monitoring was stopped.

### Added

- CSM can check WordPress plugins and Composer and npm packages against daily signed advisories. The public feed is not available yet, so this needs your own mirror and key.
- `csm doctor` now warns when vulnerability data is missing or out of date.
- Where ModSecurity is in use, CSM now installs its rules on Apache and Nginx servers without cPanel. `csm doctor` warns when they are missing or only log.
- The ModSec Rules page now works without any `modsec` settings.
- `csm doctor` and the status API now name sites that several scans in a row could not read.

### Changed

- CSM ModSecurity rules have new numbers that no longer clash with OWASP CRS. If your own configuration excludes one, `csm doctor` names the file to update.
- CSM's ModSecurity rules now also refuse Meta's AI search crawler and the SE Ranking crawler on shop cart and wishlist action links.
- CSM still accepts the `php_relay` abuse report class but no longer sends reports for it, including ones already queued.
- CSM holds back new abuse reports when it cannot read the lists of addresses to protect.
- CSM reports PHP that runs code from an unresolved source only when YARA finds a High or Critical match or cannot check the file.

### Security

- Country blocking now works with the default list folder. Before upgrading, check that `firewall.country_block` names only countries you want blocked.
- Country blocking now uses MaxMind GeoLite2 and refreshes with every automatic GeoIP update. Automatic downloads require a free MaxMind account.
- Country lists now refresh with every automatic GeoIP update, unless `firewall.country_db_path` names a folder of your own.
- Country blocks stay active during a refresh, also when a list is missing, stale or malformed, or the firewall refuses a large update.
- Blocking a country with very many address ranges no longer keeps the firewall from loading.
- The firewall log, `csm validate` and `csm doctor` now name blocked countries that have no address list.
- CSM keeps previous address lists when a replacement has too few distinct entries or contains ranges for the wrong address family.
- Malformed MySQL replies can no longer make CSM reserve large amounts of memory for missing data.
- Text in a reputation reply can no longer pause AbuseIPDB lookups.
- CSM keeps earlier PHP alerts when a file shrinks while the scanner opens or reads it.
- CMS database scans no longer attribute findings to the wrong account when sites use linked folders.
- One account can no longer delay PHP and WordPress checks for other sites.
- CSM reports changes to root startup files, scheduled jobs, login settings, system services and preloaded libraries, including changes made while monitoring was stopped.
- With file quarantine on, CSM takes new libraries that no package owns off the system preload list and records how to undo it.
- Abuse reports and responses to the central abuse list now use only addresses read from sources that local accounts cannot write.
- Abuse reports now skip allowed and whitelisted addresses, trusted proxies and the server's own addresses, and queued reports that cannot be verified are discarded.
- CSM no longer reports a web client address, or acts on its central listing, unless it can verify the address.
- CSM limits how much data it unpacks from a downloaded WordPress plugin or GeoIP archive.
- CSM reports when site files, mail filters, mail headers, database results or service replies are too large to check in full.
- CSM checks the date on verdict callback replies more strictly.
- CSM masks more passwords and tokens in the process command lines it records.
- Database checks and cleanup now read CMS settings the way the site does, and skip a site when its settings cannot be determined.
- WordPress database checks now use each site's own login. `csm doctor` names a site whose login keeps failing.
- A site whose configuration names the MySQL administrator no longer gets administrator access through CSM.
- Findings for database triggers, events and routines now hide account names, site paths and code when CSM cannot confirm ownership.
- A spam post in a WordPress database can no longer hide behind many harmless posts about the same subject.
- WordPress spam findings stay open until CSM has read every post that could contain the spam.
- Very large values in a site's database no longer stop the other database checks of that site.
- CSM ignores a database socket in a shared directory unless root or the database server owns it.
- Database cleanup now refuses a database that the site's own login cannot change. Correct outdated logins in `wp-config.php` before cleaning.
- PHP that runs downloaded code now raises a High alert when variables, constants, arrays, loops, function calls, encoded text or the request supply the address or the code.
- Database checks now find injected script loaders that sit beside a trusted address, imitate one, or are stored in JSON or SVG markup.
- WordPress checks now recognize disguised script hosts and keep reporting injections when only part of an option can be cleaned.
- A line break next to an ordinary script address no longer raises a false injection alert in WordPress checks.
- CSM now finds PHP handlers that `.htaccess` files set through wildcard or regex file names.
- Spam redirects in `.htaccess` files are now found when the address contains quotes or variables.
- Phishing checks now read page titles whose closing tag contains spaces.
- A crafted folder name can no longer make a later upload look like a known file.
- A long mail header no longer hides a message from the PHP mail abuse checks.
- CSM now rejects a downloaded Cloudflare list that contains an implausibly wide range, and keeps the last good one.
- CSM reads downloaded address lists and reputation replies in a locked-down process instead of as root, and keeps the previous data when it cannot.
- Escaped quotes in a mail filter no longer change which messages CSM thinks the filter matches.
- A flood of requests that trigger ModSecurity rules no longer makes CSM write to disk for every hit.
- ModSecurity rule hit counts no longer grow the state database when nobody opens the ModSec Rules page.
- The 30-day severity chart now counts every finding on the server's own day, as the History page does. Days already counted stay as they are.

### Fixed

#### Findings and alerts

- Scheduled checks now keep their earlier alerts listed when they cannot read what they need, instead of clearing them.
- The next scan still reports changes to DNS records, kernel modules, certificates and MySQL superusers that a canceled scan could not report.
- One site that CSM cannot read no longer keeps fixed database, plugin and performance alerts of other accounts listed.
- Alerts about outdated or vulnerable plugins and WP-Cron stay listed while CSM cannot read a site's plugins or WordPress configuration.
- WordPress transient alerts stay listed when the local database server is overloaded.
- A failed MySQL lookup no longer raises a false change alert or hides a newly listed superuser.
- CSM reports new AutoSSL certificates even when more logs arrive before it can read an earlier one.
- Alerts for PHP that runs downloaded code no longer turn Critical when only another value in the file was decoded.
- CSM no longer reports the XML-RPC library that some WordPress plugins bundle as running downloaded code.
- Queued findings now survive a restart even when a subnet spray includes an invalid timestamp.
- CSM still reports successful cPanel logins from several addresses without blocking or challenging any of them.
- On CloudLinux, CSM no longer asks for a reboot when KernelCare already covers the newer installed kernel.
- Installing the certbot package on Debian or Ubuntu no longer raises a High alert for its unchanged cron job.

#### Scanning

- CSM now stops a scan worker stuck at its memory limit within seconds and reports it as out of memory instead of timed out.
- CSM checks Magento 1 and Magento 2 sites separately when they share an account.
- A broken website link in one account no longer makes every scan list the WordPress plugins of the whole server again.
- Realtime monitoring now follows bind mounts whose names contain nonbreaking spaces.
- Checks against your own advisory file now handle prereleases and npm aliases, and name the fix for the installed version.
- `csm db-clean --option` can read and clean site options again.
- Restoring a dropped database trigger, event or routine now keeps its SQL mode and time zone. Backups from older versions restore as before.

#### Firewall and reputation

- `csm firewall update-geoip` now reports failure when it could not refresh any requested country list.
- A threat feed download that breaks off no longer replaces the complete list.
- Large Rspamd histories now count toward IP reputation instead of being ignored.
- Checking a web client address before acting on its central listing no longer delays alerts.

#### ModSecurity

- ModSecurity status now recognizes more Apache and cPanel layouts and ignores configuration that only mentions ModSecurity in a path or condition.

#### Packages and updates

- Installing the CSM package in an unprivileged container now completes, with a warning when the container cannot protect the CSM binary.
- If package removal stops, CSM explains what to fix and reports whether the service is running or its status is unknown.
- An incomplete release reply no longer hides an available CSM update.

## [4.23.0] - 2026-12-24

### Highlights

- With automatic response on and dry run off, CSM now applies a lost hardening fix again if you had applied it from the web UI.
- With automatic permission fixes on and dry run off, CSM now removes unexpected setuid and setgid bits from packaged files.
- Scheduled scans detect more PHP shells that hide the function they run, and quarantine them when automatic response allows it.
- `csm baseline` no longer hides the next change to passwords, SSH keys, crontabs, firewall rules and other tracked settings.
- Critical alerts stay listed when a later scan could not read what it needed.
- After a restart, CSM reads the log lines written while it was down.
- With automatic `.htaccess` cleaning on, sites can no longer switch off PHP Shield on most PHP setups. Run `csm enable --php-shield` once to apply it.
- CSM now reports pending system security updates and a newer kernel that waits for a reboot.

### Added

- CSM now lists system packages with pending security updates, with the highest severity where the repository rates them, and says when it cannot tell.
- CSM now warns when a newer installed kernel waits for a reboot, unless KernelCare already covers it.
- CSM runs the hardening audit daily and reports a setting that no longer passes, with its old and new value.
- With automatic response on and dry run off, CSM applies a lost hardening fix again if you had applied it from the web UI.
- `csm doctor` and the status API name checks that several scans in a row could not complete.
- Audit log records and exports now carry the MITRE ATT&CK technique identifiers of checks that describe an attack.
- The audit log guide now shows how to read CSM findings in Wazuh 4.14 and 5.0.
- `csm selftest` now also measures the built-in PHP analysis, separately from the rule sets.
- Each release page now links verified test counts, suite and gate results, tested platforms and kernels, and any waiver.

### Changed

- A change to system passwords, SSH server settings, system cron jobs or root's crontab now raises one alert instead of two or three.
- The Findings page now shows several findings on the same file as one row; open it to act on each finding.
- The setting for automatic permission fixes now appears in the web UI on servers without PHP too.

### Security

- `csm baseline` no longer hides the next change to passwords, SSH keys, crontabs, root API tokens, kernel modules, firewall rules and other tracked settings.
- After you dismiss an alert about changed firewall rules, CSM reports the next change to the rules.
- Critical alerts now stay listed when a later scan could not read what it needed, instead of clearing as if the server were clean.
- Scheduled scans now detect more PHP shells that hide the function they run, and quarantine them when automatic response allows it.
- Some crafted PHP files no longer hold up scheduled content scans.
- After a restart, CSM now reads the log lines written while it was down and reports what they show with the original time.
- Dropped mail and YARA worker alerts no longer delay the next alert about the same problem.
- With automatic permission fixes on and dry run off, CSM removes unexpected setuid and setgid bits from packaged files unless you suppress the finding.
- Quarantine now removes confirmed malicious files more reliably, also while they are in use, and restores them with their latest permissions, owner and modification time.
- Automatic file response now pauses less often because of a single account.
- With automatic `.htaccess` cleaning on, sites can no longer switch off PHP Shield on most PHP setups. Run `csm enable --php-shield` once to apply it.
- One site can no longer stop CSM from restoring PHP Shield on other sites.
- PHP Shield now reads site PHP settings files the way PHP does and reports the correct line.
- PHP Shield no longer loads the wrong plugin when a site setting uses an expression for its filename or a later setting overrides it.
- `csm doctor` now warns when PHP versions disagree about whether PHP Shield is active.
- CSM now detects more unsafe settings in site PHP configuration files.

### Fixed

#### Findings and alerts

- Scans and re-checks no longer report WordPress core and plugin files that are identical to the official release.
- Outbound connection alerts no longer fire for HAProxy backends given by hostname, HAProxy health checks, or Nginx connecting to its configured backends.
- One account can no longer keep old web shell, phishing and `.htaccess` alerts of other accounts listed.
- After `csm baseline`, CSM no longer reports conditions as new that existed when you ran it.
- CSM no longer reports an unexpected setgid bit on the `wall` command on Debian 11 and 12 and Ubuntu 20.04 to 23.10.

#### Automatic response

- PHP files cleaned after detection no longer use automatic response capacity when their permissions or timestamps change.

#### PHP Shield

- A removed PHP version no longer triggers a `csm doctor` warning or stops CSM from restoring PHP Shield on sites that load a security plugin.

#### Firewall

- `csm doctor` now fails when a wrong system clock keeps automatic blocks waiting for long, and says that they wait.
- With the firewall turned off, `csm firewall status` and `csm doctor` now say when its old rules still enforce and how to remove them.

#### Packages

- Removing the RPM or Debian package now also undoes the forward guard and antispam integration, and stops with the reason if that fails.
- On Debian and Ubuntu, a failed upgrade or a package conflict no longer stops CSM or removes its web server rules while it stays installed.

#### Web UI

- Bulk actions on the Findings page now apply only to the findings you confirmed, also when the page or a filter changes meanwhile.
- Refreshing Findings keeps open rows, keyboard focus and selections on unchanged findings.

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
