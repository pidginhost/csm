# Configuration

CSM reads its settings from `/etc/csm/csm.yaml`. Pass `--config <path>` to use another file. Optional drop-in fragments under `/etc/csm/conf.d/*.yaml` are merged on top of the main file at startup; see [conf.d drop-ins](#confd-drop-ins) below.

Legacy installs that only have `/opt/csm/csm.yaml` keep working. A packaged upgrade migrates that file into `/etc/csm/csm.yaml` and leaves the old path as a compatibility link.

Tokens and signing secrets that come from environment variables use the environment the daemon inherits at startup. After you change an environment file, restart the daemon. A configuration reload alone does not import those changes. See [credential rotation](credential-rotation.md) for the systemd procedure.

The first sections cover installation defaults, the operating mode and platform detection. Then come a [minimal config](#minimal-config) and the [full key reference](#full-reference). The sections after the reference explain alert classes, the daily summary, Web UI exposure, TLS certificates, validation, [how to edit the file](#editing-csmyaml-by-hand), [conf.d drop-ins](#confd-drop-ins) and a few detection, BPF enforcement and firewall keys.

## Installation defaults

Packages and `csm install` write the same commented configuration. A new host starts with the same settings whichever way you installed it.

A key you leave out of the file takes the built-in default. That default can differ from the value the shipped file sets.

Two lists are an exception. When `backdoor_ports` or `firewall.smtp_allow_users` is left out or left blank, it takes the shipped list. Write `[]` for none. A user named in `firewall.smtp_allow_users` that does not exist on the host is skipped.

The CLI generates a fresh Web UI admin token and its issue time, validates the result, and writes the new configuration with mode `0600`. An invalid template stops the installation, and the destination configuration is not replaced.

## Operating mode

`mode` declares what CSM may do to the host.

| Value | What CSM may do |
|-------|-----------------|
| `enforce` (default) | Each subsystem acts or stays off according to its own on/off switch in this file. |
| `observe` | Detection and alerting run. CSM does no automatic host remediation and no integration updates. |

[Observe mode](observe-mode.md) has the full reference, including the switch settings it requires.

```yaml
mode: enforce
```

## Platform & Web Server

At daemon startup CSM detects three things about the host:

- the OS: Ubuntu, Debian, AlmaLinux, Rocky, RHEL or CloudLinux
- the control panel: cPanel, Plesk, DirectAdmin, or none
- the web server: Apache, Nginx, LiteSpeed, or none

It logs the detected platform as:

```
[2026-04-10 08:13:37] platform: os=ubuntu/24.04 panel=none webserver=nginx
```

The daemon then chooses the correct log paths, config candidates and check set. You do not configure any of this. To see what CSM detected:

```bash
journalctl -u csm.service | grep platform:
```

### Web server overrides

For a host with a custom layout (reverse proxy, non-standard package locations, chroot), add a `web_server:` section to `csm.yaml`. Every field is optional. A field you leave blank falls back to auto-detection.

```yaml
web_server:
  type: "nginx"                          # apache | nginx | litespeed -- overrides auto-detect
  config_dir: "/etc/nginx"               # Apache or nginx configuration root
  access_logs:                           # tried in order until one exists
    - "/var/log/nginx/access.log"
    - "/srv/logs/nginx/access.log"
  error_logs:                            # used by ModSecurity deny watcher
    - "/var/log/nginx/error.log"
  modsec_audit_logs:
    - "/var/log/nginx/modsec_audit.log"
```

`modsec_error_log` is a legacy single-path override. CSM still honors it. For the ModSecurity watcher only, it takes precedence over `web_server.error_logs`:

```yaml
modsec_error_log: "/opt/myapp/logs/modsec_audit.log"
```

### Account roots (plain Linux web-scan coverage)

On cPanel, the web-root performance checks walk `/home/*/public_html` by default. The WP-Cron check and its remediation also use cPanel's domain map to find validated addon and subdomain document roots.

On a host without a panel, these checks and the scheduled YARA sweep also scan the sites that the running Apache and Nginx serve. See [Sites served by Apache and Nginx](detection-deep.md#sites-served-by-apache-and-nginx). `account_roots` adds to those sites and never removes one. To cover another content directory, [add it here](custom-account-roots.md#before-you-list-a-site), but only if root alone controls a dedicated directory above it:

```yaml
account_roots:
  - "/var/www/*/public"            # e.g. Laravel/Symfony sites
  - "/srv/http/*"                  # Arch / generic layouts
  - "/home/*/public_html"          # add if you also have cPanel-style accounts
```

Each entry is an absolute, normalized glob pattern that CSM expands at scan time. Non-existent matches are silently dropped. The configured directories also define the scope of remediation and restore. A custom location needs service write access; see [Custom account roots](custom-account-roots.md).

If `account_roots` is empty on a host without a panel, these checks scan only the served sites. With no web server running, they find nothing to scan.

The setting covers:

- the checks `perf_error_logs`, `perf_wp_config`, `perf_wp_transients` and `perf_wp_cron`
- the scheduled YARA sweep
- real-time `php.ini` monitoring
- the performance fix roots, including WP-Cron

A site found only in the web server configuration is scanned and monitored in real time, and you can act on its files by hand. The WP-Cron fix does not reach it. To use that, [list it here](custom-account-roots.md#before-you-list-a-site). File actions by the service need a write grant. See [Sites without an entry](custom-account-roots.md#sites-without-an-entry).

CMS integrity, phishing, `.htaccess` and file-index scans do not use this setting. They use the platform's account layout: every directory under `/home` on cPanel, DirectAdmin and plain hosts, and under `/var/www/vhosts` on Plesk.

## Minimal Config

```yaml
hostname: "csm.example.com"

alerts:
  email:
    enabled: true
    to: ["admin@example.com"]
    from: "csm@csm.example.com"
    disabled_checks: []                   # optional: suppress these checks from email only
    smtp: "localhost:25"

webui:
  enabled: true
  listen: "0.0.0.0:9443"
  auth_token: "<fresh random token>"
  auth_token_issued_at: "<UTC RFC3339 time when the token was generated>"

infra_ips: ["10.0.0.0/8"]
```

For email alerts, `alerts.email.smtp` accepts a host and port. On port 465 CSM
speaks TLS from the first byte and never retries in plaintext. On other ports CSM
tries STARTTLS first. Plaintext delivery is allowed only for a loopback IP,
`localhost`, or a name ending in `.localhost` when the connection also reaches a
loopback address. CSM checks each connection, including retries. All other relays
must offer STARTTLS.

The relay must present a certificate for the configured host that the system
trusts or that `alerts.email.smtp_ca_file` holds. Put a private CA or the relay's
self-signed certificate there in PEM form; it adds to the system roots. CSM rereads
the file for each TLS connection, so a replaced certificate applies without a restart.
`csm validate` warns when the file is unreadable, exceeds 4 MiB, or holds no
certificate. The Web UI refuses to save alert settings until it is fixed.

`csm doctor` connects to the relay under these rules without sending mail and
warns when it fails. See [Doctor](cli.md#alert-email-relay).

CSM encodes the message text as quoted-printable, so a finding that quotes a very
long line stays inside the line limit mail servers enforce. Mail programs decode
it for display. A script that reads the raw message has to decode it first.

When an alert email fails, the daemon raises a High `alert_email_failed` finding
at most once an hour. It names the relay and the failed delivery step. A relay
rejection includes its numeric SMTP code. Reply text and malformed addresses
stay out of diagnostics. The finding goes to the usual non-email channels and
never triggers another email. A relay that accepts a message has taken delivery,
even if it disconnects before acknowledging QUIT.

When the relay refuses some of the addresses in `alerts.email.to`, the others
still get the alert. The same finding then names the first refused address and
its SMTP code. The alert is not sent again to that address.

Webhook and heartbeat URLs carry their credential in the path or query. When a
request fails, CSM logs the reason without the URL.

A webhook has delivered an alert only when it answers with a 2xx status. CSM
follows a 307 or 308 redirect, which repeats the POST. It counts every other
redirect as a failed delivery, logs it and tries again when the finding recurs.
Point `alerts.webhook.url` at the final address of the receiver.

Chat messages have a size limit:

| `alerts.webhook.type` | Long alerts |
|-----------------------|-------------|
| `discord` | The message shows the start of the text. An attachment carries the rest up to the file size limit and says if it was cut. |
| `slack` | The message is cut after about 40,000 characters and says so. The Web UI has all findings. |

CSM reports incomplete delivery if a finding is cut or omitted. Only findings sent in full through at least one channel count as delivered for repeat alerts. A single finding longer than a message counts as delivered once its start was sent.

The daily summary and customer block alerts follow the same limits. Text quoted from a finding cannot mention people in either service.

## Full Reference

```yaml
hostname: "csm.example.com"

# --- Alerts ---
# Email and webhook may both be off; findings then show only in the web UI and API.
alerts:
  email:
    enabled: true
    to: ["admin@example.com"]
    from: "csm@csm.example.com"
    smtp: "localhost:25"                # port 465 uses implicit TLS; a non-local relay needs a trusted certificate
    smtp_ca_file: ""                    # PEM CA or self-signed relay certificate, trusted beside the system roots
    disabled_checks: []                 # check names to keep in web/history but exclude from email
  webhook:
    enabled: false
    url: ""
    type: "slack"                       # slack, discord, generic, phpanel
    hmac_secret: ""                     # phpanel webhook signing secret
    hmac_secret_env: ""                 # env var containing phpanel signing secret
  heartbeat:
    enabled: false
    url: ""                             # healthchecks.io, cronitor, dead man's switch
  max_per_hour: 10                      # alert emails/hour; CRITICAL always bypasses and is not counted. Code default 30; the shipped csm.yaml template sets 10
  block_digest:
    enabled: false                      # add per-country counts of auto-blocked IPs to the daily summary
    countries: []                       # empty = trusted countries, then all countries
    interval: "1h"                      # how often counts fold into the summary; live alert dedup window; below 1m runs as 1m and warns
    live: false                         # also send one alert per qualifying block
    send_on: "any"                      # live alerts: any | customer
    channel: ""                         # live alerts only: email | webhook; empty = enabled alert channels
    min_block: 1                        # watched blocks needed to show the summary section; 0 always shows it
  audit_log:                            # SIEM-friendly per-finding stream
    file:
      enabled: false
      path: /var/log/csm/audit.jsonl    # default; logrotate fragment ships with the package
    syslog:
      enabled: false
      network: udp                      # udp | tcp | unix | unixgram | tls
      address: 127.0.0.1:514            # host:port, or filesystem path for unix variants
      facility: local0                  # default: local0
      tls_ca: ""                        # optional CA cert for tls transport

# --- Integrity ---
integrity:
  binary_hash: ""                       # populated by baseline/rehash
  config_hash: ""                       # populated by baseline/rehash/reload
  confd_hash: ""                        # populated by baseline/rehash/reload
  immutable: true                       # apply chattr +i to the installed binary during install/rehash

# --- conf.d drop-in policy ---
confd:
  integrity_exempt: []                  # fragments an integration rewrites; left out of confd_hash (bare filenames)

# --- Thresholds ---
thresholds:
  mail_queue_warn: 500                  # default: 500
  mail_queue_crit: 2000                 # default: 2000
  deep_scan_interval_min: 60            # minutes between deep scans (default: 60)
  exposed_file_scan_depth: 2            # directory levels below each web docroot (default: 2, max: 10)
  multi_ip_login_threshold: 3           # IPs per account before alert (default: 3)
  multi_ip_login_window_min: 60         # time window for multi-IP check (default: 60)
  cred_stuffing_distinct_accounts: 5    # failed accounts from one IP before credential_stuffing (default: 5)
  pam_bruteforce_threshold: 5           # PAM auth failures from one IP before pam_bruteforce + auto-block (default: 5)
  pam_bruteforce_window_min: 10         # window for counting PAM failures per IP (default: 10)
  plugin_check_interval_min: 1440       # WordPress plugin check interval (default: 1440)
  brute_force_window: 5000              # failed auth attempts window (default: 5000)
  domlog_max_files: 1000                # per-domain access logs per WP brute-force scan (default: 1000)
  domlog_tail_lines: 500                # trailing lines tailed from each domlog per scan (default: 500)
  domlog_max_age_min: 30                # skip per-domain access logs untouched in this many minutes (default: 30)
  mail_log_tail_lines: 500              # trailing lines of /var/log/exim_mainlog read by the mail-per-account scanner (default: 500)
  syslog_messages_tail_lines: 200       # legacy direct-check FTP tail only; daemon FTP detection follows the log forward and ignores this setting (default: 200)
  ftp_fail_window_min: 30               # sliding window (minutes) for per-IP pure-ftpd auth-failure accumulation before ftp_bruteforce; reported when a scan reads a new failure; diagnostic scans do not consume failures (default: 30)
  account_scan_max_files: 10000         # account and mail-domain paths per scanner cycle (default: 10000)
  # If this cap clips /home/<account>/ paths, account_scan_truncated names the affected account.
  # Rolling content coverage spends this cap once per cycle across the whole host, not once per account.
  crontab_base64_blob_max_bytes: 16384  # encoded bytes per crontab base64 candidate before decoded-content matching; must be a multiple of 4 (default: 16384)

  # Full-scan subsystem (`csm scan --full`) and rolling content coverage.
  full_scan_max_file_mb: 16            # cap on a single file scanned by a full scan, in MiB (default: 16)
  scan_job_retention: 20               # completed full-scan job records kept in the store (default: 20)
  rolling_coverage: true               # tri-state; default on. Normal periodic cycles prioritize new and changed PHP source under discovered document roots, then scan a slice of dormant files. Both share the account_scan_max_files budget; unfinished work resumes across cycles and accounts take turns. Set false to disable
  # Cursor write failures keep progress in memory until storage recovers; a restart loses that unpersisted progress.
  # Changed scans retry incomplete reads and directory listings, preserving earlier findings until coverage succeeds. Clock corrections rewind their progress when needed.
  # Rolling windows also preserve earlier findings when a content read fails. Reboots retain changed-scan progress instead of queuing all old files again.
  # Existing files on first discovery remain the rolling window's job. Coverage follows the same PHP extensions and depth limit as rolling scans.
  # Periodic forced rescans skip rolling coverage and expire old clean-file records without resetting changed-scan progress.
  dropper_detection: true              # tri-state; default on. Real-time flag for a PHP/executable created under a web docroot and unlinked before the TTL probe. Set false to disable
  dropper_unlink_ttl_sec: 300          # seconds a fresh docroot PHP/executable is tracked before the self-delete probe (default: 300, range 30-3600)

  # HTTP request flood, User-Agent spoof, and distributed HTTP detection.
  # These detectors scan the same per-vhost access-log stream as the WP
  # brute-force scanner; no extra log tailer is needed.
  #
  # http_flood_threshold: minimum per-IP request count inside the window
  # that emits http_request_flood. 0 disables the detector. The detector
  # ships disabled so operators can sample local baseline traffic first.
  # Adjust up for CDNs or CGNAT-heavy visitor pools before enabling.
  http_flood_threshold: 0              # 0 = disabled; set after sampling baseline traffic
  http_flood_window_min: 5             # rate window in minutes (default: 5)

  # http_ua_spoof_threshold: per-IP per-window count for non-browser UA
  # kinds (including claimed search-engine bots such as Googlebot/Bingbot/
  # Applebot that fail reverse-DNS confirmation) before http_ua_spoof fires.
  # A single bot-like request from a residential or mobile client no longer
  # hard-blocks it; sustained activity is required. Raise this for visitor
  # pools that legitimately send unusual User-Agents.
  http_ua_spoof_threshold: 30          # default: 30

  # xmlrpc_threshold: per-IP POST /xmlrpc.php count before xmlrpc_abuse fires
  # in access-log based detectors (a hard auto-block). WordPress sites using
  # Jetpack, the mobile app, or WooCommerce make many legitimate xmlrpc.php
  # calls, so this defaults higher than the legacy value. Set 0 to disable the
  # check entirely; an absent key uses the built-in default.
  xmlrpc_threshold: 100                # default: 100; 0 = disabled

  # http_distributed_min_ips: distinct already-abusive source IPs that hit
  # the same vhost in one scan window before a per-vhost distributed flood
  # finding fires. 0 disables the rollup for existing configs that do not
  # opt in.
  http_distributed_min_ips: 10         # sample setting; omit or set 0 to disable

  # URL scanner profile: fires http_scanner_profile for source IPs whose
  # in-window traffic is almost entirely probe-error responses spread
  # across many distinct request paths -- the shape of random-URL
  # enumeration hunting for downloadable files, exposed backups, and
  # dormant shells. Three gates must all pass: a minimum request volume,
  # a minimum error percentage, and a minimum count of distinct error
  # paths (query strings stripped, so cache-buster URLs on one missing
  # endpoint count once). A visitor following dead links, a broken image
  # hammered by one page, and a site migration all stay out of scope.
  # The gates apply to each http_flood_window_min window since the last scan.
  #
  # 301 is deliberately not in the default status set: http->https and
  # www redirects make every legitimate visitor 301-heavy, and a site
  # migration redirects entire domains. Add 301 to
  # http_scanner_status_codes only on hosts where that traffic shape is
  # impossible.
  http_scanner_min_requests: 0         # volume gate; 0 = disabled (default); 30 is a safe start
  http_scanner_error_pct: 90           # min % of requests with probe-error status (default: 90)
  http_scanner_min_distinct_paths: 10  # min distinct error paths, max 512 (default: 10)
  http_scanner_status_codes: [404, 403] # statuses counted as probe errors (default: 404, 403)

  # Distributed expensive-request crawl from one ASN. The detector fires
  # only when request breadth, uncacheable volume, account share, and PHP
  # worker saturation agree. Set min_ips to 0 to disable.
  http_asn_crawl_window_min: 60
  http_asn_crawl_min_ips: 25
  http_asn_crawl_min_expensive: 250
  http_asn_crawl_min_share_pct: 50
  http_asn_crawl_high_amp_pct: 50
  http_asn_crawl_high_volume_mult: 4
  http_asn_crawl_saturation: 0          # 0 = performance.php_process_warn_per_user
  http_asn_crawl_max_prefix: 8
  http_asn_crawl_16_pref_pct: 60
  http_asn_crawl_max_tracked_ips: 20000
  http_asn_crawl_allowlist_asns: []
  http_asn_crawl_reverse_proxy_asns: [13335, 54113, 20940]

  # These three opt-in flags extend UA spoof detection to additional UA
  # classes. Leave disabled on busy shared hosts; scripting-language agents
  # and headless browsers appear on many legitimate monitoring stacks.
  http_ua_scripting_enabled: false     # flag curl/wget/python-requests/Go-http style UAs and WordPress sites that read this one
  http_ua_headless_enabled: false      # flag Puppeteer/Playwright/PhantomJS UAs
  http_ua_empty_enabled: false         # flag requests with no UA at all

  # SMTP brute-force tracker (Exim mainlog, dovecot SASL on submission ports)
  smtp_bruteforce_threshold: 5            # per-IP failed auths before block (default: 5)
  smtp_bruteforce_window_min: 10          # sliding window in minutes (default: 10)
  smtp_bruteforce_suppress_min: 60        # cooldown between repeat findings (default: 60)
  smtp_bruteforce_subnet_threshold: 8     # unique IPs per /24 before subnet block (default: 8)
  smtp_account_spray_threshold: 12        # unique IPs targeting one mailbox before visibility finding (default: 12)
  smtp_bruteforce_max_tracked: 20000      # soft cap on tracked entries; oldest evicted (default: 20000)
  # Slow-brute pair: failed auths from one IP across 3+ distinct mailboxes
  # within the long window. Catches attackers pacing below the fast window.
  # Also fires on breadth alone: 10+ distinct walked mailboxes trigger the
  # block regardless of the failure count. A successful SMTP auth from the
  # source inside the window disqualifies it (live office NAT, not a walker).
  smtp_bruteforce_slow_threshold: 40      # failures before block (default: 40; 3-1024; explicit 0 disables)
  smtp_bruteforce_slow_window_min: 360    # slow sliding window in minutes (default: 360; 1-10080)

  # SMTP probe-abuse tracker (raw connect-rate per IP; catches scanners that
  # never reach AUTH). Threshold sized well above any legitimate MUA usage.
  smtp_probe_threshold: 100               # per-IP connects before block (default: 100; explicit 0 disables)
  smtp_probe_window_min: 5                # sliding window in minutes (default: 5)
  smtp_probe_suppress_min: 60             # cooldown between repeat findings (default: 60)
  smtp_probe_max_tracked: 20000           # soft cap on tracked entries; oldest evicted (default: 20000)

  # Mail brute-force tracker (IMAP/POP3/ManageSieve via mail_logs source)
  mail_bruteforce_threshold: 5            # per-IP failed auths before block (default: 5)
  mail_bruteforce_window_min: 10          # sliding window in minutes (default: 10)
  mail_bruteforce_suppress_min: 60        # cooldown between repeat findings (default: 60)
  mail_bruteforce_subnet_threshold: 8     # unique IPs per /24 before subnet block (default: 8)
  mail_account_spray_threshold: 12        # unique IPs targeting one mailbox before visibility finding (default: 12)
  mail_bruteforce_max_tracked: 20000      # soft cap on tracked entries; oldest evicted (default: 20000)
  # Slow-brute pair, as above. A recent successful login from the source or
  # failures confined to mailboxes it holds established good standing for
  # keep the source on the advisory path instead of blocking. Also fires on
  # breadth alone: 10+ distinct walked mailboxes trigger regardless of count.
  mail_bruteforce_slow_threshold: 40      # failures before block (default: 40; 3-1024; explicit 0 disables)
  mail_bruteforce_slow_window_min: 360    # slow sliding window in minutes (default: 360; 1-10080)
  mail_brute_account_key: "builtin:dovecot-user" # builtin:dovecot-user | builtin:postfix-sasl | regex:<capture>
  # Mail login spray rules (SMTP and IMAP/POP3): long memory of failed and
  # clean logins per IP. A clean login earns the IP trust on that mailbox.
  # Enforce mode blocks last far longer than other blocks, so a busy host
  # holds many at once: size firewall.deny_temp_ip_limit before enabling it.
  mail_spray_mode: observe                # off | observe (findings only) | enforce (block) (default: observe)
  mail_spray_window_min: 10080            # memory of failed and clean logins in minutes (default: 10080; 60-10080)
  mail_spray_breadth_mailboxes: 2         # finding once one IP (an IPv6 /64) has failed on this many untrusted mailboxes, the current one included (default: 2; 2-10; explicit 0 disables)
  mail_spray_missing_networks: 3          # finding once this many networks have tried one non-existent mailbox, the current one included (default: 3; 1-50; explicit 0 disables)
  mail_spray_block_expiry: "720h"         # how long an enforce mode spray block lasts; other blocks keep block_expiry (default: 720h; 24h-2160h)
  # With customer standing, breadth alone raises an advisory. Other spray blocks use auto_response.block_expiry.
  modsec_escalation_hits: 3          # denies from one IP before ModSecurity escalation (default: 3)
  modsec_escalation_window_min: 10   # ModSecurity escalation window in minutes (default: 10)
  modsec_low_confidence_escalation_hits: 30 # low-confidence-only backstop (default: 30)

# --- Web server overrides ---
# Leave these empty to use auto-detected paths for the running platform.
web_server:
  type: ""                              # apache | nginx | litespeed; empty = detect
  config_dir: ""                        # optional Apache/Nginx config root
  access_logs: []                       # candidate access logs, replacing detected paths
  error_logs: []                        # candidate error logs, replacing detected paths
  modsec_audit_logs: []                 # candidate ModSecurity audit logs
  # Override the per-vhost access-log glob patterns. Empty uses the
  # auto-detected default for the panel (cPanel, Plesk, DirectAdmin,
  # bare Apache, or bare Nginx). Under /home, the account name or glob
  # (such as client*) also selects matching registered homes on /home2
  # and other cPanel home partitions. The original pattern still applies.
  # Point it at logs only the web server can write: a log owned by or
  # writable for a site account raises alerts but never blocks an address.
  domlog_globs: []
  # IPs or CIDRs trusted by periodic access-log scans and the challenge server
  # to append or replace X-Forwarded-For with their observed peer. Other
  # HTTP readers protect these addresses without reading that header.
  # Automatic responses never challenge or block a listed address, nor
  # block a subnet that holds one; queued blocks are discarded even while
  # blocking is deferred. Manual operator blocks still apply.
  # challenge.trusted_proxies entries count too. Addresses of this host
  # are never trusted. CSM skips an empty or unreadable entry and never
  # trusts one covering every address; csm validate warns about both,
  # and the daemon raises a High finding until a config without them runs.
  # Restart after correcting the lists; a reload keeps the running lists.
  # Legacy null or non-string scalar entries do not prevent startup,
  # reload or plain csm doctor; usable entries beside them still work.
  # Leave both lists empty to use the direct peer.
  trusted_proxies: []

# --- Infrastructure ---
infra_ips: []                           # management IPs/CIDRs/hostnames - never blocked

# --- Mail Logs ---
# Packaged releases include journald support. Custom builds need
# `make JOURNAL=1 build-yara` before `source: journal` can be selected.
mail_logs:
  source: auto                          # auto (journal when live storage and mail unit coverage are confirmed) | file | journal
  file: ""                              # optional path override for file source
  units: ["postfix", "postfix@-", "dovecot"]  # journal units for source=journal or auto fallback; postfix@- is the Debian/Ubuntu instance

# --- Stalwart ---
# Read only on hosts where the stalwart service is the mail server.
stalwart:
  log_dir: /var/log/stalwart            # where Stalwart writes stalwart.log.YYYY-MM-DD
  log_prefix: stalwart.log              # file name before the date suffix
  ports: []                             # non-standard listeners as PORT:PROTOCOL (smtp, imap, pop3, sieve, http), e.g. ["10465:smtp"]
  api_url: http://127.0.0.1:8080        # Stalwart admin API for csm stalwart setup and csm doctor; https unless on this host; file-only. Supply the admin login when running setup
  api_key_file: /etc/csm/stalwart-api.key  # API key CSM uses to act on Stalwart; a regular file owned by root with no group or other access (0600); file-only

# --- State ---
state_path: "/var/lib/csm/state"        # bbolt DB and state files

# --- Suppressions ---
suppressions:
  # Both times must be valid for the window to lower alert severity.
  upcp_window_start: "00:30"            # cPanel nightly update window start
  upcp_window_end: "02:00"              # cPanel nightly update window end; earlier than the start means the next day
  known_api_tokens: []                  # API tokens to ignore in auth logs (e.g. ["phclient"])
  ignore_paths: []                      # glob patterns to skip in file scans; keep empty, an exempt directory is where an attacker hides
  suppress_webmail_alerts: true         # don't alert on webmail logins
  suppress_cpanel_login_alerts: false   # don't alert on cPanel direct logins
  trusted_countries: ["RO"]             # requires a loaded GeoIP City or Country database; download credentials alone do not supply country data

# --- Auto-Response ---
auto_response:
  enabled: false
  kill_processes: false                 # kill malicious processes
  quarantine_files: false               # move malware to quarantine; remove backdoor loader lines from shell startup files and crontabs, and new unpackaged entries from /etc/ld.so.preload
  max_file_actions_per_hour: 50         # shared quarantine and file-cleaning attempt budget
  max_file_actions_per_account_per_hour: 10  # per-account share of the same rolling hour
  max_file_action_failures_per_hour: 3   # pause automatic file response after repeated failures
  suspend_mailboxes: true               # suspend a mailbox when its compromise evidence adds up
  block_ips: false                      # block attacker IPs via firewall
  block_expiry: "24h"                   # positive temporary block duration, default 24h. Also limits retries for customer addresses
  http_asn_crawl_tempban: "24h"         # Critical ASN-crawl subnet ban duration
  # Shared scan-driven block budget; 0/omitted selects 50.
  # Also sets the admission ledger ceiling: 0/omitted selects 1000, capped at 20000.
  # A value sets both, so leave it out unless the ceiling should be lower too.
  # Outside dry run, with the firewall on, the ledger caps the IP blocks it applies.
  # See Automatic response admission in the API reference.
  # max_blocks_per_hour: 0
  enforce_permissions: false            # auto-chmod 644 world/group-writable PHP files; outside dry run, also remove setuid/setgid bits system packages do not ship
  fix_wp_cron: false                    # on perf_wp_cron findings, auto-disable WP-Cron and install a per-user system cron
  http_scanner_action: "challenge"      # response for http_scanner_profile: "challenge" (default) routes to the PoW page, "block" bans the IP
  block_cpanel_logins: false            # allow blocks for webmail brute force, API authentication failures and realtime FTP authentication failures. Successful cPanel logins never trigger a block or challenge.
  netblock: false                       # auto-block IPv4 /24 or IPv6 /64 subnets
  netblock_threshold: 3                 # IPs from same IPv4 /24 or IPv6 /64 before subnet block; minimum 2, omit for the default
  netblock_window: "168h"              # blocked IPs count this far back, expired blocks included; the admission rule counts over at most 168h and `csm doctor` warns past it with netblock on; omit for the 168h default
  permblock: false                      # lengthen repeat offenders' blocks to 30 days
  permblock_count: 4                    # temp blocks before the 30-day block; minimum 2, omit for the default
  permblock_interval: "168h"            # positive counting window, default 168h. Admission counts up to 168h and warns if permblock_count x block_expiry cannot fit
  clean_database: false                 # auto-drop confirmed malicious DB objects after backup
  clean_htaccess: false                 # auto-clean .htaccess directives flagged by hardened detectors (backups under /opt/csm/quarantine/pre_clean/); also switches off site settings that disable PHP Shield, and csm enable --php-shield then locks them out
  virtual_patch_exposed_files: "off"    # off, manual CLI apply, or dry-run-gated auto apply except sample SQL
  disable_enforce_af_alg: false         # suspend periodic AF_ALG hardening re-assertion
  copy_fail_kill_process: false         # kill processes caught opening AF_ALG sockets via the live listener
  mail_auth_recovery:
    restart_enabled: false              # opt-in restart after sustained cPanel mail auth backend outage
    down_grace: "10m"                   # continuously-down duration before restart
    max_restarts_per_hour: 3            # hourly restart-attempt cap
    restart_command: "/usr/local/cpanel/scripts/restartsrv_dovecot"
  dry_run: true                         # safe default; previews IP blocks, web-exposed-file virtual patches, mailbox suspensions and mail holds, removal of added setuid/setgid bits and new ld.so.preload entries, and re-applying lost hardening fixes
  verdict_callback:
    enabled: false                      # call panel before each auto-block
    url: ""                             # POST target for verdict requests
    hmac_secret: ""                     # signing secret, or use hmac_secret_env
    hmac_secret_env: ""                 # env var read at call time
    allow_unsigned: false               # true only for staged unsigned rollouts
    require_response_signature: true    # reject unsigned callback replies
    timeout_sec: 2                      # callback request timeout

  # PHP-relay auto-freeze. Off by default; only kicks in on cPanel hosts
  # where email_protection.php_relay.enabled is true. dry_run defaults to
  # true even when freeze is true, so an operator who enables freeze
  # without thinking gets a dry-run rather than a live exim -Mf storm.
  # Override at runtime with `csm phprelay dry-run on|off|reset`.
  php_relay:
    freeze: false                       # opt in to wire the exim -Mf hook into the alert pipeline
    dry_run: true                       # safe default; flip with `csm phprelay dry-run off [--persist]`
    max_actions_per_minute: 60          # rolling 60s cap on exim -Mf invocations

# --- Detection ---
detection:
  # Known-vulnerable WordPress plugin matching is default-on and alert-only.
  # Omit for the default, or set false to disable it. Allow entries suppress
  # only the exact reviewed slug and installed version.
  # vulnerable_plugin_scanning: true
  vulnerable_plugin_allow: []           # entries: <slug>@<version>, case-insensitive
  # db_object_scanning is tri-state: omit for the default (on),
  # `false` to explicitly disable. When off, the MySQL persistence
  # scanner emits no findings; the manual `csm db-clean --drop-object`
  # CLI keeps working for operator-driven cleanup.
  # db_object_scanning: true
  db_object_allowlist: []               # entries: <account>:<schema>:<type>:<name> -- suppresses db_unexpected_* warnings only
  admin_overlap_min_accounts: 2         # raise only if routine shared-admin accounts are expected on this host
  admin_overlap_trusted_emails: []       # exact reviewed admin emails that may manage multiple cPanel accounts
  admin_overlap_trusted_domains: []      # exact reviewed email domains for developer or reseller admin accounts
  # rescan_on_signature_update: true    # tri-state; omit for default-on, false pauses queued rescans
  af_alg_backend: "auto"                # auto | bpf | auditd | none
  connection_tracker_backend: "auto"    # auto | bpf | legacy | none
  connection_poll_interval: 30s         # legacy connection tracker interval
  exec_monitor_backend: "auto"          # auto | bpf | legacy | none
  exec_monitor_poll_interval: 30m       # legacy process monitor interval
  sensitive_files_backend: "auto"       # auto | bpf | legacy | none
  sensitive_files_poll_interval: 5m     # sensitive-file poll/watchset refresh interval
  placement_backend: "auto"             # auto | bpf | legacy | none; files renamed or hard-linked into a site; restart required
  direct_smtp_egress:
    enabled: false                      # detect non-MTA local processes opening outbound SMTP
    backend: "auto"                     # auto | bpf | legacy | none
    dry_run: true                       # safe default for detector-scoped action
    ports: [25, 465, 587]               # destination ports to inspect
  bad_asn_outbound:
    enabled: false                      # off by default; third leg of the host_takeover chain. Needs the GeoLite2-ASN database and operator-supplied ASN lists
    blocked_asns: []                    # ASNs always treated as bad (e.g. known bulletproof hosters)
    allowed_asns: []                    # non-empty switches to allowlist mode: any destination ASN outside this set is treated as bad

# --- BPF Enforcement ---
bpf_enforcement:
  enabled: false                        # master switch for in-kernel denial
  dry_run: true                         # log intended denials, allow the connect
  direct_smtp_egress: false             # gate enforcement on direct SMTP egress matches
  verdict_callback: false               # userspace advisory callback after the BPF decision

# --- Challenge Pages ---
challenge:
  enabled: false                        # enable PoW challenge pages instead of hard block
  listen_addr: 127.0.0.1                # bind address; 0.0.0.0 for direct redirects, unix:/run/csm/challenge.sock for a proxy on this host
  listen_port: 8439                     # TCP port; ignored when listen_addr uses unix:
  listen_group: ""                      # group allowed to open the unix: socket; the group your proxy runs as
  tls_cert: ""                          # optional HTTPS cert for direct/public challenge listener
  tls_key: ""                           # optional HTTPS key for direct/public challenge listener
  public_url: ""                        # required by webserver-integration, e.g. https://host:8439/challenge
  secret: ""                            # HMAC secret for tokens (auto-generated if empty); issued tokens end at a restart either way
  difficulty: 2                         # SHA-256 proof-of-work difficulty 1-5 (default: 2; 0 also means 2)
  trusted_proxies: []                   # proxies in front of this listener; HTTP checks trust them too
  port_gate:
    enabled: false                      # nftables gate for non-loopback challenge listener
  captcha_fallback:                     # widget when the browser cannot finish the puzzle (default off)
    provider: ""                        # "turnstile" | "hcaptcha" | "" (off)
    site_key: ""                        # public key embedded in the widget
    secret_key: ""                      # verified server-side
    timeout: 10s
  verified_session:                     # signed-cookie bypass for authenticated operators
    enabled: false
    cookie_name: csm_admin_session
    ttl: 4h
    admin_secret: ""                    # POST'd to /challenge/admin-token to mint cookie
  verified_crawlers:                    # reverse-DNS forward-confirm for search crawlers
    enabled: false
    providers: []                       # names: googlebot | bingbot
    cache_ttl: 15m

# --- PHP Shield ---
php_shield:
  # On CloudLinux, PHP runs inside a CageFS cage that cannot see the Shield
  # event socket. Installing or upgrading the Shield registers its root-owned,
  # non-writable directory in /etc/cagefs/cagefs.mp. Existing cages must be
  # remounted during a maintenance window: cagefsctl --remount-all recreates
  # every LVE on the host and disrupts running cages. A conflicting mount entry
  # is left unchanged.
  # csm doctor checks the event mount in running tenant cages. CSM's own
  # worker services are not cages and are left out of that check.
  # Rewritten command-parameter probes are quieted only when the Shield's
  # source fingerprint matches CSM's verified CMS content cache. Install the
  # updated Shield with csm install --php-shield-only; older events, unverified or
  # modified scripts, and incomplete request paths still alert. All recognized
  # observations remain in the root-only event archive, including quiet probes.
  # This does not verify code included by the entry script; content scanning
  # and runtime protection remain necessary.
  # A failed eval() is High, except when the reported eval() call sits in a
  # root-owned file that no account can change, such as the wp-cli bundled with
  # WP Toolkit running "wp eval". That file and every directory above it must be
  # root-owned, not symlinks, and not group or world writable when the event
  # arrives; such a failure is Warning. Tenants can already disable the
  # Shield in their own PHP processes. Every event field can be forged, so
  # this verifies only the reported path's ownership and permissions, not
  # the sender or evaluated code. A web request reaching such an eval() is
  # still reported at Warning. An ownership check that fails or times out
  # keeps the event at High, and a hung check does not delay later events.
  # Receives PHP Shield events and emits alerts. With the Shield installed, CSM
  # also loads it into every supported PHP version that has no Shield setting
  # yet and restarts that PHP. Install it with csm enable --php-shield.
  enabled: false
  # Accounts where the Shield reports what it would block instead of
  # blocking it. Only root can set this; an account cannot opt itself out.
  # Applied when CSM starts.
  exempt_accounts: []

# --- Reputation ---
reputation:
  abuseipdb_key: ""                     # AbuseIPDB API key for IP reputation lookups
  whitelist: []                         # IPs to never flag as malicious
  # Async PTR + forward-A verification for IPs that claim search-engine
  # bot UAs (Googlebot, Bingbot, Applebot). When an IP claims a bot UA
  # but reverse DNS does not confirm it, the request counts toward
  # http_ua_spoof. Transient DNS lookup failures fail open and are
  # retried later. Set false only if your resolver is unreliable. See
  # docs/src/auto-response.md for the always-block behavior.
  bot_verify_enabled: true              # default: true
  verified_bots: []                     # optional custom crawler identities
  # verified_bots:
  #   - name: "seranking"               # rDNS-verified crawler
  #     ua_substrings: ["serankingbacklinksbot"]
  #     rdns_suffixes: ["seranking.com"]
  #   - name: "perplexitybot"           # AI agent verified by published IP ranges
  #     ua_substrings: ["perplexitybot"]
  #     ip_ranges: ["18.97.9.96/29", "18.97.1.228/30"]
  bot_ranges:                           # built-in AI-crawler range refresh
    auto_update: true                   # default: true; restart required to change
    update_interval: "24h"              # default: 24h, minimum: 1h
  rspamd:
    enabled: false                      # include rspamd rolling history in IP reputation
    url: "http://127.0.0.1:11334"       # rspamd controller URL
    token: ""                           # controller password, or use token_env; not needed for a loopback url
    token_env: ""                       # env var read at query time
  upstream:
    enabled: false                      # include panel-side threat-intel cache scores
    url: ""                             # HTTPS base URL; HTTP only allowed for loopback
    token: ""                           # bearer token, or use token_env
    token_env: ""                       # env var read at query time
    cache_ttl_min: 15                   # local cache TTL for upstream scores
    timeout_sec: 5                      # upstream request timeout
  report:
    enabled: false                      # opt-in abuse report delivery; restart required
    classes: []                         # bruteforce | credential_stuffing | bad_asn_egress | spam | web_attack; php_relay is accepted but not reported at present
    spool_path: ""                      # default: <state_path>/abuse_reports.db
    spool_max: 10000                    # max queued reports, shared by all targets
    targets:
      - name: ""                        # stable target name
        url: ""                         # HTTPS collector URL; HTTP only allowed for loopback
        transport: "hmac"               # hmac | ed25519 (the central abuse database accepts ed25519 only)
        node_id: ""                     # sender node ID
        key_id: ""                      # receiver key ID
        key_env: ""                     # HMAC secret or Ed25519 private key env var
        token_env: ""                   # optional bearer token env var for HMAC targets
  central:
    enabled: false                      # opt-in central scored-set consume; restart required
    set_url: ""                         # HTTPS scored-set endpoint; HTTP only for loopback
    pubkey_env: ""                      # env var with Ed25519 public key hex
    auth_target: ""                     # report target whose node key signs downloads
    refresh_interval: 6h                # pull interval; default 6h
    action: "challenge"                 # off | challenge | block_if_local_corroborated
    block_threshold: 60                 # score needed before local corroboration can block

# --- Signatures ---
signatures:
  rules_dir: "/opt/csm/rules"           # YAML signature rules directory
  update_url: ""                        # remote URL to fetch rule updates
  auto_update: false                    # auto-download rules on schedule
  update_interval: ""                   # how often to check (e.g. "24h")
  signing_key: ""                       # required for any remote rule update path; 64-char hex Ed25519 public key
  allow_rule_count_decrease: false      # permit a deliberate drop below half the installed YAML rule count
  yara_forge:
    enabled: false                      # auto-fetch YARA Forge community rules
    tier: "core"                        # "core", "extended", "full" (default: "core")
    update_interval: "168h"             # how often to check for updates (default: weekly)
    download_url: ""                    # signed ZIP URL/template; supports {tier} and {version}
  disabled_rules: []                    # rule names to switch off, in Forge and in the shipped rules
  # yara_worker_enabled: true           # omit for the default: YARA-X runs in locked-down worker units; `false` runs it inside the root daemon

# signatures.signing_key is mandatory whenever either signatures.update_url
# is set or signatures.yara_forge.enabled is true. It must be the hex
# Ed25519 public key used to verify detached .sig files for rule bundles.
# Remote update URLs must use HTTPS and must not point at localhost,
# loopback, link-local, unspecified, or RFC1918 / ULA private addresses.
#
# YARA Forge upstream GitHub releases do not publish CSM detached signatures.
# To enable automatic Forge updates, mirror the ZIPs, sign each ZIP, publish
# the signature at the ZIP URL plus .sig, and set yara_forge.download_url to
# that signed mirror. Otherwise leave update_url empty and yara_forge.enabled
# false.

# --- Web UI ---
webui:
  enabled: true
  listen: "0.0.0.0:9443"               # address:port for HTTPS server
  auth_token: ""                        # API/login credential (auto-generated on install)
  auth_token_issued_at: ""              # optional UTC RFC3339 issue time; recorded on install
  auth_token_expires_at: ""             # optional UTC RFC3339 expiry; empty never expires
  session_lifetime: "24h"               # browser absolute expiry; maximum 720h; restart required
  session_idle_timeout: "30m"           # browser idle expiry; restart required
  require_mfa: false                    # true: every admin browser login needs an authenticator code; enroll first; restart required
  tokens: []                            # scoped tokens: name/token/scope, optional issued_at, expires_at and allowed_ips (scope: admin, read or unban)
  metrics_token: ""                     # optional Bearer token for /metrics only
  metrics_token_issued_at: ""           # optional UTC RFC3339 issue time; rotate with metrics_token, then SIGHUP
  metrics_token_expires_at: ""          # optional UTC RFC3339 expiry; empty never expires
  tls_cert: ""                          # path to TLS certificate PEM file
  tls_key: ""                           # path to TLS private key PEM file
  ui_dir: ""                            # path to UI files on disk (default: /opt/csm/ui)
  allowed_origins: []                   # extra browser origins ("https://host[:port]") allowed to call the API; loopback is always allowed

# --- MCP (read-only endpoint for support agents) ---
mcp:
  enabled: false                        # serves /mcp on the Web UI listener; needs webui.enabled: true; restart required
  tokens: []                            # name/token, optional issued_at, expires_at and allowed_ips; all read-only, never valid on the Web UI

# --- Email AV ---
email_av:
  enabled: false
  clamd_socket: "/var/run/clamd.scan/clamd.sock"  # path to ClamAV daemon socket; while it does not answer, CSM looks for clamd in the usual packaged locations
  scan_timeout: "30s"                   # per-attachment scan timeout; must be more than zero
  max_attachment_size: 26214400         # max single attachment size in bytes (25MB)
  max_archive_depth: 1                  # archive levels unpacked (1: attached archives only); a deeper archive counts as not fully scanned
  max_archive_files: 50                 # max files extracted per archive; also caps encrypted member names reported per message
  max_extraction_size: 104857600        # max total extraction size in bytes (100MB)
  quarantine_infected: false            # true moves infected messages to quarantine; false delivers them with a Critical email_malware finding
  scan_concurrency: 4                   # parallel scan workers
  fail_mode: "open"                     # behavior when a scan cannot complete: "open" (default) delivers; "tempfail" defers so Exim retries
  # One unavailable engine does not make a scan incomplete: mail is scanned
  # with the other one, delivered, and CSM raises email_av_degraded. An engine
  # that answers and then fails or times out does make the scan incomplete.
  # Permission events have a five-second scan hold budget. When it expires,
  # the open is allowed ("open") or denied for retry ("tempfail"); an admitted
  # scan continues. A full scan queue applies the same policy immediately.
  # When messages repeatedly cannot start scanning within the hold budget, or
  # find the scan queue full, CSM raises email_av_hold_bypass and stops
  # queueing new scans for five minutes. A hold that runs out while the
  # message is already being scanned does not count. During this cooldown new
  # opens are allowed unscanned ("open") or deferred ("tempfail"). Scanning
  # resumes automatically afterwards; bypassed messages are not scanned later.
  # If the alert queue is full, CSM sends the finding on a later mail open.
  # One sender's messages normally use at most half the scan_concurrency
  # slots (at least one), leaving slots for others when concurrency exceeds
  # one. The sender is the authenticated user, else the sending address (an
  # IPv6 /64), else the local account. Incomplete sender fields are ignored
  # when choosing the sender. Mail relayed through a filtering gateway,
  # unauthenticated mail submitted over SMTP from localhost, and bounces Exim
  # creates each count as one sender. Further messages wait without taking a slot;
  # when their hold budget runs out they follow fail_mode and are still
  # scanned afterwards. When too many messages from one sender are waiting,
  # further ones are scanned at once without waiting their turn. This overflow
  # can use every scan slot; email_av_source_backlog names the sender, at most
  # once a minute.
  # An archive that lists more than ten times max_archive_files entries, or
  # whose decompressed data passes max_extraction_size, counts as not fully
  # scanned and follows fail_mode. Nested archives share that budget. So do
  # corrupt gzip trailers, data after a tar end marker, legacy sparse tar
  # members and zip directory entries that carry data, at any nesting level.
  # Empty members and directories remain valid.
  # Late malware results can quarantine only the original, unlocked message.
  # Messages in active delivery, replaced spool files, and messages with a
  # pending delivery journal are left untouched with email_av_quarantine_error.
  # email_av_late_verdict means an allowed open later received a scan decision
  # to stop delivery; it does not mean a previously deferred message escaped.
  # Password-protected archive attachments are outside fail_mode. Their members
  # cannot be read without the password, so no retry ever makes them scannable
  # and "tempfail" would defer the message until it bounced. CSM delivers them
  # and reports email_av_encrypted_archive naming the archive and the member,
  # at most once an hour. A full alert queue does not consume this allowance.
  # Encrypted member names are capped at max_archive_files per message; the
  # warning counts any additional encrypted members without deferring delivery.
  # Both encryption schemes are covered:
  # legacy ZipCrypto and WinZip AES. Blocking such mail outright is an Exim
  # policy decision and is not something CSM does for you.
  # Attachments are unpacked in locked-down worker processes, one per
  # scan_concurrency slot, started on first use. When a worker cannot finish,
  # the message counts as not fully scanned:
  #   worker deadline reached     "parse worker timed out"
  #   worker memory cap reached   "parse worker ran out of memory"
  #   worker crashed or exited    "parse worker crashed"
  #   reply failed validation     "parse worker reply rejected"
  #   worker unit cannot start    "parse isolation unavailable"
  #   unit keeps failing to start "parse worker failing repeatedly"
  #   message failed twice before "parse worker failed on this message before"
  # The first four and the last are caused by the message. Outside observe
  # mode they request deferral whatever fail_mode says, so Exim retries it.
  # Deferral requires a permission event that is still holding delivery;
  # notification-only mode cannot block it. The two unit failures, and a unit
  # still starting when the scan deadline passes, follow fail_mode.
  # The first four raise email_av_parse_worker_failed, naming the message and
  # its sender, at most once a minute; a rejected reply also raises a Critical
  # email_av_parse_worker_rejected. The next two raise a Critical
  # email_av_isolation_unavailable. Each Critical finding is raised at most
  # once an hour. A message whose worker failed twice within a day is not
  # unpacked again on later delivery attempts, including after a spool watcher
  # restart. Failed starts, cancellation and local descriptor exhaustion do
  # not count against messages or senders. When messages from one sender
  # make workers fail three times, each within ten minutes of the one before,
  # a High email_av_parse_worker_source names the sender, at most once every
  # ten minutes. This advisory reports scan failures, not delivery outcomes.
  # It never blocks automatically, and blocking an address does not hide it.
  worker_memory_limit: 536870912        # memory and swap cap of each attachment worker in bytes (512 MiB); minimum 134217728 (128 MiB)
  # Up to scan_concurrency attachment workers run at once, and each may use up
  # to worker_memory_limit. A worker that reaches it is killed and the message
  # is deferred as "parse worker ran out of memory"; raise the limit if
  # ordinary mail reaches it. The phishing-kit zip worker keeps the default
  # cap. Changing it takes effect after a daemon restart.
  keep_crash_samples: false             # keep copies of messages and tenant zips that crash an attachment worker
  # Crash samples are for diagnosing worker crashes. They hold customer mail
  # and tenant files: they are readable by root only, stored in parse-crashes
  # under the state directory, capped at 20 samples and 500 MiB, and deleted
  # after 7 days, also after this setting is turned off. A link in place of
  # the parse-crashes directory is refused. Failed or incomplete copies are
  # discarded without changing the scan verdict or findings.

# --- Email Protection ---
email_protection:
  password_check_interval_min: 1440     # how often to audit email passwords (default: 1440)
  high_volume_senders: []               # accounts expected to send high volume (skip rate alerts)
  rate_warn_threshold: 50               # emails per window before warning (default: 50)
  rate_crit_threshold: 100              # emails per window before critical (default: 100)
  rate_window_min: 10                   # rate check window in minutes (default: 10)
  known_forwarders: []                  # expected forwarders and Sieve :copy rules

  # PHP-relay detector (cPanel only; gated by platform.IsCPanel at startup).
  # Off by default. When enabled, the daemon spawns the inotify spool
  # watcher, runs a startup spool walk, and starts the Path 2b retro scan
  # on /var/log/exim_mainlog. See docs/src/detection-realtime.md#php-relay
  # for what each path actually triggers on.
  php_relay:
    enabled: false                      # opt in to start the watcher
    rate_window_min: 5                  # Path 1 rolling window
    header_score_volume_min: 5          # Path 1: don't score until script has emitted N msgs
    absolute_volume_per_hour: 30        # Path 2 threshold per script (10-1000)
    account_volume_per_hour: 0          # Path 2b operator override; 0 = auto-derive from cpanel.config maxemailsperhour
    fanout_distinct_scripts: 3          # Path 4 threshold
    fanout_distinct_recipients: 5       # Path 2 + Path 4 recipient-diversity gate; 0 disables only this gate
    fanout_window_min: 5                # Path 4 window
    ip_recipient_spread: 5              # Path 6 threshold: distinct outside recipients per client IP (1-100); whole number; 0 disables Path 6
    ip_recipient_window_hours: 24       # Path 6 window in hours (1-168); whole number; 0 uses the default (24)
    ip_recipient_mode: observe          # Path 6 response: observe (findings only, default) or enforce (challenge, then block)
    policies_dir: "/opt/csm/policies/php_relay"  # optional mailer_classes.yaml + http_proxy_ranges.yaml (replaces the built-in proxy list); SIGHUP-reloadable
  cloud_relay:
    allow_users: []                     # full mailbox opt-outs for cloud-relay detection
    allow_domains: []                   # domain-wide opt-outs for cloud-relay detection

  # Email forward guard (cPanel only). Opt-in MTA-native enforcement for
  # external forward copies. Enforce mode can hold null-sender backscatter,
  # bad-sender-IP and spam-flagged copies before they relay to an external
  # provider, while the local mailbox copy still delivers. Spam-flagged means
  # the message carries X-Spam-Status: Yes, as antispam adds when it tags.
  # Any X-Spam-Status field with a Yes verdict counts, ignoring letter case.
  # Other text does not count as a spam verdict.
  # Malware and auth-fail signals are accounted in dry-run until Exim content
  # scanning is wired. CSM is not in the live mail path; an installed Exim rule
  # can keep holding matching copies even if the daemon is down. Held copies can
  # be released or deleted from the Email page.
  forward_guard:
    enabled: false                      # master switch (default off)
    dry_run: true                       # account/log only, do not actually hold (default true)
    quarantine_retention_days: 14       # held copies older than this are deleted; 0 keeps them
    hold_signals:                       # signal toggles, each default true
      bounce_backscatter: true          # null-sender bounce backscatter (enforceable)
      spam_flagged: true                # message carries X-Spam-Status: Yes (enforceable)
      malware: true                     # message carries malware (dry-run/accounting only)
      bad_sender_ip: true               # originating IPv4 or IPv6 address has bad reputation (enforceable)
      auth_fail: true                   # sender failed SPF/DKIM/DMARC auth (dry-run/accounting only)

  # Inbound spam filtering through rspamd on cPanel and Postfix hosts. Opt-in.
  # The operator installs rspamd and adds the scan socket. On cPanel CSM writes
  # the Exim hooks and its own rspamd settings, and each account's Spam Filters
  # switch decides whether its mail is filtered. On Postfix CSM writes only
  # rspamd files, every local domain is filtered and `exempt` lists the
  # exceptions. See docs/src/antispam.md.
  antispam:
    enabled: false                      # master switch (default off)
    dry_run: true                       # scan and log only; no reject, tag or split (default true)
    rspamd_socket: /run/rspamd/csm-normal.sock  # rspamd scan socket, not the reputation.rspamd controller
    reject_score: 15                    # reject at or above this rspamd score (default 15)
    tag_score: 6                        # add X-Spam-Status: Yes at or above this score (default 6)
    feeds:
      enabled: []                       # optional feeds, e.g. [mailspike, psbl]; see docs/src/antispam.md
      spamhaus_dqs_key_file: ""         # root-owned file holding the Spamhaus DQS key; needed only for spamhaus_dqs
    learning:
      enabled: false                    # learn from mail users move to Spam (cPanel) or Junk (Postfix) and keep one message per cluster; needs antispam; see docs/src/antispam.md
      redis_socket: ""                  # Unix socket of a Redis used only by learning, e.g. /run/redis-csm/redis.sock; Postfix needs one, cPanel uses rspamd's Redis when empty
      reporter: domain                  # Postfix only: one learning vote per mail domain (domain) or per mailbox (mailbox)
    exempt: []                          # Postfix only: recipient domains and mailboxes never filtered or learned from, e.g. [example.com, postmaster@example.net]

# --- Firewall ---
firewall:
  enabled: false

  # Open ports (IPv4). If sshd listens on a port other than 22, add
  # that port. TCP 853 is DNS-over-TLS; UDP 853 is DNS-over-QUIC.
  # 6277/24441 are DCC/Pyzor network checks used by SpamAssassin.
  tcp_in: [20,21,22,25,26,53,80,110,143,443,465,587,853,993,995,2077,2078,2079,2080,2082,2083,2091,2095,2096]
  tcp_out: [20,21,25,26,37,43,53,80,110,113,443,465,587,853,873,993,995,2082,2083,2086,2087,2089,2195,2325,2703]
  udp_in: [53,443,853]
  udp_out: [53,113,123,443,853,873,6277,24441]

  # IPv6
  ipv6: false
  tcp6_in: []                           # if empty, uses tcp_in
  tcp6_out: []                          # if empty, uses tcp_out
  udp6_in: []                           # if empty, uses udp_in
  udp6_out: []                          # if empty, uses udp_out

  # Restricted ports (infra IPs only)
  restricted_tcp: [2086,2087,2325,9443] # WHM and CSM Web UI ports

  # One TCP port opened to listed sources only. See firewall.tcp_in_allow
  # below.
  tcp_in_allow: []
  # tcp_in_allow:
  #   - port: 3306
  #     sources: [203.0.113.10, 198.51.100.0/28]

  # Outbound ports a service on this host needs. Checked, never added to
  # the policy: validation warns when an effective family policy omits one.
  # Integrations declare theirs in their own conf.d fragment.
  required_tcp_out: []

  # Passive FTP data ports. Left unset, 49152-65534 is opened on cPanel hosts
  # and hosts with pure-ftpd, proftpd or vsftpd installed, and stays closed
  # elsewhere. Explicit values take precedence; set both to 0 to close it.
  # passive_ftp_start: 49152
  # passive_ftp_end: 65534

  # Destination-scoped outbound TCP. tcp_out holds single ports only, so a
  # port range can only be expressed here -- needed when this host is an FTP
  # *client* and must open passive data connections to a known source.
  # dst takes an IP or CIDR. 0.0.0.0/0 means any IPv4 destination; ::/0 means
  # any IPv6 destination. Each rule applies to its own address family, and
  # validation warns: a wide range to anywhere is the outbound path the
  # output chain exists to close. When smtp_block is on, these rules follow
  # its guard and ranges that overlap smtp_ports are rejected.
  # An IPv6 destination emits no rule unless firewall.ipv6 is true.
  # IPv4-mapped prefixes under ::ffff:0:0/96 are treated as IPv4 prefixes.
  # Lockout warnings only credit valid rules in the connection's family;
  # scoped exceptions still warn because hostname resolution is not checked.
  tcp_out_allow: []
  # tcp_out_allow:
  #   - dst: 203.0.113.10/32
  #     port_start: 49152
  #     port_end: 65534

  # Peer-scoped protocols without ports, such as VRRP between the members of
  # a high-availability pair. See firewall.protocol_allow below.
  protocol_allow: []
  # protocol_allow:
  #   - protocol: vrrp
  #     peers: [192.0.2.11, 2001:db8::11]

  # Infra IPs/CIDRs/hostnames for firewall rules
  infra_ips: []

  # Rate limiting. SYN/conn-rate/UDP are dual-stack (IPv6 keyed per /64);
  # conn_limit is IPv4-only.
  conn_rate_limit: 200                  # new connections/min per source (CGNAT-tolerant; IPv6 per /64; 0 = disabled; null = default)
  syn_flood_protection: true            # per-source SYN flood meter (IPv6 per /64)
  conn_limit: 400                       # max concurrent connections per IPv4 source, IPv4 only (0 = disabled)
  drop_ipv4_options: true               # drop inbound IPv4 TCP carrying IP options, ahead of every accept (CVE-2026-98432 trigger)
  block_forwarded: true                 # blocks also cover traffic this host forwards (container ports, port forwards)

  # Per-port flood protection: rate-limit new connections per source IP (IPv6 per /64) and IP family.
  # Defaults are sized for a busy mail host: 600/300s = 120 new conns/min/IP,
  # which tolerates a Thunderbird/iPhone client opening 5-15 parallel sessions
  # while still capping single-IP flood storms.
  port_flood:
    - port: 25
      proto: tcp
      hits: 600
      seconds: 300
    - port: 465
      proto: tcp
      hits: 600
      seconds: 300
    - port: 587
      proto: tcp
      hits: 600
      seconds: 300

  # DoS-exempt ranges: bypass configured DoS meters and subnet auto-blocks.
  # See firewall.dos_exempt_ranges below for full details.
  dos_exempt_ranges: []                 # CIDRs or single IPs exempt from connection/mail-port meters and subnet auto-blocks; /0 and bare hostnames rejected at load
  dos_exempt_known_mail_providers: true # also exempt Google and Microsoft mail-provider egress ranges; dynamic, cached, updated every 12h (default: true)

  # UDP flood protection (per-source meter; IPv6 per /64)
  udp_flood: true
  udp_flood_rate: 100                   # packets per second
  udp_flood_burst: 500                  # burst allowance

  # Country blocking
  country_block: []                     # ISO country codes to block, see firewall.md#country-blocking
  country_db_path: ""                   # leave empty for automatic updates in <state_path>/geoip or set a folder for your own lists

  # Silent drop (no logging)
  drop_nolog: [23,67,68,111,113,135,136,137,138,139,445,500,513,520]

  # IP limits
  deny_ip_limit: 3000                   # max permanent blocked IPs
  deny_temp_ip_limit: 500               # max temporary blocked IPs; 0 = unlimited for existing blocking; admission forecasts then plan for 10000; a negative value reads as 0 with a warning

  # Outbound SMTP restriction
  smtp_block: false                     # block outgoing mail except allowed users, with or without a tcp_out list
  smtp_allow_users: [cpanel, mailman]   # extra outbound SMTP users, also exempt from direct SMTP egress detection and BPF enforcement; root and the host's mail server users are always allowed
  smtp_ports: [25,465,587]

  # Local port locks: "PORT:user,user"; only these users and root may open
  # new connections to the port on this host
  local_port_locks: []

  # Dynamic DNS
  dyndns_hosts: []                      # hostnames to resolve and whitelist periodically

  # Logging
  log_dropped: true                     # log dropped packets
  log_rate: 5                           # log entries per minute

# --- GeoIP ---
geoip:
  account_id: ""                        # MaxMind account ID
  license_key: ""                       # MaxMind license key
  editions:                             # MaxMind database editions
    - GeoLite2-City
    - GeoLite2-ASN
  auto_update: true                     # auto-update GeoIP databases (default: true when credentials set)
  update_interval: "24h"                # update check interval

# --- ModSecurity ---
modsec_error_log: ""                    # path to Apache/LiteSpeed error log for ModSec parsing
modsec:
  rules_file: ""                        # empty: where CSM installs its rules; outside cPanel, another path keeps CSM from installing any
  overrides_file: ""                    # empty: the CSM file beside those rules
  reload_command: ""                    # command to reload web server (e.g. "/usr/sbin/apachectl graceful"); on cPanel, set it so CSM also activates its rule updates

# --- Performance ---
performance:
  enabled: true
  load_high_multiplier: 1.0             # load average / CPU cores multiplier for warning (default: 1.0)
  load_critical_multiplier: 2.0         # load average / CPU cores multiplier for critical (default: 2.0)
  php_process_warn_per_user: 20         # per-user PHP process count warning (default: 20)
  php_process_critical_total_multiplier: 5  # total PHP processes / CPU cores for critical (default: 5)
  error_log_warn_size_mb: 50            # error log size warning threshold (default: 50)
  error_log_critical_size_mb: 1024      # error log size that raises the finding to High (default: 1024)
  mysql_join_buffer_max_mb: 64          # MySQL join_buffer_size warning threshold (default: 64)
  mysql_wait_timeout_max: 3600          # MySQL wait_timeout warning threshold (default: 3600)
  mysql_max_connections_per_user: 10    # per-user MySQL connections warning (default: 10)
  redis_bgsave_min_interval: 900        # minimum seconds between Redis BGSAVE (default: 900)
  redis_large_dataset_gb: 4             # Redis dataset size warning threshold in GB (default: 4)
  wp_memory_limit_max_mb: 512           # WordPress memory_limit warning threshold (default: 512)
  wp_transient_warn_mb: 1               # WordPress transient data warning in MB (default: 1)
  wp_transient_critical_mb: 10          # WordPress transient data critical in MB (default: 10)
  wp_cron_fix:                          # tuning for the WP-Cron remediation (manual fix from the Web UI or auto_response.fix_wp_cron)
    interval_minutes: 15                # system cron frequency; default 15, clamped to [1, 60]
    php_bin: ""                         # override interpreter; empty = per-vhost PHP (inherit: .htaccess handler), then auto-detect

# --- Cloudflare ---
cloudflare:
  enabled: false                        # auto-whitelist Cloudflare IP ranges
  refresh_hours: 6                      # how often to refresh Cloudflare IPs, 1-168 (default: 6, also used for 0 or less); a list with an implausibly wide range is rejected

# --- Threat Intel ---
c2_blocklist: []                        # known C2 server IPs; connections with them are blocked
backdoor_ports: [4444,5555,55553,55555,31337]  # ports indicating backdoor activity

# --- Vulnerability data ---
advisories:
  enabled: true                         # download signed advisories daily; restart required
  url: "https://mirrors.pidginhost.com/csm/advisories/{version}/advisories.json.gz"  # needs a {version} directory with a file named latest beside it
  # signing_key:                        # hex Ed25519 public key required for custom URLs. The project URL has a built-in key.
  max_age: "168h"                       # csm doctor warns when the data is older

# --- Update check ---
updates:
  check_enabled: true                   # notify only; CSM never downloads or applies updates
  interval: "24h"                       # release check interval
  github_api_url: ""                    # optional release API mirror or test endpoint
  package_name: "csm"                   # apt/dnf package name for package-manager fallback

# --- Incidents ---
incidents:
  auto_close:
    enabled: true                       # auto-close idle open/contained incidents
    dry_run: false                      # log decisions without writing status changes
    by_kind:
      mailbox_takeover: 24h
      mailbox_bruteforce: 24h
      credential_spray: 24h
      web_attack: 24h
      web_account_compromise: 168h
  spray_suppression:
    enabled: false                      # collapse one-source credential spray into one incident
    dry_run: true
    distinct_mailboxes: 10
    severity_escalate_at: 50
    per_check: [email_auth_failure_realtime, pam_bruteforce, credential_stuffing]
    max_tracked_ips: 10000
    block_at_severity: ""              # "" | high | critical
  auto_block:
    enabled: false                      # block source IPs from incident correlations
    block_at_severity: ""              # "" | high | critical
    kinds: []                           # empty means all non-spray kinds with remote_ip

# --- Disabled checks (skip whole categories per host) ---
# Listed finding names disable the scheduled check runner(s) that emit them,
# including sibling findings from the same runner. Realtime findings are not
# affected. Use for whole categories that don't apply to a host (e.g. WAF/web
# checks on DNS-only cPanel servers, where httpd is installed but no virtual
# hosts serve traffic).
# For email-only suppression, use `alerts.email.disabled_checks` instead.
disabled_checks: []                     # e.g. [waf_status, waf_rules, waf_detection_only]

# --- Retention (bbolt growth control) ---
retention:
  enabled: false                        # opt-in; when true, a daily sweep prunes old entries
  findings_days: 90                     # keep active findings this long (0 disables the findings sweep)
  history_days: 30                      # keep findings-history entries and proven firewall
                                        # outcomes this long; it also sets how far back a
                                        # durable firewall action can be undone
  reputation_days: 180                  # keep IP reputation/attack entries this long
  sweep_interval: "24h"                 # how often the retention goroutine runs
  compact_min_size_mb: 128              # startup compaction floor; 0 disables auto-compaction
  compact_fill_ratio: 0.5               # compact when used_bytes / file_size drops below this

# --- Scheduled backups (csm store export on a schedule) ---
backup:
  enabled: false                        # opt-in
  schedule: "24h"                       # time between exports; at least 1h
  destination_dir: "/var/lib/csm/backups"  # inside /var/lib/csm, outside state_path and signatures.rules_dir
  filename: "csm-{date}.csmbak"         # {date} is the run's UTC start time, e.g. 20261121T030000Z
  retention_days: 14                    # archives older than this are deleted; 1 to 3650

# --- Debug / diagnostics ---
debug:
  pprof_listen: ""                      # e.g. "127.0.0.1:6060"; MUST be loopback. Empty disables.
                                        # Reach it over SSH: go tool pprof http://127.0.0.1:6060/debug/pprof/heap
                                        # While listening, samples mutex and block contention; adds CPU overhead even without a profile request.

# --- Sentry (error reporting) ---
sentry:
  enabled: false                        # ship panics and selected errors to a Sentry server
  dsn: ""                               # Sentry project DSN
  environment: "production"             # e.g. "production", "staging"
  sample_rate: 1.0                      # 0.0 -> 1.0 (capture all errors)
  debug: false                          # SDK debug logs to stderr
```

## Alert classes

Every finding CSM reports is immediate or summary class. Summary class covers what CSM already handled on its own. CSM leaves those findings out of alert email and counts them for the [daily summary](#daily-summary) instead.

There is no setting for this policy. The same classes decide what `csm scan --alert` sends.

The retired `suppressions.suppress_blocked_alerts` key is ignored. A config that still sets it loads, and `csm validate` warns so you can delete the key.

### What is summary class

These findings are summary class:

- An attack from an address CSM blocked, before or in the same batch. A subnet block or netblock counts.
- An attack a challenge answers, while the address is on the challenge list or was routed there in the same batch.
- Applied block and challenge notices. This includes 30-day repeat-offender, subnet and netblock blocks, dry-run block verdicts, and the periodic count of applied automatic responses.
- Mail login advisories that never block, such as spray observe mode.
- PHP relay freeze dry runs and rate-limit deferrals that need no follow-up.

A challenge does not answer FTP or mail authentication failures, critical reputation sightings, or checks configured to require a hard block.

### Where summary-class findings go

| Destination | Receives summary-class findings |
|-------------|---------------------------------|
| Alert email and the generic alert webhook | No. CSM counts them for the daily summary instead. |
| Findings page, history, incidents, audit log, event stream, phpanel webhook | Yes. |

Summary-class findings never spend the hourly alert budget.

Only findings that would otherwise notify are counted. A suppression rule, or a check that never notifies, keeps its findings out of the summary too. Such a finding still counts as proof that CSM blocked or challenged an address, so attacks from that address are still summary class.

If CSM cannot record these findings for the daily summary, the alert run reports an error. Immediate alerts still go out.

### What is immediate

Everything else is immediate. That includes attacks whose source CSM did not block:

- Auto-response is off or in dry run.
- The block failed, was refused or is still queued.
- The check never blocks.

Some findings stay immediate even when the address is blocked, because blocking one address does not resolve them:

- compromise evidence
- successful logins
- unauthenticated WHM script requests
- suspicious mail content
- findings that summarize several sources

A block of an address inside a Cloudflare allow range leaves ports 80 and 443 open. Its notice and the web attacks from that address stay immediate.

Failed, paused or skipped automatic actions are immediate too, and so are auto-block queue and accounting notices.

### Webhook and muted checks

The generic webhook follows the same classes as email. `alerts.email.disabled_checks` mutes email only: a muted immediate finding still goes to the webhook, and a muted summary finding is still counted in the summary.

## Daily summary

Each day at 08:00 server local time CSM sends one summary of the findings it handled. It goes out even with nothing to report.

### Where it goes

| Channel | Receives the daily summary |
|---------|----------------------------|
| Alert email | Yes, when email alerts are on. |
| Generic alert webhook | Yes, when that webhook is on. The event is `daily_summary`, with the counts under `csm.summary`. See the [API reference](api.md#summary-and-customer-block-webhooks). |
| phpanel webhook | No. |

`alerts.block_digest.channel` selects live block alerts only. The daily summary uses every enabled alert channel.

### What it covers

The summary covers the window since the previous summary:

- Summary-class findings by check and severity, and how many of them come from checks muted by `alerts.email.disabled_checks`.
- Blocks applied, by kind, including netblocks and blocks lengthened to 30 days.
- Challenges, and mail login advisories that never block, such as spray observe mode.
- The 10 addresses with the most summary findings, with their country when GeoIP knows it.
- Automatic blocks that hit a known customer. CSM alerts you about each one at once, and the summary lists it again in case that alert failed to send. The summary lists up to 50 a day, then a count of further blocks.
- Dry-run block verdicts and spray observe-mode verdicts that would have blocked a known customer, listed alongside their finding counts. The summary lists up to 50 blocked addresses or networks a day, each once, then a count of further verdicts.
- With `alerts.block_digest.enabled`, watched-country blocks by country and category, once they reach `min_block`.

CSM tracks up to 1,000 source addresses a day. Past that, a new address takes the place of the one with the fewest findings. Heavy sources stay listed, and a count can be overstated, never understated.

Only the daemon counts findings. A one-off `csm scan --alert` prints every finding; its summary-class findings are neither emailed nor counted in the daily summary. CSM sends no hourly block digest email.

### Saving and delivery

CSM saves the counts at each `block_digest.interval` (one hour by default), after the final shutdown drain, and before delivery. A crash can lose the counts since the last save.

| Case | What CSM does |
|------|---------------|
| The host was down at 08:00 | Sends the missed summary at the next start. |
| A destination fails | Retries after one minute, then with the wait doubling up to one hour. A restart retries at once. |
| A destination keeps failing | Logs the first failure, and logs again when the wait reaches an hour. |
| A destination is already saved as successful | Does not retry it. |
| A delivery is pending | New findings accumulate in the next window. |
| The next summary is due and a destination still has not taken the previous one | Drops the previous one for that destination, logs it once and counts it as one lost notification. Then sends the new summary to every destination. |
| The summary state cannot be saved | Still sends the summary. The save warning backs off the same way as a failing destination. |
| CSM crashes after a destination accepts a summary but before CSM saves that success | Can send that summary again. |

### Clock changes

CSM checks for clock corrections every minute.

- When the clock moves back across one or more morning sends, CSM does not resend dates it already covered, including after a restart. Sending resumes on the first unsent local date.
- A send recorded more than two days ahead of the clock comes from a clock fault. CSM logs it once, ignores it and sends the next morning.

### Customer login history

Customer login history records the source addresses of authenticated cPanel, webmail, SMTP, IMAP, POP and FTP logins for 30 days. An address in this history is a known customer. An applied automatic block of a known customer is alerted at once; see [the known-customer block alert](auto-response.md#known-customer-block-alert).

What CSM records:

- Buffered logs keep their original login time, so reading old logs does not renew expired history.
- An FTP login keeps its authenticated account even when the displayed log record is shortened.
- FTP command text and failed login names do not count as successful logins.
- An IPv6 customer is recorded by its /64, so a host that changes privacy addresses stays known.

Each account holds a bounded number of addresses per log source. Logins without an account name share one budget. An FTP login counts against the hosting account that owns the FTP account.

History has two fixed halves:

- logins read from syslog: FTP, IMAP, POP and Postfix SMTP
- logins read from cPanel's session log and the Exim mainlog

Any local user can write to syslog, so each half trims only itself. A syslog login never replaces a session log or Exim login for the same address. When a half is full, the accounts holding the most addresses lose their oldest logins first, so a flood of logins evicts only its own accounts.

CSM saves the history every minute, and after the log readers stop during a clean shutdown.

## Web UI Exposure

An admin token can change firewall rules, files under account homes and most settings, so treat the Web UI as privileged access. The shipped `listen: "0.0.0.0:9443"` answers on every interface, because the browser connects to the daemon directly, including after the WHM plugin redirects it.

`csm validate` and `csm doctor` warn when all of these are true:

- The UI listens on a non-loopback address.
- An admin token has no `allowed_ips`, or allows an entire address family.
- The CSM firewall policy does not restrict that family.

These warnings do not make either command fail.

### Clearing the warning

Enabling the firewall alone does not clear the warning. Do one of these:

- Restrict the port in the CSM firewall. Keep the UI port out of public `tcp_in` and `tcp6_in` entries, or add it to `restricted_tcp` (which includes 9443 by default). Keep it outside the passive FTP range. Wildcard listeners can accept both address families, so also enable `firewall.ipv6`.
- Limit admin tokens with `allowed_ips`.
- Listen on `127.0.0.1:9443` and reach the UI through an SSH tunnel.

Except for `localhost`, hostnames are checked against both families without resolving DNS.

An external firewall may already restrict access, but configuration validation cannot verify it.

[Two-factor login](webui.md#two-factor-login) adds a code to browser logins but does not clear this warning. `csm validate` cannot see enrollments, and an unenrolled admin token still works as an API token. With `require_mfa` on, `csm doctor` names each unenrolled admin token that has no `allowed_ips`.

## TLS Certificates

The Web UI serves over HTTPS. Configure TLS certificates under `webui`:

```yaml
webui:
  tls_cert: "/var/cpanel/ssl/cpanel/mycpanel.pem"   # certificate PEM file
  tls_key: "/var/cpanel/ssl/cpanel/mycpanel.pem"     # private key PEM file
```

| Paths set | What CSM does |
|-----------|---------------|
| Both empty | Generates an ECDSA self-signed certificate and key under `state_path`. |
| Both set | Uses your certificate. |
| Only one | Invalid configuration. |

On cPanel servers, you can reuse the cPanel self-signed certificate; both the certificate and the key are in the same PEM file. For production, use a proper certificate from Let's Encrypt or your CA.

Rules for the files:

- The private key may appear before or after the certificates.
- The first certificate must be the leaf the Web UI serves, followed by any chain certificates.

Renewal only replaces an expiring CSM-generated leaf. It preserves the private key and all other contents of a combined file. Certificates issued outside CSM are left unchanged.

## Validation

```bash
csm validate           # syntax check
csm validate --deep    # syntax + connectivity probes (SMTP, webhooks)
csm config show        # display config with secrets redacted
```

## Editing csm.yaml by hand

CSM stores a sha256 of the main config in `integrity.config_hash` and a separate digest of the loaded drop-ins in `integrity.confd_hash`. It refuses to start if the files on disk disagree with those values.

This is a tamper-detection feature. It catches edits that were never recorded. It does not stop anyone who can write `/etc/csm`, because they can record new hashes too.

There are two supported ways to edit the file. Which one you use depends on the fields you touch:

| You changed | What to do |
|-------------|------------|
| Only fields that are safe to reload | Run `systemctl reload csm`. See [Fast path](#fast-path-sighup-reload-safe-fields-only). |
| Any other field | Run `csm rehash`, then restart. See [Restart path](#restart-path-unsafe-fields). |

### Fast path: SIGHUP reload (safe fields only)

The daemon accepts a change to a field tagged as hot-reload-safe without a restart. The safe top-level fields are `alerts`, `thresholds`, `detection`, `suppressions`, `auto_response`, `bpf_enforcement`, `reputation`, `email_protection`, `disabled_checks`, `confd` and `backup`. A few of their sub-keys behave differently; see [Sub-keys with their own reload rules](#sub-keys-with-their-own-reload-rules).

```bash
sudo cp /etc/csm/csm.yaml /etc/csm/csm.yaml.bak-$(date +%s)

# edit /etc/csm/csm.yaml with your favourite editor

sudo systemctl reload csm
sudo journalctl -u csm -n 20 --no-pager
```

`systemctl reload` sends SIGHUP (wired via `ExecReload=` in the unit file). The daemon then does this:

1. It re-reads the file and validates it.
2. It compares the file with the running config.
3. If every change is on a field tagged `hotreload:"safe"`, it swaps the new values into the live config and records the new integrity hashes on disk.

The next check tick sees the new thresholds. Fanotify marks are not dropped.

Check the journal for the reload result:

| Journal line | Meaning |
|--------------|---------|
| `SIGHUP: config reloaded; safe fields updated: [thresholds]` | Success. The new values are live. |
| `config_reload_restart_required: SIGHUP reload: restart-required fields changed: [hostname ...]; live config unchanged` | The running settings stay in effect. CSM attempts to record the validated config for the next restart and emits a Warning finding. If the journal reports a rehash failure, run `csm rehash` before restarting. |
| `config_reload_error: SIGHUP reload: parse failed ...` or `... validation error ...` | The file on disk is not loadable or fails `csm validate`. CSM emits a Critical `config_reload_error` finding. The live config is unchanged; fix the file and repeat. |

### Restart path: unsafe fields

Most fields are not tagged `hotreload:"safe"` and need a full restart. Examples are `hostname`, `state_path`, `webui.listen`, `firewall.*`, `email_av.*`, and anything the daemon sets up only once in its lifetime. Record the integrity hashes again before you restart:

```bash
sudo cp /etc/csm/csm.yaml /etc/csm/csm.yaml.bak-$(date +%s)

# edit /etc/csm/csm.yaml with your favourite editor

sudo /opt/csm/csm rehash     # re-records integrity hashes
sudo /opt/csm/csm validate   # syntax + value sanity
sudo systemctl restart csm
sudo systemctl status csm    # confirm active, no crash-loop
```

If the restart fails, most commonly because `rehash` was skipped, roll back with `sudo cp <backup> /etc/csm/csm.yaml && sudo systemctl restart csm`. The backup carries its own matching hash, so no second rehash is needed.

### Config-management tools

Config-management workflows (Ansible, Puppet, Chef) should work like this:

- For safe changes, notify `systemctl reload csm`, not `restart`. The daemon records the new hash itself, so no separate `csm rehash` step is required.
- For any change that may touch a restart-required field, run `csm rehash` before the restart notify fires.
- As an alternative, always send `reload` first and read the journal. Promote to `restart` only when the reload logs `restart-required`.

### When a reloaded value takes effect

The periodic scanners, the auto-response helpers (block, kill, quarantine, challenge, permission fix), alert dispatch and the heartbeat read the safe sections each time they run. They pick up a changed sub-key on the next tick.

A scan job for one account or the whole server uses the settings that are live when it starts.

A save from the Settings page runs the same apply steps as a SIGHUP. A changed threshold, reputation whitelist, verified-bot list, forward-guard setting or response ceiling reaches the live daemon at once.

The Settings API derives its restart hints from the same manifest that drives `config.Diff`, the comparison a reload runs. UI hints and SIGHUP behavior therefore cannot drift apart silently.

### Sub-keys with their own reload rules

These sub-keys sit under a safe section but do not simply apply on the next tick:

| Sub-key | On reload |
|---------|-----------|
| `reputation.verified_bots` | Applied on reload. When the list changes, CSM drops its cached bot verdicts, so each address is checked again against the new list. |
| `reputation.whitelist` | Replaced on every successful reload, so an edit takes effect at once. |
| `email_protection.known_forwarders` | Applied on reload, from the next forwarder change on. |
| `reputation.bot_ranges` | Restart-required. |
| `reputation.report` | Restart-required. |
| `reputation.central` | Restart-required. |
| `detection.placement_backend` | Restart-required. |
| `email_protection.php_relay.enabled` | Restart-required. |
| `bpf_enforcement` | SIGHUP accepts the edit, but CSM loads the kernel policy at startup. Restart after you edit it. |
| `detection.af_alg_backend`, `detection.connection_tracker_backend`, `detection.exec_monitor_backend`, `detection.sensitive_files_backend` and the monitors' poll intervals | SIGHUP accepts the edit, but the monitors start once with the daemon. Restart after you edit them. |
| `auto_response.mail_auth_recovery` | Restart-required. |
| `alerts.block_digest` | Restart-required. |
| `detection.af_alg_backend`, `detection.connection_tracker_backend`, `detection.exec_monitor_backend`, `detection.sensitive_files_backend`, `detection.placement_backend` | Restart-required. CSM picks each monitor's backend at startup. |
| `detection.connection_poll_interval`, `detection.exec_monitor_poll_interval`, `detection.sensitive_files_poll_interval` | Restart-required. |
| `thresholds.dropper_detection`, `thresholds.dropper_unlink_ttl_sec` | Restart-required. |

A reload that changes a restart-required sub-key emits `config_reload_restart_required` and leaves the live config unchanged.

#### reputation.whitelist

CSM seeds this list into the threat database at startup and replaces it on every successful reload. Editing the list in `csm.yaml` and sending SIGHUP takes effect at once.

The threat database also has its own runtime API for adding and removing whitelist entries: the Threat Intelligence page in the Web UI, or the `/api/v1/threat/*` endpoints. Those entries are saved to disk and kept separate from the configured list, so a reload never drops them.

#### email_protection.known_forwarders

The forwarder watcher and the scheduled forwarder and mail-filter checks read this list each time they run, so an edit applies after SIGHUP. There is no runtime API for it yet.

#### reputation.bot_ranges

This key controls a long-lived updater. Restart the daemon to change the auto-update switch or the interval.

#### auto_response.mail_auth_recovery

The cPanel mail auth backend probe captures this key at startup, so it needs a restart even though the rest of `auto_response` is safe.

#### alerts.block_digest

CSM sets up the block digest at startup, so these settings need a restart even though the rest of `alerts` is safe. Two things still follow the live config:

- When `countries` is empty, the fallback to `suppressions.trusted_countries` follows safe reloads.
- Delivery uses the current email and webhook settings.

The daily summary section gives by-country and by-category counts, and live alerts add by-reason counts. WAF categories group ModSecurity escalations and high-volume WAF attacker blocks together.

If you turn off `alerts.block_digest.enabled` in Settings, restart before you turn off the last alert channel. Until the restart, the watched-country section and live alerts stay on, and Settings rejects a channel change that would leave them with no channel. Once the running configuration has the watch off, email and webhook may both be off, and then no daily summary is sent.

### Reload edge cases

| Case | What the reload does |
|------|----------------------|
| You only edited a comment or removed a retired setting, in the main file or a conf.d fragment | Updates the live integrity hashes even though no setting changed. |
| `csm rehash` already signed the edit | Adopts the verified hashes without rewriting the main config. |
| Nothing was edited | Does not rewrite the config file and does not apply the running config again, so the recorded dry-run blocks are kept. |
| Signing fails | Emits a Critical `config_reload_error` finding and counts as a reload error. |
| The reload signs the config but cannot open the phpanel delivery queue | Reports a reload error and keeps the previous settings and mail account parser active. The live integrity hashes still follow the signed config, so scheduled checks continue. |

A reload and a Web UI save never write the config at the same time.

### Retired settings

CSM ignores retired settings and warns about them at validation. This includes settings in YAML merges and conf.d fragments. Removing them does not require a restart.

### The automatic csm.yaml.bak backup

Every save CSM makes itself (the Settings page, `csm rehash`, the installer) first copies the current file to `csm.yaml.bak` next to it. The previous version is one `cp` away.

- For a symlinked config, the backup sits beside the resolved target.
- A first write creates no backup.
- An unchanged save keeps the previous backup.
- Backups have mode `0600`.

## conf.d drop-ins

CSM loads files matching `/etc/csm/conf.d/*.yaml` after the main config and **deep-merges** them on top of it. To use another directory, pass `--config-dir <path>` or set `CSM_CONFIG_DIR`. The flag wins when both are set. A directory you name this way must already exist.

Typical uses:

- packaged integration profiles, for example `/usr/lib/csm/profiles/phpanel-agent.yaml` symlinked into `conf.d/`
- per-host automation that should not touch the operator's `csm.yaml`
- secret material rendered from a vault

```bash
ls /etc/csm/conf.d/
# 10-phpanel-agent.yaml   20-tenant-overrides.yaml

csm validate                # validates the merged config
csm config show             # prints the merged, redacted config
csm config schema           # JSON Schema for editor / CI validation
```

`csm validate` and `csm config show` always operate on the **merged** config, so you can audit the effective state without grepping fragments.

### Load order and merge rules

Fragments load in lexicographic order by filename, so use a numeric prefix. Scalar keys in `20-overrides.yaml` override the same keys in `10-base.yaml`.

| Value | How it merges |
|-------|---------------|
| Map | Merges recursively. |
| Scalar | Replaces the value from the main file. |
| List | Appends in fragment order. An all-scalar list drops duplicate entries and keeps the first occurrence. A structured list such as `webui.tokens` keeps every entry. |
| Nothing after the key, over a map or list | Ignored. A section whose keys are all commented out, or a file with only comments, keeps the values from the main file. |
| `null` or `~`, over a map or list | Clears it, so the built-in default applies. Use this to drop a list before a later fragment sets a new one. The load prints a line naming the fragment and the key. |

### Ownership and permissions

- An override directory must be absolute, must exist, and must be owned by root or the running process.
- The directory and every loaded fragment must not be group- or world-writable.
- Safe symlinked fragments are allowed, so packaged profiles can still be linked into `/etc/csm/conf.d/`.
- Drop-ins cannot set the `integrity` block. Integrity metadata is stored only in the main config.

### Hashes after editing a drop-in

`integrity.config_hash` covers the main file and `integrity.confd_hash` covers the loaded drop-ins. After you edit a drop-in by hand, do one of these:

- Run `csm rehash` before restarting.
- Run `systemctl reload csm`, so the daemon can re-hash after it validates the merged config.

A save from the Web UI Settings page is refused while a drop-in has a change that was not re-hashed.

A drop-in change that is never re-hashed leaves a mismatch:

| Where | What happens |
|-------|--------------|
| Next daemon start | CSM refuses to start, with an error that names `csm rehash`. |
| Running daemon, until then | It keeps its old hashes. Its periodic integrity check raises a tamper finding and skips the scheduled checks on every cycle. |
| `csm doctor` | Reports the same mismatch, so you can fix it before a restart turns it into an outage. |

Rehash re-hashes the resolved main file only. When a real legacy copy still exists at `/opt/csm/csm.yaml` with the same operator content, rehash replaces it with the compatibility symlink so the two never drift.

### Integration-owned fragments

Some fragments are rewritten by their owning package on its own schedule. For example, phpanel-server-agent rewrites `10-phpanel-runtime.yaml` on every bootstrap. A static hash cannot pin such a fragment without making every one of those rewrites a failed restart.

List such fragments by bare filename under `confd.integrity_exempt` in the main config, then run `csm rehash` once. Their content is left out of `confd_hash`. Every other fragment stays covered.

The list lives in the main config, outside the `integrity` block. `config_hash` therefore covers the list itself, and a fragment cannot set `confd` to exempt itself.

### Scoped re-hash

An integration that rewrites a covered fragment of its own runs `csm rehash --fragment <file>` instead of a full `csm rehash`. Repeat the flag for several files.

The command re-records hashes only when the named files are the only change since the last recorded state:

- If the binary, the main config or any other fragment changed, it records nothing and names what changed.
- A named file may be new, edited or deleted. A deleted one must have been part of the recorded state.
- Fragments under `confd.integrity_exempt` stay outside the recorded state either way.

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | Re-hashed, or nothing had changed. |
| `4` | Refused because something besides the named files changed; stderr lists it. |
| `5` | No per-fragment record for the current recorded state yet. A full `csm rehash` re-hashes everything and writes one. |
| Any other non-zero code | An error, including a corrupt record, an incomplete option, an invalid fragment name or a file that never existed. Do not fall back to a full `csm rehash` on these errors. |

### The per-fragment record

CSM keeps a per-fragment record in `csm.yaml.confd-fragments.json` beside the main config. Every hash update writes it. Each daemon start that verifies conf.d writes one when it is missing or out of date, so upgraded hosts need no extra step.

The record retains the contents of covered fragments, to validate them against the recorded digest. CSM writes it with owner-only access beside the resolved main config. Protect it like the config itself.

A corrupt record never authorizes a fallback to a full rehash. A successful startup verification can rebuild it from verified fragments.

## detection.direct_smtp_egress

The direct SMTP detector's `backend` accepts `auto`, `bpf`, `legacy` or `none`. `ports` must contain TCP ports in the 1-65535 range. Kernel denial covers the first 16 distinct ports. See [Direct SMTP egress](direct-smtp-egress.md).

## kernel_mitigations

`kernel_mitigations.enabled` controls all catalog programs. The `entries` map accepts `auto`, `block`, `detect` or `off` for programs governed by the catalog. The AF_ALG socket monitor has its own backend setting. See [Kernel mitigation catalog](cve-mitigations.md#kernel-mitigation-catalog). This includes `unexplained-root`, which reports processes holding root that no legitimate route granted.

## bpf_enforcement

BPF enforcement requires a BPF-capable connection tracker at runtime. On older servers, `auto` falls back to legacy detection. See [BPF enforcement](bpf-enforcement.md).

## firewall.tcp_in_allow

`tcp_in_allow` opens one TCP port to listed sources only. Each entry names a `port` and its `sources`:

```yaml
firewall:
  tcp_in_allow:
    - port: 3306
      sources:
        - 203.0.113.10
        - 198.51.100.0/28
        - 2001:db8::11
```

Use it for a database, replication or monitoring port that a few known hosts need and nobody else should reach. The port does not need to be in `tcp_in`, and it may be in `restricted_tcp`. `infra_ips` is the wrong tool for this: it opens every port to the address.

The shipped `tcp_in` opens SSH on port 22. For source-scoped SSH, set the sources in `tcp_in_allow` and remove the SSH port from both public TCP lists. In a drop-in, add the port to `restricted_tcp` to filter it from both lists. Keep it outside the passive FTP range and enable IPv6 filtering if sshd accepts IPv6 connections.

Rules for an entry:

- `port` is a single TCP port.
- `sources` is required and takes IPv4 and IPv6 addresses or CIDRs. A bare address means that one host, the same as `/32` or `/128`.
- IPv6 sources need `firewall.ipv6: true`. With it off, IPv6 is not filtered at all and validation warns.
- A port out of range, an empty list, a malformed address and a world-wide prefix (`0.0.0.0/0`, `::/0`) are validation errors. Open a port to everyone in `tcp_in` instead.

### A listed source stays allowed while it is blocked

The accepts come right after `infra_ips`. They come before the blocked address, blocked subnet and country rules, and before the rate limits. A listed source therefore keeps reaching its port while it is blocked, and only that port: every other port still follows the blocklists.

`csm firewall deny` on a listed source does not close the port for it. Remove the source from the entry and run `csm firewall restart` instead.

For a single address on one host without a config change, `csm firewall allow-port` still works. That allow is a soft one: it sits after the blocklists, so an operator block overrides it.

### Lockout warnings and restricted ports

The Web UI lockout warning accepts a port with at least one usable source here. For SSH, the source must match an address family that sshd listens on for that port. One matching source suffices for a dual-stack SSH listener. IPv6 sources count only when `firewall.ipv6` is on.

A usable source also keeps a port in `restricted_tcp` reachable without `infra_ips`.

### Applying and checking tcp_in_allow

Entries from `conf.d` fragments are added to the ones in `csm.yaml`. A change takes effect on `csm firewall restart`.

`csm firewall status` and `csm firewall ports` list the applied entries, including changes made by a firewall restart or rollback. The Web UI firewall page shows and counts the entries with its port exceptions.

The Web UI page reads the config the daemon loaded. After a firewall restart or rollback it can differ from the applied policy until the daemon reloads. The CLI shows what is applied.

Hosts that support the key report the `firewall.tcp_in_allow.v1` capability.

## firewall.protocol_allow

`protocol_allow` opens an IP protocol that has no ports to listed peers only. Each entry names a `protocol` and its `peers`:

```yaml
firewall:
  protocol_allow:
    - protocol: vrrp
      peers:
        - 192.0.2.11
        - 2001:db8::11
```

The only protocol today is `vrrp` (IP protocol 112), for keepalived and other VRRP speakers on database or load-balancer pairs.

Rules for an entry:

- `tcp`, `udp`, `icmp` and `icmpv6` have their own keys and are refused here.
- `peers` is required and takes IPv4 and IPv6 addresses or CIDRs.
- IPv6 peers need `firewall.ipv6: true`. With it off, IPv6 is not filtered at all.
- An empty list, an unknown protocol, a malformed address and a world-wide prefix (`0.0.0.0/0`, `::/0`) are validation errors.

### What protocol_allow accepts

For each peer, the input chain accepts the protocol from that address and the output chain accepts it to that address.

For `vrrp`, the output chain also accepts advertisements to the VRRP multicast group of each family that has a peer (`224.0.0.18`, `ff02::12`). Advertisements a peer sends to the group match its input rule.

### A blocked peer keeps its VRRP session

The input accepts come right after `infra_ips` and before the blocked address, blocked subnet and country rules. A blocked peer therefore still exchanges VRRP with this host, and only VRRP. Without this, a block on a peer makes both members claim the shared address. Blocks of other addresses do not affect these rules.

### Checking protocol_allow

`csm firewall status` and `csm firewall ports` list the applied entries, including changes made by a firewall restart or rollback. Hosts that support the key report the `firewall.protocol_allow.v1` capability.

## firewall.dos_exempt_ranges

`dos_exempt_ranges` is a list of CIDRs or single IPs (/32 for IPv4, /128 for IPv6) that you declare. The default is empty: no declared ranges. CSM validates the entries at startup. It rejects /0 default routes, bare hostnames and malformed CIDRs before the daemon starts.

`dos_exempt_known_mail_providers` (bool, default true) adds Google and Microsoft outbound mail IP ranges to the effective exempt set automatically. CSM fetches the ranges dynamically, caches them on disk and refreshes the cache every 12 hours. A built-in snapshot covers startup before the first live refresh.

Sources in the effective exempt set bypass:

- the new-connection rate-limit for their IP family
- the IPv4 concurrent connection-limit
- the TCP port 25/465/587 flood meters for their IP family

Subnet auto-block (spray, ASN-crawl and netblock escalation) skips CIDRs that intersect an exempt range. Exempt IPs do not count toward the netblock threshold.

Exempt sources do not bypass:

- manual blocks (`csm firewall deny` or `csm firewall deny-subnet`)
- SYN flood protection
- UDP flood protection
- country blocking
- port policy

A manual block placed inside an exempt range still takes effect, because blocked sets are evaluated before the DoS meters. See [Firewall - DoS-exempt ranges](firewall.md#dos-exempt-ranges).
