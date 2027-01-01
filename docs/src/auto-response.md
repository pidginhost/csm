# Auto-Response

CSM can act on what it detects: block an attacking address, quarantine a malicious file, stop a malicious process, or suspend a compromised mailbox. Auto-response is off until you enable it, and it then starts in dry run. Use the [action log](action-log.md) to inspect recorded responses.

## Turning it on

1. Set `auto_response.enabled: true` and the switch for each action you want, such as `block_ips`, `quarantine_files` or `kill_processes`. See [Configuration](#configuration).
2. For IP blocking, also set `firewall.enabled: true`.
3. Leave `dry_run: true` at first and watch what CSM would do. See [Dry-run safety default](#dry-run-safety-default).
4. Set `dry_run: false` and run `systemctl reload csm`.

Dry run holds every action switched on under `auto_response`, except the few with [their own switch](#dry-run-safety-default). Findings and alerts continue. [Observe mode](observe-mode.md) disables automatic host remediation and integration updates.

## Actions

| Action | What it does |
|--------|--------------|
| **Kill processes** | Stops fake kernel threads, shells controlled over the network, GSocket, `lsphp` processes with a Critical [`php_suspicious_execution`](detection-critical.md#php-scripts-in-unusual-directories) finding, loops that write back a file CSM removed, and shell loops a web request left running. Never kills root or system processes. See [Process termination](#process-termination). |
| **Quarantine files** | Moves webshells, backdoors and phishing files to `/opt/csm/quarantine/`, keeping owner, permissions and mtime. Restore from the Web UI. See [File quarantine and cleaning](#file-quarantine-and-cleaning). |
| **Block IPs** | Adds attacker addresses to the nftables firewall for a set time. See [IP blocks](#ip-blocks). |
| **Clean supported malware** | Removes injected code from PHP and `.htaccess` files, and backdoor loader lines from shell startup files and user crontabs, after saving a backup. Database cleanup has a separate opt-in. |
| **Drop malicious DB objects** | With `clean_database` on, removes confirmed malicious scripts from `wp_options` after a backup. On a site with such an option or a hijacked site URL, it also ends the sessions of WordPress users logged in from public addresses outside `infra_ips`. Drops confirmed-malicious stored triggers, events, procedures and functions. A `SHOW CREATE` backup is saved first, so the drop can be reversed. CSM refuses a database that the [site's own login](cli.md#database-ownership) could not change. Detection runs either way. |
| **Fix file permissions** | With `enforce_permissions` on, sets world-writable and group-writable PHP files to 644, and removes setuid and setgid bits that system packages do not ship. See [Permission fixes](#permission-fixes). |
| **Remove preload entries** | With `quarantine_files` on, removes a new entry from `/etc/ld.so.preload` when no package owns the library. See [Preload entries](#preload-entries). |
| **PHP shield** | Blocks PHP execution from uploads and tmp directories. Also blocks web shells requested directly under `wp-content`. See [What PHP Shield inspects](#what-php-shield-inspects). |
| **PAM blocking** | Blocks an address at once after too many failed SSH logins. See [PAM blocking](#pam-blocking). |
| **Subnet blocking** | Blocks an IPv4 /24 or IPv6 /64 after several of its addresses were blocked. See [Subnet blocking](#subnet-blocking). |
| **Permblock escalation** | Lengthens a temporary block to 30 days after `permblock_count` repeated offenses within `permblock_interval`. A new block in the 30 days after it expires qualifies for another 30 days. An address with [customer standing](#customer-standing) keeps its ordinary block length. |
| **Suspend mailbox** | After confirmed credential abuse, restricts logins and outgoing mail on cPanel or disables sign-in on Stalwart. See [Mailbox suspension](#mailbox-suspension). |
| **Auto-freeze (PHP relay)** | On cPanel, freezes active Exim messages attributed to a high-confidence PHP-relay finding, and keeps freezing while the script stays over the limit. It has its own dry-run control and rate limit. See [How long a script stays under freeze](detection-realtime.md#how-long-a-script-stays-under-freeze) and [PHP-relay CLI](cli.md#php-relay-mail-abuse-cpanel-only). |

With `clean_database` on, CSM also removes confirmed malicious scripts from WordPress options and ends the sessions that suspicious addresses hold on a hijacked site:

- It matches the account, database and table prefix, and the database server when the finding identifies it. It ends sessions only after confirming the hijack in the current site address.
- CSM leaves serialized WordPress settings for manual review. Editing the text alone would invalidate the stored string lengths.
- When the database refuses to end a session, an `auto_response` finding names the users who stay logged in.
- When CSM cannot read the session list, an `auto_response` finding says that an attacker may still be logged in.
- When CSM cannot read the option in the finding, an `auto_response` finding says that the script may still be there.
- When CSM cannot back up or clean the option, or refuses to edit its content, an `auto_response` finding gives the reason. Remove the script by hand.
- In [dry run](#dry-run-safety-default) CSM reads the database and changes nothing.

## Configuration

```yaml
auto_response:
  enabled: true
  kill_processes: true
  quarantine_files: true
  max_file_actions_per_hour: 50
  max_file_actions_per_account_per_hour: 10
  max_file_action_failures_per_hour: 3
  block_ips: true
  block_expiry: "24h"         # positive temp block duration; omitted defaults to 24h
  # max_blocks_per_hour omitted: 50 scan blocks an hour, admission ceiling 1000
  netblock: true              # enable subnet blocking
  netblock_threshold: 3       # IPs from same IPv4 /24 or IPv6 /64 before subnet block; minimum 2
  netblock_window: "168h"     # blocked IPs count this far back, expired blocks included; the admission rule counts over at most 168h and `csm doctor` warns past it with netblock on; omitted defaults to 168h
  permblock: true             # lengthen repeat offenders' blocks to 30 days
  permblock_count: 4          # temp blocks before the 30-day block; minimum 2
  permblock_interval: "168h"  # positive counting window; the admission long-block rule counts over at most 168h and `csm doctor` warns past it; omitted defaults to 168h

  # Response to http_scanner_profile findings: "challenge" (default)
  # routes the IP to the PoW challenge when challenge.enabled is true,
  # falling through to a firewall block when it is not; "block" always
  # hard-blocks without offering a challenge.
  http_scanner_action: "challenge"

  # Deny HTTP access to confirmed exposed files with reversible .htaccess
  # rules. off: alert only; manual: `csm virtual-patch --apply`; auto:
  # apply confirmed findings except warning-only sample SQL when dry_run is false.
  virtual_patch_exposed_files: "off"

  # SAFETY DEFAULT: dry_run defaults to TRUE when this key is absent.
  # Automatic response changes no file, process, database or cron job, and
  # automatic IP blocks do not touch nftables. Admission keeps bounded
  # examples of successful capacity predictions, not every attempted block.
  # Manual operator commands (`csm firewall ...`) bypass dry-run and apply.
  # Flip to false only after verifying the policy in dry-run.
  dry_run: true

  # Advisory verdict callback. CSM POSTs each impending auto-block
  # to the panel before applying. The panel can downgrade to "allow"
  # (audit-only), attach `tenant_id` for downstream correlation, or
  # add a reason. CSM fails open on hook errors. Wire contract:
  # verdict-callback-contract.md in this book.
  verdict_callback:
    enabled: false
    url: ""                            # POST target
    hmac_secret: ""                    # signing secret, or use hmac_secret_env
    hmac_secret_env: ""
    allow_unsigned: false              # true only for staged unsigned rollouts
    require_response_signature: true   # reject unsigned callback replies
    timeout_sec: 2

  # PHP-relay auto-freeze (cPanel only). Off by default; opt in
  # explicitly. dry_run defaults to true even when freeze=true so an
  # operator who enables freeze without thinking gets a dry-run.
  php_relay:
    freeze: true                       # enable the exim -Mf hook
    dry_run: true                      # safe default; flip with `csm phprelay dry-run off`
    max_actions_per_minute: 60         # rolling 60s window cap on exim -Mf invocations
```

The full key list is in [Configuration](configuration.md).

## Dry-run safety default

`auto_response.dry_run` is `true` when the key is absent. An operator who turns on a response without reviewing it gets a record of what CSM would do, and none of the changes in the left column.

| Covered by `dry_run` | Not covered |
|----------------------|-------------|
| Automatic IP and subnet blocks and related network enforcement | Sending visitors to the challenge page (`challenge.enabled`) |
| File quarantine and cleaning, including loader lines in startup files and crontabs | Quarantine of infected mail (`email_av`) |
| `.htaccess` cleaning and PHP Shield repairs | PHP relay freezing (`auto_response.php_relay`) and the mail forward guard, which have their own dry run |
| Process termination, including `copy_fail_kill_process` | Mail login service restarts (`auto_response.mail_auth_recovery`) |
| Permission fixes, including added setuid and setgid bits | AF_ALG marker repairs (`auto_response.disable_enforce_af_alg`) |
| Database cleanup and session revocation (`clean_database`) | Web firewall rule updates |
| WP-Cron fixes and updates to existing WP-Cron jobs (`fix_wp_cron`) | |
| Exposed-file virtual patches in `auto` mode | |
| Mailbox suspensions and account mail holds | |
| Removal of new `/etc/ld.so.preload` entries | |
| Applying lost hardening fixes again | |

Manual actions from the command line and the Web UI bypass dry run. The firewall still checks the targets of manual blocks.

IP blocking needs `firewall.enabled: true`. With the firewall off nothing can apply a block, so `csm validate` warns when `auto_response.enabled` and `block_ips` are both on.

### What you see in dry run

For files, processes, permissions, WP-Cron and databases, the [action log](action-log.md) gets a `dry_run` record of what CSM would have done:

```bash
csm actions --limit 200
```

- Each file, process, WordPress configuration or database target is recorded at most once a day while its finding stays open. The records start again after a restart of CSM.
- CSM remembers up to 4096 targets a day. Past that number it records no new ones and logs a warning. Live responses do not use this memory.
- The finding stays open. Previews never spend the [file action limits](#automatic-file-response-limits) available to live responses.
- File previews share separate hourly counts for the host and each account. CSM uses the same limits to bound file reads for quarantine, cleaning, permission checks on PHP files, WP-Cron and automatic virtual patches. Other files can be checked on later scans.
- CSM reads the file and applies the same checks as a live response. A file the cleaner would leave alone, a read-only file or a muted finding gives no record. A process CSM would refuse to stop gives none either.
- A record is no promise. A live response can still refuse or fail, for example when the file changes or a limit is reached.
- With `clean_database` on, the notice listing the session addresses is still sent. The cleanup preview names the option and omits the injected script address.

`csm validate` names the switches that dry run holds.

With the firewall on and outside observe mode, CSM forecasts eligible address, mail spray range and ASN crawl range blocks against the hourly ceiling and temporary block capacity. Status, `csm doctor` and the findings history show the forecast, with at most one summary a minute. `csm status --json` and `/api/v1/status` report how many forecast examples are stored. Whether each forecast block would have fitted is shown separately, in the forecast section of the status output.

A forecast is not a block. [Dry-run forecasts](#dry-run-forecasts) explains how the forecast models capacity.

### Checking the state

Read `automation.auto_response_dry_run` in the running daemon's `csm status --json` output.

```bash
csm status --json | jq '.severities, .blocklist_size'
csm firewall status   # "Recently Blocked" entries with timestamps after the restart confirm live mode
```

Manual blocks appear in "Recently Blocked" and the firewall audit log even during dry run. A new entry alone cannot confirm live mode.

### Going live

Set `dry_run: false`, then run `systemctl reload csm`. The key can be reloaded without a restart, and a successful reload validates the config and records its new hash. If you plan a restart instead, run `csm rehash` once before restarting.

Review the `dry_run` records first. Once live, CSM acts on findings that are still open:

- The next report of a previewed file, process or database finding can trigger a live response, even if it was already queued. CSM checks the current evidence and suppressions without repeating the original alert.
- A realtime finding needs another report, such as a file write or a scan. If CSM restarted since a database preview, the response can take up to a day.
- Existing WP-Cron jobs are updated at the next start of CSM.

Setting `dry_run: true` again stops pending changes even if the response is waiting for a file limit, checking a process or reading a database. If CSM already installed a new system cron job, it finishes the paired WordPress edit.

When CSM goes live it purges the stored dry-run examples in the background. Status reports stale examples until the purge is complete. A daemon that starts live with examples left over purges them the same way. While dry run stays on, examples older than a week are dropped.

## IP blocks

Admission checks where the address came from, the hourly ceiling and the free room in the temporary block set before applying an automatic block. In dry run it records a forecast and applies nothing. Live admission handles the 7-day second block of an incident or credential spray even when `auto_response.block_expiry` is shorter. It previews other derived blocks above the configured expiry and mail login spray blocks of any length. The older path applies those blocks and handles 30-day repeat-offender blocks and a few fallbacks. Repeat-offender lengthening counts as a refusal in the admission comparison. [How admission decides a block](#how-admission-decides-a-block) has the full rules.

### Findings that always trigger IP block

With auto-response, `block_ips` and the firewall enabled, these findings can request a block. Safety checks still apply. Some findings require Critical severity or route to a challenge first. In dry run the block is forecast, not applied.

| Finding | Description |
|---------|-------------|
| `wp_login_bruteforce` | WordPress login flood via wp-login.php. Eligible for a challenge first. |
| `xmlrpc_abuse` | XML-RPC endpoint flood. Eligible for a challenge first. |
| `wp_comment_flood` | One address posting many WordPress comments or reviews. Eligible for a challenge first. |
| `email_php_form_relay` | A client that made hosted sites mail many outside addresses through their forms. Responses, retries included, need `email_protection.php_relay.ip_recipient_mode: enforce`. Goes to the PoW challenge first when challenge is enabled. |
| `http_request_flood` | Per-IP HTTP request volume reaches the threshold. Off by default; set `thresholds.http_flood_threshold` above 0 to enable. |
| `http_scanner_profile` | Random-URL probe pattern from one source IP. Off by default; set `thresholds.http_scanner_min_requests` above 0 to enable. Goes to the PoW challenge first unless `auto_response.http_scanner_action: "block"`. |
| `http_claimed_bot_unverified` | High-volume traffic claiming to be a crawler while reverse-DNS verification is pending. Goes to the PoW challenge first when challenge is enabled. |
| `http_ua_spoof` | IP reaches the UA anomaly threshold, including confirmed search-engine bot UA spoofing. Periodic; see [Configuration](configuration.md) for the opt-in flags. |
| `ftp_bruteforce` | FTP authentication flood |
| `smtp_bruteforce` | SMTP authentication flood. An address that fails only on mailboxes it has login standing on gets an advisory instead. |
| `smtp_probe_abuse` | Raw SMTP connect-rate flood before AUTH |
| `mail_bruteforce` | IMAP/POP3/ManageSieve authentication flood without matching successful mailbox activity. An address that fails only on mailboxes it has login standing on gets an advisory instead. |
| `mail_account_compromised` | Successful login from an IP that repeatedly failed auth on the same mailbox, or a mail login after the address failed on two or more mailboxes including a different one, or on a mailbox that does not exist. Only Critical findings can block the address. A trusted login after a few failures can still count toward mailbox suspension. |
| `admin_panel_bruteforce` | phpMyAdmin or Joomla admin POST flood. Eligible for a challenge first. |
| `ssh_login_unknown_ip` | SSH login from an IP with no prior history, whether the realtime watcher or the periodic scan saw it first |
| `c2_connection` | Outbound connection to a known C2 server |
| `ip_reputation` | IP flagged by AbuseIPDB, rspamd or upstream threat intel. Eligible for a challenge first. |
| `modsec_block_escalation` | ModSecurity deny escalation |
| `modsec_csm_block_escalation` | CSM-internal ModSecurity deny escalation |
| `waf_attack_blocked` | WAF high-volume attacker |
| `email_compromised_account` | Email account compromise indicator |
| `email_cloud_relay_abuse` | Cloud relay abuse |

### What does not block

- Successful cPanel, FTP, webmail and PAM login audit events and authenticated File Manager writes never block or challenge directly. An incident made only of these events cannot request a block, even if it kept a higher severity from an older version. Independent attack evidence can still justify a response.
- `cpanel_multi_ip_login` never triggers a block or challenge. CSM cannot tell the owner's new address from an attacker's. The finding still contributes to incidents and cross-account correlation. Change the account password if the logins were unexpected.
- `block_cpanel_logins` gates API authentication failures, webmail brute force and realtime FTP authentication failures. The webmail check counts only refused logins. The setting also gates webmail challenge routing because an unanswered challenge can become a block.
- `mail_account_spray` and `smtp_account_spray` report attacks on a mailbox without requesting an IP block. The corresponding subnet findings, `mail_subnet_spray` and `smtp_subnet_spray`, can request a block of the affected IPv4 /24.
- A distributed HTTP flood rollup does not block. It describes one targeted vhost, not one source IP. The per-IP findings behind it still block normally.
- `http_asn_crawl` is handled separately, because one finding can carry several CIDRs. Only Critical findings with confirmed PHP worker saturation can tempban those CIDRs, using `auto_response.http_asn_crawl_tempban`. Dry run and the subnet safety guards still apply. While admission runs, a CDN edge always protects its CIDR. A client behind a trusted proxy protects it only if no address in that CIDR connected directly. See [Subnet blocking](#subnet-blocking).
- `mail_bruteforce_suspected` and the High forms of `mail_account_compromised` provide no IP block evidence. A separate blockable finding can still block the same source. `mail_bruteforce_suspected` also reports SMTP, IMAP and POP password sprays while spray detection runs in observe mode.
- Central intelligence and incident blocking act on an address only when a finding names it as an attacker. The remote end of an outbound connection, a customer login, and advisories such as ModSecurity warnings or visitors of a mail-sending script do not count, even when another finding raised the incident's severity. A listed command-and-control server is blocked only by the C2 connection check, when `block_ips` is on.

Queued block candidates are checked against the current check policy and the login-blocking setting before each retry. On upgrade, old queue entries that name no check are dropped; a new eligible finding can queue the block again. Existing firewall blocks and permanent evidence stay.

### Suppression rules and blocking

A suppression rule mutes matching alerts. IP blocking, challenges, attack scoring, incident handling and [abuse reports](threat-intel.md#reported-findings) continue.

- The findings in the table above still block. To exempt an address, add it to the allowlist.
- Incident blocking, credential-spray containment and central threat responses stay active. They receive suppressed findings and findings from checks that send no notification. Duplicate observations in one batch count once.
- When one scanner hits several sites in a batch, the alert names the first site you have not muted. Enforcement still uses the first report.
- With database response enabled, a suppression does stop database cleanup and session revocation. The notice listing the session addresses is still sent.
- To mute an action's notification, suppress the action's own check type. The action still runs.
- A suppression also stops automatic file and process responses to the matching finding. This includes virtual patches for exposed files, loader removal, PHP Shield repairs and updates to existing WP-Cron jobs. Manual actions still work.
- If you save a suppression while a response is waiting, it can still stop the pending change. It does not undo a change already made. After a reload, the running daemon reads rules from the state directory it opened at startup.
- If you change `state_path`, restart CSM. Until then, workers that see the new directory pause automatic hardening, preload removal and package permission fixes.
- If CSM cannot read the suppression rules, any finding could have a rule. It then pauses file, process and database responses to findings, PHP relay freezing, and mailbox responses to reported mail filters and guessed logins. Alerts are still sent, including suppressed ones, and blocking continues. The live mail monitor does not pause: it still suspends mailboxes and holds outgoing mail for abuse it sees itself.
- If the state directory is unavailable, the same pause applies. An available directory with no `suppressions.json` means there are no rules.
- While the problem persists, CSM sends another `auto_response_paused` notice on the first affected response after an hour. A cancelled scan leaves the notice available to the next response. YARA matches and their cross-account summaries stay available for review without raising this notice. Restore access to the state directory and repair `suppressions.json` to end the pause.
- CSM then checks held PHP scripts again. It releases every hold covered by an exemption, even when one script exceeded several limits. It freezes eligible mail from scripts still over a limit. Removing an exemption later does not revive a released hold. CSM makes the same checks for findings queued before a restart.
- Mail filter and guessed login findings seen during the pause add no mailbox evidence. Review one-time reports by hand. A confirmed password guess still revokes [login standing](detection-realtime.md#login-standing) on that mailbox, even when its alert is muted.
- For these findings, CSM checks suppressions before recording evidence and before each mail server change. A pause after CSM confirms a compromise leaves the incident open. If cPanel has already stopped logins, CSM records that restriction so you can release it.
- A suppression for a mail check can name [one mailbox or domain](signatures.md#rules-for-mail-findings). CSM then skips the suspension or outgoing mail hold for that finding. Choosing the whole check turns off its response for every mailbox. A lone `*` does not match mailboxes or domains.
- Deleting the rule lets CSM act on new sending abuse or a newly guessed login, even while it suppresses repeat alerts. An ordinary login or a filter scan alone does not repeat the muted incident.
- A suppression for `email_mailbox_compromise` keeps the incident from revoking [customer standing](#customer-standing). It does not undo a revocation based on an earlier guessed login.
- Muting `waf_status`, `waf_rules_stale`, `af_alg_enforcement_corrected` or `mail_auth_backend_degraded` hides only the matching alert. Web firewall updates, AF_ALG marker repairs and configured mail login service restarts continue even when CSM cannot read the suppression rules. Their reports and action results do not trigger the hourly pause notice.
- Cross-account summaries in scan results and active findings count only unsuppressed sources. You can mute the summary itself without affecting enforcement.

### What every block records

Blocks come from four sources: scan findings, challenges that timed out, central intelligence that local evidence corroborated, and incident spray containment. Each applied block records the same evidence:

- a temporary row in the threat database
- an entry in the blocked-IPs tracker
- an `auto_block` finding, visible to the block digest and to alerts
- one step toward a 30-day repeat-offender block, unless central intelligence alone placed it

A block placed on central intelligence alone keeps its ordinary lifetime even if earlier local blocks qualified the address for 30 days. It adds no subnet evidence. Earlier local evidence still counts within its usual window. When a local detection later asks to block the same address, the block counts as local from then on: it earns its step toward a 30-day block, can be lengthened, and counts toward a subnet block. The local request earns one strike, including when a queued retry and a fresh finding name the same block. A challenge, a refused request or a dry run leaves the block central-only.

When admission applies the block, a later local claim counts toward future repeat-offender blocks and subnet escalation. The standing block keeps the deadline admission gave it.

With `permblock` on, an address qualifies for a 30-day block when its verified admission blocks reach `permblock_count` within `permblock_interval` (up to 168h). It also qualifies for 30 days after its last long block expires.

Admission lengthens the next block after the counted blocks expire. For ordinary blocks, `permblock_interval` must exceed `permblock_count` times `block_expiry`. With the default count and a 24-hour block, that means more than 96 hours. Both `csm validate` and `csm doctor` warn if the blocks cannot fit. The daemon still starts. The older blocking path can lengthen the last counted block itself.

Neither path extends a block for an address with [customer standing](#customer-standing). Its blocks still count, so if it loses its standing, its next block can be long. Recovering a block already applied keeps its original deadline.

Admission can lengthen the next block if its ordinary lifetime is shorter and the episode permits the full 30 days. Up to a quarter of the automatic temporary capacity is available for these extensions. When no extension is available, the block keeps its ordinary expiry. Dry-run forecasts use ordinary lifetimes.

All four sources block only while `auto_response.enabled` and `block_ips` are on. With either off, an expired challenge just leaves the challenge list. A reload of these switches applies before the next block attempt, including later entries of a challenge-timeout batch. An incident whose block these switches refused stays visible, without a failed-block warning.

The `auto_block` findings are a result, not new evidence: central intelligence and incident correlation do not count them as local corroboration. They are deduplicated before the digest, attack database, history and alerts receive them. Only an applied block marks its address as auto-blocked in the attack database. A dry-run "would be blocked" warning does not.

Blocks, challenges and the Web UI Block button use the structured address the check supplied, never an address quoted in the finding's message. A challenge notice keeps the address sent to the challenge, so daily summaries count it among their source addresses.

### Hourly limit

`auto_response.max_blocks_per_hour` caps automatic IP blocks. One key sets two limits:

| Limit | Applies to | Key omitted or 0 |
|-------|-----------|------------------|
| Admission ceiling | Every IP block admission applies: scan, challenge, central and incident blocks | 1000 |
| Older scan budget | Scan-driven blocks on the older blocking path | 50 |

An explicit value sets both. The admission ceiling is clamped to 20000.

- Packaged configs used to set 50. That value keeps the ceiling at 50 until you remove the key. `csm doctor` warns about a configured ceiling below 1000.
- Busy shared hosts reach a few hundred automatic blocks in their busiest hour. A ceiling of 200 can hold blocks back for over an hour.
- On upgrade, a host that used the former default of 2000 adopts 1000 when the key is omitted or zero. An explicit value keeps its meaning.
- Status and `csm doctor` show the ceiling and where it comes from.

Changing the ceiling:

- A new value applies on reload. A Web UI settings save applies moments later. If applying it fails, admission pauses and retries until it succeeds.
- A new ceiling never clears recent spend or grants fresh credit. If the blocks of the last hour exceed the new ceiling, admission waits for them to age out.
- A restart does not grant a fresh hour either. At its first start admission imports the current hour's block count. If that count cannot be read, it starts without saved credit.

#### Source range shares

- Each IPv4 /24 or IPv6 /64 gets a share of 1/32 of the hourly ceiling, rounded up, for single-address blocks. If `netblock_threshold` is higher, the share is that threshold.
- Work for the reserved part of the ceiling counts only the range's reserved blocks. Other work counts all of them. Weak evidence from a range never delays the block of that range's own direct attack, and one range cannot drain the reserved part either.
- Work over its range's share waits as `range_share`, with no alert, and gives up its turn so other ranges can proceed. It rejoins the normal rotation once enough counted blocks leave the hour and the lane has credit. Critical work that ages out while it waits ends stale and alerts as a ceiling wait does.
- The share applies only while admission executes blocks. Observation and previews neither spend the share nor wait for it. Subnet blocks and challenges never count against it. Dry-run forecasts model it and predict `range_share`.
- Once live admission starts, each range can queue four shares of single-address blocks, even during dry runs. At the limit, a stronger block can replace the range's weakest queued block. Blocks that cannot use the reserved part of the ceiling go first, then the lowest tier, newest first. Blocks in flight keep their positions.
- A request to turn a queued preview into a live block competes as a new arrival with the combined evidence. At the limit, equal or weaker arrivals get `queue_overflow`. If an upgrade is refused, the preview stays unchanged. Reports for blocks already live can still merge.
- If a lower limit puts a range over its cap, new blocks and preview upgrades get `queue_overflow` until the queue falls back to the cap.

### PAM blocking

CSM blocks an address at once when either is true:

- it reaches `thresholds.pam_bruteforce_threshold` failed SSH logins within `pam_bruteforce_window_min` minutes
- it fails SSH logins on `cred_stuffing_distinct_accounts` different accounts

Only a successful SSH login clears those failures. Failures from other PAM services never block.

### Subnet blocking

With `netblock: true`, CSM blocks a whole IPv4 /24 or IPv6 /64 when `netblock_threshold` addresses of that range (default 3) were blocked within `netblock_window` (default 7 days).

Admission keeps 7 days of history. With subnet blocking enabled, `csm doctor` warns if the window exceeds 7 days. The legacy counter and subnet history cleanup both use the full configured window.

Addresses that count:

- Every currently blocked address, whatever its age, including operator, permanent and mail login spray blocks.
- A block that has ended, if its latest observed start is inside the window and it did not already count toward an earlier subnet block.

Addresses that do not count:

- An address you whitelisted or cleared, including by bulk whitelist. CSM forgets it.
- A saved spray block missing from both the kernel and the subnet history.
- A standing block recorded as central intelligence alone, until a local detection asks to block the address. If its ownership record is missing, damaged or unreadable, CSM counts the address as local. During a read failure, blocking continues. CSM saves ownership changes separately and applies them when it can read the original record again.
- An address on `c2_blocklist`, whatever finding asked for the block. A listed command-and-control server is where local processes connect, not a source of attacks. Other blocked addresses in its subnet still count. Such an address never counts toward a 30-day repeat-offender block either.

An operator block that goes away and returns starts fresh history once CSM has seen it gone.

If an IPv4 /24 covers an address with [customer standing](#customer-standing), other blocks must reach the threshold without help from mail login sprays. The individual blocks still apply. IPv6 spray blocks count toward their /64 without this check because one /64 is treated as one source.

Each address counts once. If CSM first blocks an address for another reason, a later spray does not restart the earlier block's window. Once that window ends or a subnet block covers the earlier block, only the spray counts. CSM keeps this distinction after expiry, eviction and restart.

A subnet block lasts `block_expiry`. While enough addresses of the range are still blocked, CSM blocks the range again after it ends.

CSM reads the spray classification from the firewall state, so a missing or stale scan tracker cannot hide that a block came from a mail login spray. If block metadata cannot be read, subnet escalation waits while single-address blocks continue.

Subnet blocks refuse the default route and any range that covers infrastructure, local host, allowed or port-specific allowed addresses. Automatic subnet blocks also skip any range that overlaps a built-in CDN or website-firewall edge, or a proxy in `web_server.trusted_proxies` or `challenge.trusted_proxies`.

Admission checks each mail spray or ASN crawl subnet before applying, previewing or forecasting a block. A known CDN edge in the finding always protects its subnet from both admission and the legacy writer. In a mail spray subnet, a client behind a trusted proxy has the same effect. Admission can still preview other evidence for the protected subnet.

For ASN crawls, a client seen only through a proxy in `web_server.trusted_proxies` or `challenge.trusted_proxies` protects the subnet only when no address in it connected directly. CSM checks crawl subnets even if admission cannot accept new work. When admission is off, the legacy writer applies its own guards.

For each ASN crawl subnet, CSM keeps the 64 newest addresses. From the remaining addresses it keeps the newest known CDN edge, the newest forwarded-only client, the newest client the web peer log shows only behind a proxy and the newest direct visitor. If none of those older addresses shows a direct visit, CSM can keep an unverified peer in the last slot to check after reading the log.

An address counts as direct if it supplies evidence, if CSM saw it both directly and through a proxy, or if the web peer log shows a direct visit. A mixed address supplies no evidence. An incomplete line can still identify a forwarded client or help match a direct visit.

Where CSM needs the peer log, it checks for direct visits from an hour before the request through two minutes after it. A longer `thresholds.http_asn_crawl_window_min` lets CSM consider older requests. Each request keeps its own time window. A delayed check counts any direct visit CSM still has in that window, even if the client returned several times. Direct visits outside that window do not cancel proxy protection.

All crawl subnets in one automatic blocking cycle share one wait for the log. If the read times out, clients that need verification stay unverified for the rest of that cycle, even across a configuration reload. An unverified address supplies no evidence and does not by itself protect the subnet. Direct visits already seen still count if the reader times out or restarts. If the reader has yet to record any direct visits, a forwarded-only client can keep the subnet unblocked for that cycle.

Admission uses the newest observations that supply evidence, up to the candidate root limit. Refused addresses take no slots. For ranges that pass these checks, the legacy writer handles blocks without evidence and blocks that admission only previews. A range left to legacy during a firewall outage stays a preview when the engine returns. Admission applies one range at a time with the configured block lifetime, capped at the greater of 30 days and `auto_response.block_expiry`. Ranges receive no repeat-offender extension or verdict callback.

While admission runs blocks, it also counts the address blocks it verified itself in each IPv4 /24 or IPv6 /64. It skips central intelligence blocks no local detection claimed and `c2_blocklist` addresses. A local detection can claim a central block. The block counts from its original verification time. A claim outside the window cannot trigger a preview. When a range reaches `netblock_threshold` within `netblock_window`, admission previews one subnet block on it, unless a range admission has queued, is applying or holds in force covers it. The legacy writer still applies the subnet block. Ranges the legacy writer applied do not reset admission's count. The preview ends without an alert if the count falls below the threshold or you turn off `netblock` before admission handles it.

Admission checks [customer standing](#customer-standing) first. It withholds a range, or a range preview, as `collateral` if the range overlaps an address or network in `infra_ips` or `firewall.infra_ips`, a DoS-exempt range, an exempt mail provider range, a verified bot range, a built-in CDN edge or a trusted proxy. If the firewall finds an allowed or protected address, admission withholds the range even on the final charged attempt. Customer standing takes precedence over collateral. The hourly comparison counts these refusals, including in dry-run mode. Collateral refusals are silent. A live refusal for customer standing raises a High alert.

About once a minute, admission checks its verified range blocks against addresses and networks in `infra_ips` or `firewall.infra_ips`, loopback, DoS-exempt ranges, exempt mail provider ranges, verified bot ranges, built-in CDN edges and trusted proxies. It tries to remove every block that overlaps one of them in that check. Firewall allows, infrastructure hostnames and the host's own addresses are not checked here: they refuse a range only when it is applied. The firewall audit log records each removal with the reason `exempt range:` followed by the list that covers the block, for example `exempt range: verified_bot_range`. Capacity returns after two consecutive checks find the block gone. Dry run leaves the blocks in place.

While IPv6 filtering is off, CSM cannot confirm that an exempt IPv6 range block is gone. It still deletes the saved entry so the block cannot return when IPv6 filtering resumes. The block counts against capacity until CSM confirms its removal or it expires. CSM still removes exempt IPv4 range blocks in the same check.

Once admission verifies a range, it releases its own blocks of addresses inside the range that end no later than the range. Each released block still counts against capacity until its firewall entry is gone. A longer block, such as a 30-day repeat-offender block, stays. The [action log](action-log.md#admission-records) lists all replaced addresses, and the firewall audit log records each removal. If the range is removed early, by an exempt list, `csm firewall remove-subnet`, an admin unban of an address inside it or a lost kernel element, the replaced addresses stay unblocked until new evidence blocks them again. An unban-scope (self-service) unban keeps the range.

Admission adds no address block inside an enforced subnet block, operator or automatic, that lasts at least as long. Removing that subnet leaves the address open until CSM detects it again.

An applied range raises one Critical subnet finding, even when subnet history cannot be read or saved. Subnet history records every range admission applies, including ASN crawl ranges, which the legacy ASN crawl writer never recorded. The netblock count looks ranges up by their exact /24 or /64, so only an ASN crawl range of that size stops address blocks that ended before it from counting toward a new netblock block. Admission remembers the delivery across restarts. It prunes older ranges on delivery even with subnet escalation off. Subnet escalation also prunes history hourly. If its file cannot be read, CSM leaves it untouched and counts only active blocks until the file is repaired or removed. Status and `csm doctor` report the failure. Clear, whitelist and flush actions report a failed history cleanup so you can retry.

### Mail login spray blocks

In enforce mode a spray block lasts `thresholds.mail_spray_block_expiry` (30 days by default), not `block_expiry`. An address already blocked keeps its current expiry.

An address with [customer standing](#customer-standing) is treated differently:

- Failures on several mailboxes alone raise a High `mail_bruteforce_suspected` advisory. This also applies if the address gains standing while a spray block waits in the queue.
- CSM remembers the advisory across restarts. A new failure can trigger a block as soon as standing ends.
- When a login completes a guess, or the address was blocked for spraying before it earned standing, the block lasts `block_expiry`.
- The fast and slow brute-force rules still block it, also for `block_expiry`.

Admission previews a mail login spray block even when its requested lifetime fits within `auto_response.block_expiry`. The older blocking path applies it.

- A block that combines a spray finding with another finding for the address, such as a WAF or per-IP brute-force finding, is a normal block. It lasts `block_expiry` and uses the scan budget.
- When the temporary block set is full, the spray block that ends soonest is evicted first. An operator's temporary block is never evicted for an automatic one.
- CSM remembers a blocked address until one spray memory window after its block ends. One failed login from it in that time, on any mailbox, blocks it again for the spray length. That includes a failure logged just before an authentication outage is detected. An IPv6 address blocked on failures counted across its /64 stays subject to re-blocking until that address itself is released.

Spray blocks have their own hourly budget, the same size as the scan budget:

- CSM reserves credit before the firewall attempt. An uncertain result keeps the credit. A confirmed non-block releases it.
- When the spray budget is full, spray retries wait. Other scan blocks keep their own budget.
- Waiting spray retries hold at most half of the retry queue and give way to other retries when the queue fills. Deferred retries follow the same limits.
- One warning an hour names the budgets that are full at that moment, and says when retries were dropped because the spray share of the queue was full.
- A failed spray reservation defers spray blocks and reports a warning. Other scan blocks continue.

What clears an address's spray history:

| Action | Effect |
|--------|--------|
| Operator unblock, or an undo that removes a block | Clears the re-block and the failure history of the address, or for IPv6 of its /64. SMTP, IMAP and POP failure counts restart across all address spellings. Pending SMTP rejections are discarded, so a delayed reply cannot restore old spray evidence. Login trust and cracked-password records stay. |
| Allow or temporary allow | The same, even when the address holds no block. This includes the allow CSM adds for an address a `dyndns_hosts` or `infra_ips` hostname resolves to. |
| Self-service unban through the panel API with an unban-scope token | Lifts the block and its re-block. Keeps the failure history and counts, so renewed spraying is blocked again on the usual rules. |
| Admin token or browser session on the same API route | Full operator release. |
| Flush | Clears the spray history, per-address failure counts and pending rejections of every address. |

A failed firewall release returns an error and clears no threat state. Authentication outage guards remain active after a release or flush.

### Known-customer block alert

When an automatic block applies to an address that logged in successfully as a customer in the last 30 days (cPanel, webmail, SMTP, IMAP or POP), CSM alerts you at once. It sends one email and the generic alert webhook as event `customer_block`, with the blocks under `csm.customer_blocks`. See the [API reference](api.md#summary-and-customer-block-webhooks).

The alert is the false-positive check of automatic blocking. It is never an exemption: the block stands for its configured length. A block based only on threat feeds or central intelligence can be withheld before it applies; see [Customer standing](#customer-standing).

The alert names:

- the address, the block reason and the check that caused it
- the customer's login kind, account or mailbox, and last login time
- the command that lifts the block: `csm firewall remove <ip>` for an address, `csm firewall remove-subnet <cidr>` for a range

An IPv6 customer is named by its /64. A subnet block or netblock that covers known customers sends one message with their count and the five most recent.

An allow rule (`csm firewall allow <ip>`) trusts the address on every port. It does not pass a blocked range, but CSM never blocks a range over an allowed address.

Which blocks alert:

- Every applied block counts: scan blocks, 30-day repeat-offender blocks, challenge timeouts, central intelligence and incident blocks.
- A customer whose own login caused the block is left out, also when the block comes later than its cause. A mail account compromise names that address and account in its own Critical alert. When earlier address blocks escalate to a range block, its count and examples include only the remaining customers.
- A login with stolen credentials also makes an address known. The alert can therefore show the block of an attacker who holds a customer's password, which is worth seeing too.

How it is delivered:

- Each applied block sends at most one message. A later new block of the same address sends another.
- A block already lasting at least 30 days keeps its deadline and produces a single block notice. A block lengthened to 30 days is named in its block's message when both reach CSM together. A lengthening that arrives apart from its block sends a message of its own.
- The block's notice still goes to the daily summary, which lists the block with its customers. A failed alert still reaches you that way.
- The alert replaces the live watched-country alert for the same block. The block still counts in the watched-country section of the daily summary.
- It does not spend the hourly alert budget, goes out with `alerts.block_digest` off and ignores `alerts.block_digest.channel`.
- A phpanel webhook does not receive it.
- Dry-run and observe-mode verdicts that would have blocked a known customer are listed in the [daily summary](configuration.md#daily-summary) instead.

### Customer standing

A successful login from an address in the last 30 days gives it customer standing when CSM can verify the login and identify the account. Sources include cPanel and webmail session logs, the Exim mainlog, verified Postfix and Dovecot journal entries, and Stalwart SMTP, IMAP, POP3 and ManageSieve logins. FTP logins do not give standing. A mail login must count toward [login standing](detection-realtime.md#how-standing-is-earned) to give customer standing. An IPv6 address counts by its /64.

A direct webmail or cPanel login can renew existing standing. Earlier mail failures prevent the address from gaining standing in either case below.

- A failure in the current login attempt window named the same mailbox or hosting account. On cPanel this includes alternate spellings such as `user+example.com` for `user@example.com`.
- The mail spray history shows attempts on a missing mailbox, several untrusted mailboxes or no named account. One stale password on another existing mailbox alone does not count.

If the address failed on a mailbox and then guessed its password, a login to another account can only renew standing. This also applies to mail logins. CSM accepts `+` and `%` in place of `@` when matching mailbox names only on cPanel. An operator unblock clears the failures, so the guess no longer affects other accounts.

The cracked mailbox itself cannot grant or renew standing under any of its login names while CSM remembers the guess, even after an unblock. If CSM ran out of room to record which mailbox was cracked, this restriction applies to all mail logins and sessions from the address until that record expires.

CSM checks for earlier guesses when it receives a mail login. For webmail and cPanel, it checks against the recorded login time, even when it reads the session late or after a restart. Events in the same second count. A login can still appear in a block summary without giving standing or a [reputation exemption](detection-realtime.md#attribution-and-the-reputation-exemption). A trusted proxy's address never earns standing from a session.

Admission withholds an address or service block when the address has standing, the block has room for more evidence, and none of its evidence shows a local attack or compromise. Once a block holds 16 pieces of evidence, admission may have dropped later local evidence, so standing no longer withholds it.

Admission withholds a range block, or counts a range preview as withheld, when any address inside it has standing, regardless of the amount or kind of evidence. On the older path, an IPv4 /24 covering such an address must reach the [subnet threshold](#subnet-blocking) without mail login sprays. An ASN crawl block covering a customer address lasts at most `block_expiry`. Challenges are exempt from the standing check.

A block that standing permits lasts at most `block_expiry` however often it repeats. CSM checks standing again before granting a longer block, including on retries after a failed attempt. The [30-day repeat-offender block](#what-every-block-records) and the longer [incident blocks](firewall.md#incident-auto-block-escalation) do not apply to the address.

When admission withholds a live block, including a range, CSM raises a High `auto_block_withheld_customer` alert. It names the target, the customer account, and the check that requested the block. The alert repeats at most once a day for the same target and account. Different ports or transports identify separate service targets. Dry runs and previews count withheld blocks without raising this alert. A preview alone cannot stop a block applied outside admission.

One account gives standing to at most 64 addresses. Past that, its oldest login loses standing. Trusted logins saved before the upgrade count under the account stored with them.

A compromise takes standing away at once from every address whose last trusted login named the mailbox or account. Except on Stalwart, this includes the `user@domain`, `user+domain` and `user%domain` forms of the same mailbox. Stalwart treats these as distinct names.

The findings that do this are `email_mailbox_compromise` and `email_cloud_relay_abuse` at Critical, `email_compromised_account` at Critical when it names an authenticated login, and `mail_account_compromised` at Critical or when it adds a sign toward [mailbox suspension](#when-a-mailbox-is-suspended). This includes a compromise confirmed by combining login or mail filter evidence, also when the first scan after a restart reads the mail filters. CSM combines that evidence after it applies the blocks of the same round, so such a compromise affects later blocks.

Suppressed findings, customer-writable syslog files and the startup log scan do not revoke standing. CSM checks the current rules before revoking standing, including changes you made while it waited for the mail server. While CSM cannot read the rules, no finding counts as suppressed here.

A cPanel outgoing mail hold names only a sender, so its `email_compromised_account` finding leaves standing intact. On failed or deferred deliveries, CSM reads the hold from the router message and ignores text inside the recipient address.

The addresses stay known customers in block summaries, and the change is saved across restarts. The next trusted login earns standing again, even while CSM suspends another mailbox in the same round. A delayed record of a login from before the compromise can also restore it until the next compromise finding.

### Verdict callback (advisory)

With `verdict_callback.enabled: true`, CSM POSTs a signed JSON request to the panel before each automatic block. The panel answers:

| Reply | Effect |
|-------|--------|
| `{"verdict": "block"}` | CSM applies the block. |
| `{"verdict": "allow"}` | Audit only. CSM logs the decision and leaves nftables alone. |

Either reply can carry metadata (`tenant_id`, `note`). The full schema is in the [Verdict callback contract](verdict-callback-contract.md).

Signing:

- CSM refuses to start without `hmac_secret` or a non-empty `hmac_secret_env` value, unless `allow_unsigned: true` is set for a staged unsigned rollout. Without a secret, CSM accepts an `allow` reply only with that opt-in.
- With a secret configured, the panel must sign the reply body, unless `require_response_signature: false` is set for a staged rollout. With that opt-out CSM still checks any echoed `nonce` or `timestamp`. An `allow` reply must then include at least one valid replay field, and a `block` reply can omit both.

On a timeout, an HTTP status other than 200 or a malformed reply, local admission continues. Dry run and capacity limits still apply. An error proves neither a block nor a forecast example. The failure is written to the daemon log.

The callback runs after local validation and the infrastructure-IP checks, and before the dry-run gate, so the panel sees dry-run decisions too. In dry run:

- With the firewall on and outside observe mode, admission asks for each locally eligible block attempt, with `CSM auto-block: <check>` as the reason. It sends up to four requests at a time and uses the configured `allow_unsigned` and `require_response_signature` settings.
- An `allow` ends that forecast without a block.
- A full block set still sends a request when a lower-priority automatic block could be replaced or an equal-priority forecast block rotated out. Pending requests hold no slots. Admission checks capacity again after each answer, so competing requests cannot reuse one slot.
- The v1 request has no dry-run field. Forecast examples and summaries are bounded, and promotions the forecast does not support are not simulated. After a reload CSM asks the panel again and does not reuse earlier answers.

Do not expect exactly two requests per block. Until admission decides blocks, a panel can receive an additional request for the same automatic block. Local refusals, existing effects, capacity waits, coalescing and retries all change the count.

### Infrastructure IP DNS guard

Addresses in top-level `infra_ips` and `firewall.infra_ips` are never blocked automatically. Hostnames in those lists are resolved every 5 minutes.

If DNS fails, CSM keeps the last known addresses protected. It raises one `infra_ips_unresolvable` Warning when a lookup fails more than 10 minutes after the last success. If no lookup has succeeded, it counts from the first failure. A successful lookup protects the returned addresses and resets the warning for the next outage.

## What PHP Shield inspects

For a script requested directly under `wp-content`, PHP Shield reads the whole file and blocks it when the code does one of these:

- Uses request data and also runs a system command, backticks, `eval` or `assert` on a string.
- Runs `eval` on decoded or unpacked data.
- Calls a function whose name comes from the request, directly, through a variable or as a callback. PHP Shield follows names stored in array entries, object properties and list assignments. It also recognizes names that the script trims, checks against a list, assigns inside a callback argument or joins with an empty string.

A request can select among fixed callbacks or supply data to one without naming the function. For example, a plugin can choose between two built-in formatters and pass either one a form field. PHP Shield distinguishes the callback from other arguments, including the characters to trim.

Storing a callable for later does not count as calling it. PHP Shield follows copies of the callable and distinguishes functions in different namespaces. A closure can use names it captures from outside. An arrow function captures outer variables by value, and its parameters take precedence.

This is a pattern check on one file, not a sandbox. PHP Shield does not block:

- Scripts outside `wp-content` and the blocked upload and temporary directories.
- Code injected into a file that WordPress loads itself, such as a plugin or theme file, when the visitor requests a normal page.
- Scripts that only upload, write or delete files, send mail or query the database.
- Code split over several files.
- A function name built by appending fixed, nonempty text to a request value. Putting the fixed text first can still trigger a block.
- A function name passed from one named function to another.
- Code unpacked with a less common function, such as `hex2bin`, and stored in a variable before `eval`, when the file uses no request data.
- PHP that runs without the Shield. `csm doctor` lists those places.

When PHP has no tokenizer extension, PHP Shield uses a simpler text check that finds fewer of these forms.

PHP Shield keeps warnings off the page so it can send a 403. It restores the site's error settings before the plugin prelude or script runs, even if a check throws. PHP logs fatal errors as configured. Before PHP 8, if `display_errors` is on, PHP Shield needs permission to change either `error_reporting` or `display_errors` to keep fatal errors in the log.

If a check fails before PHP Shield decides to block, the script can still run. Once PHP Shield decides to block, only a verified account exemption lets the script run. PHP Shield shows the 403 page and sets HTTP status 403 if either `http_response_code` or `header` is available. If neither is available, the script still stops but the HTTP status can remain 200.

PHP Shield reports blocks through a nonblocking socket. If PHP cannot format the event or `disable_functions` lists `stream_socket_client`, `stream_set_blocking` or `fwrite`, CSM receives no finding for that block.

The [file scanners](detection-realtime.md) look at files on disk and do not depend on PHP Shield.

## Process termination

With `kill_processes` on and dry run off, CSM evaluates each eligible finding for termination once, whether a scan or alert delivery sees it first. A refused or failed attempt is not retried when the same finding reaches alert delivery. Realtime findings are evaluated too. A new detection, or a finding replayed from storage, gets a fresh evaluation.

### Signaling the right process

CSM never signals a bare PID number. It takes a kernel handle on the process, verifies the owner, executable, start time and referenced file, confirms the process is still alive, and sends the signal through the handle. If the process exits and its PID is reused, the new process is not touched.

Automatic and manual malware termination refuse a process with root credentials, including effective and saved root IDs. The separate opt-in AF_ALG reaction requires the current credentials and executable to match its recorded event.

If CSM cannot read a running program's executable, it marks the PHP process scan incomplete. Before stopping a worker for a suspicious PHP path, CSM verifies that it still runs `lsphp` and checks again where its current script is. A script in a site's own `tmp` or `.config` directory, or one whose full path CSM cannot tell, never leads to a stop.

### Reverse shells

CSM stops a shell when it takes its commands from a network connection. It checks this again right before it sends the signal. One of these must be true:

- The connection is the shell's own input. If the shell has a controlling terminal, it must also send standard output or standard error over that connection. A terminal shell can temporarily read data from a socket.
- `nc` or `socat` started the shell and holds the connection.
- A program under the same account started the shell on a separate terminal and still uses one connection for both input and output. This includes the system Python interpreter on EL8.
- An interactive shell sends output through a pipe to a connected program under the same account. That program pipes data back to the shell, directly or through one other process under that account.

CSM ignores connections over a loopback address, such as `127.0.0.1`, and connections accepted by a service that root runs. SSH sessions do not count.

An IPv4 service does not exempt IPv6 connections on the same port. A service listening on all IPv6 addresses can also accept IPv4 clients. When root runs such a service, CSM leaves matching IPv4 sessions running unless it can confirm that the listener accepts IPv6 only.

A command line that only looks like a reverse shell or GSocket never stops a process. It gives a High finding to review. These shells are reported that way or not at all, and are not stopped:

- A loop that reads commands from a connection and runs them one by one.
- A shell that a PHP script or another program starts and relays over pipes.
- A shell that connects through a proxy on a loopback address.

Without evidence of a reverse shell, the suspicious process check leaves programs in system and panel directories running. [Files written back after removal](#stopping-the-process-that-wrote-the-file-back) have separate termination criteria.

### Kernel support

Safe signaling needs `pidfd_send_signal` (Linux 5.1). EL8 and CloudLinux 8 ship 4.18 kernels without `pidfd_open` (Linux 5.3). There CSM pins the target through its `/proc/<pid>` directory descriptor, which `pidfd_send_signal` accepts and which refers to the same kernel process. Both ways reject a recycled PID.

On a kernel without `pidfd_send_signal`, or when service restrictions deny the call, termination stays disabled. With `auto_response.kill_processes` on, `csm doctor` then reports `process termination supported` as failed and the health status becomes `degraded`, so you see the gap before an incident needs it. Each health snapshot probes again, so a transient resource failure clears by itself.

### When termination fails

- An automatic failure is logged. The original detection remains.
- Manual kill-and-quarantine reports a termination failure even if the file was quarantined. Inspect both the process and the recovery entry before retrying.
- A canceled manual request is honored before any signal is sent.

### Shells left running by a web request

With automatic process termination enabled, CSM attempts to stop each eligible shell a web request leaves running (`detached_web_process`). Only shells are stopped. Any other process a web request left running, including a non-shell parent of a shell, stays a Warning for review.

If EL8's system Python is still in the shell's ancestry, CSM applies the [service checks for restored files](#stopping-the-process-that-wrote-the-file-back). Once that interpreter exits, CSM can stop the shell even if it stays in the same service.

When CSM stops such a shell a second time within 24 hours for the same account, or the same user outside an account, it raises `detached_web_process_respawn` once a day. Something keeps starting it, most likely a PHP file that requests still run. For a hosting account CSM also queues a malware scan of the account. That scan quarantines and cleans only what automatic quarantine would at that moment, within the same safety limits. Its report shows what it quarantined, cleaned or refused.

This automatic scan checks suppression rules before acting on a critical finding. If a rule matches or CSM cannot read the rules, the scan leaves the file in place and explains why in the report. This uses no quarantine capacity. Unreadable rules share the [hourly pause notice](#suppression-rules-and-blocking) with scheduled scans. A scan you start with `--quarantine` still uses your explicit permission.

A stop that dry run only recorded does not count toward this. The daily alert limit does not limit termination attempts. CSM tracks up to 4096 owners and forgets them when it restarts. Past that number, a new owner's shells are still stopped but not escalated until a tracked owner has gone a day without a stop.

## File quarantine and cleaning

<a id="automatic-file-response-limits"></a>

### Limits

Realtime quarantine, scheduled quarantine, PHP cleaning and automatic `.htaccess` cleaning share one rolling-hour budget:

| Key | Limits | Default |
|-----|--------|---------|
| `auto_response.max_file_actions_per_hour` | Attempts on the whole host | 50 |
| `max_file_actions_per_account_per_hour` | Attempts for one account | 10 |
| `max_file_action_failures_per_hour` | Failures before these responses pause | 3 |

Zero or an omitted key uses the default. Negative values and values above 10000 are rejected.

How the budget is counted:

- CSM checks eligible findings before reserving an attempt. A PHP file already found clean during this check uses no capacity. Successful, failed and interrupted attempts all use capacity.
- When several realtime checks report the same PHP file change, a failed quarantine counts once. A later write can trigger a new response.
- Switching off a website setting that disables PHP Shield has its own budget with the same limits, in `<state_path>/shield-response.json`, so it never pauses quarantine.
- Reservations live in `<state_path>/file-response.json`. They survive config reloads and daemon restarts and expire one hour after they were made. If the clock is set backwards, future-dated reservations stay charged until their hour has passed.
- The account comes from the file's account-home path, not from the finding text. Paths outside recognized account homes share one unknown-account budget.
- One account reaching its limit does not stop other accounts, unless the host or failure limit is reached too.
- A slow file action does not hold up other actions. An action in progress counts against the failure limit until its result is saved, so concurrent failures cannot pass the limit.

CSM refuses the action when the budget state is busy, unreadable, incomplete or unwritable.

In scheduled scans and in realtime, a suppression stops automatic quarantine and PHP cleaning for the matching check and path. Another check can still act on the same file.

CSM skips suppressed findings before reserving an attempt. If a new rule matches when CSM checks again before acting, it releases the reservation. If CSM cannot save the release, it warns you and the reservation stays charged.

If CSM cannot read the suppression rules, it leaves the file in place. Eligible findings explain the pause and CSM raises `auto_response_paused` at most once an hour. YARA matches stay for review without a pause notice of their own.

Automatic quarantine of a directory or a special file is always refused, because one directory move can affect any number of files. Manual remediation stays available after you review the detection.

On cPanel, jailed-shell directories expose the server's files through a second path. Account scans skip those directories. Manual cleaning, quarantine and restore refuse those paths. Automatic file response refuses them before reserving an action or charging a failure. Review the file at its real location.

On a read-only mount, CSM skips the file without copying it. The `auto_response_paused` warning identifies the skipped action and explains why. The daemon log names every skipped file. The refusal uses no capacity and does not pause responses for other accounts. A quarantine directory that CSM cannot write still counts as a failure.

On a host without a panel, automatic file actions in a site found from the web server configuration need CSM write access to it, as [Custom account roots](custom-account-roots.md) describes.

When responses pause:

- The original detections stay visible. A deduplicated `auto_response_paused` warning reports the cause.
- Account-limit notices are grouped for the whole host, so a fault across many accounts cannot flood the alert budget.
- A pause creates no retry job. New eligible detections can act once capacity returns.
- Review the outstanding findings and recovery evidence before remediating by hand.
- Do not delete the budget state to clear a pause. Repair the storage fault and let the reservations expire.

These limits apply under the existing `enabled`, `quarantine_files` and `clean_htaccess` switches. A [dry run](#dry-run-safety-default) uses no capacity.

### What is quarantined automatically

Two kinds of Critical realtime PHP finding are sent for a file response immediately, within the limits above: request data that reaches an execution primitive, and executable PHP that unwraps and runs encoded content.

For these findings and for whole-file malware the cleaner identifies, CSM requests an exclusive Linux lease. CSM can still quarantine a file in use when it can verify its contents. It refuses to move a replacement at the same path.

A shipped YARA match also needs evidence of executable malware in the bytes that matched. This applies to realtime detection, scheduled scans and `csm scan --full --quarantine`. See [YARA matches that act on a file](signatures.md#yara-matches-that-act-on-a-file).

These matches stay for review and are never moved automatically: comment-only matches, URL-only droppers, filename-only checks, tail-window matches and all other YARA matches.

Realtime signature and YARA quarantine also needs high confidence; see [Safety guards](#safety-guards).

CSM checks the quarantine copy and updates the permissions, owner, group and modification time for restore before removing the original. If it detects a content change during the move, it puts the file back and discards the copy. If another file occupies the name, the error identifies the private directory holding the changed file.

### Shell startup files and crontabs

With `quarantine_files` on and dry run off, CSM removes backdoor loader lines from a flagged shell startup file or user crontab. Only the lines described under [`shell_startup`](detection-critical.md#data--integrity) are removed. Every other line stays, and so do the owner and permissions.

- CSM saves the original under `/opt/csm/quarantine/pre_clean/` before editing. Review it before restoring. The Web UI can restore an absent startup file. For a user crontab, install the reviewed copy with `crontab -u USER BACKUP`.
- A crontab flagged for any other reason is not changed automatically. Emptying it stays a manual fix.
- Ambiguous shell syntax requires manual inspection. A refusal releases the reserved file action.
- CSM checks the scanned content again and preserves concurrent edits. If two edits arrive during replacement, the action log identifies the recovery directory.
- Automatic replacement requires the account home and its parent to share a filesystem that supports atomic exchange.

### Repeat detections

- Duplicate detections of one unchanged file share a single realtime response attempt. A different file planted at the same path is eligible again.
- Alert delivery does not repeat a completed response or a budget refusal within the same daemon run.
- If realtime quarantine refuses changed content or a replacement file, alert delivery can assess the current file once more. A new attempt counts toward the same limits.
- A realtime detection rejected on sampled content stays eligible for full-file validation during delivery.
- The original findings still reach alerts and history. A new detection can be evaluated again.
- Findings still queued at shutdown are evaluated again by the next daemon run, under the same saved limits.

Findings saved at shutdown for the next start keep their offending subnets and targeted accounts, so subnet response and credential-spray correlation still work after the restart. Findings saved by an older version replay without that data. The subnets also appear in the public `cidrs` field.

CSM keeps the log source for each finding and each address in a subnet spray. If an observation time cannot be saved, the source alone cannot establish that observation for admission. The other addresses and findings still replay.

Saved reputation findings keep their intelligence source and expiry. If an expiry cannot be saved, only that intelligence metadata is dropped. The finding and the rest of the batch are still saved and replayed. There is no setting for this.

### Refusals and failures

A quarantine or cleaning attempt ends in one of three ways:

| Result | When | Counts toward the failure pause |
|--------|------|-------------------------------|
| Done | The file was quarantined or cleaned | No |
| Refused | The file changed or disappeared before the change. This includes a socket swapped in and a parent path replaced after the quarantine copy. For a cleaner, also: it recognizes no injection, would leave code behind that is malicious or that it cannot judge, or declines an unsupported target. | No, but it uses capacity |
| Failed | A read, write, backup or durability error | Yes |

If two edits arrive during automatic `.htaccess` cleaning, CSM restores the newer edit and reports where to recover the earlier one. This uses one attempt and does not count toward the failure pause. A storage error during recovery still counts.

A failed PHP cleaner leaves the file and any pre-clean backup for manual review. It does not fall back to whole-file quarantine.

Automatic actions check the file again after reserving budget. A special file swapped into the path cannot stall response processing.

Manual full scans leave cleaner refusals for review and do not report them as failed remediation. A file in a read-only directory is the exception: the scan reports it as failed and makes no copy. `csm clean` also tells a refusal from a failure. Both return a nonzero exit status when the file was not cleaned.

`csm clean --preview` runs the same cleaner without a backup or a write and prints the change as a unified diff:

- The header names the SHA-256 of the file before and after. These are the digests the action log records when the clean is applied.
- File names and content are escaped for the terminal.
- A preview over the display limit fails without writing.
- Integrations can check for `response.preview_diff.v1` in the capabilities list.

### Permission fixes

`auto_response.enforce_permissions` is off by default. It needs `dry_run: false` and covers two findings:

- World-writable and group-writable PHP files are set to 644.
- Setuid and setgid bits on a packaged file that its [package does not ship](detection-deep.md#system-packages) are removed.

In live mode CSM dismisses the original finding after a successful fix or after confirming the unsafe permission is already gone. A confirmation alone does not report a permission change. Dry run always leaves the finding open.

#### Added setuid and setgid bits

After a deep scan, CSM asks the package system again and removes only the added bits. The file's content, its owner and its other mode bits stay as they are. A separate finding for changed content stays open.

On Debian 11 and 12 and Ubuntu 20.04 through 23.10, some packages shipped `wall` with setgid. CSM keeps that bit throughout those releases, even after package updates. On Debian 13 and Ubuntu 24.04 through 26.10, CSM treats it as an added bit.

Overlapping scans take turns fixing permissions. The worker checks suppressions again after reading the package inventory. Each scan clears only the findings it confirmed. A refusal on one file does not prevent fixes on the others.

CSM leaves the file alone and keeps the finding when:

- The package system gives an incomplete answer, or the package no longer lists the file.
- CSM cannot read the suppression rules.
- The file is a symbolic link, or its name, contents or permissions change during the check.
- The file has another hard link, because the other name can be a program that needs the bit.
- The host uses dpkg on a derivative or an unverified release. CSM has verified Debian 11 through 13 and Ubuntu 20.04 through 26.10. It still [checks for added bits](detection-deep.md#system-packages) on other releases.

If you set a bit on purpose, add a suppression rule for `rpm_integrity` or `dpkg_integrity` with the file's path before you turn dry run off. An entry in `dpkg-statoverride` does not keep the bit, since anyone who can add the bit can add the entry.

The [action log](action-log.md) records permission fixes, dry runs and refusals as `respond.remove_privilege_bits`. An applied record holds the old mode and the `chmod` command that restores it. If shutdown or a timeout interrupts the worker, CSM reports how many results it could not confirm and keeps those findings.

### Preload entries

The dynamic loader puts every library listed in `/etc/ld.so.preload` into every program that starts. When an entry is added to that file, CSM reports the change and can remove the entry. This needs `auto_response.enabled: true`, `quarantine_files: true` and `dry_run: false`, and never happens in observe mode.

CSM removes an entry only when all of these hold:

- The entry was added after CSM first recorded the file. Entries from before are never removed.
- It is an absolute path to an existing regular file.
- `rpm` or `dpkg` answers completely, and no package owns the file under any of its names. See [False owners](#false-owners).

Otherwise the entry stays, the finding stays open, and the [action log](action-log.md) gives the reason. CSM checks the entry again every ten minutes, in case its library appears later. A path diverted with `dpkg-divert` counts as unowned unless a package lists it. CSM treats entries observed with the response off, in dry run or under suppression as known. Turning on live response later leaves them in place.

CSM checks suppressions again after each package lookup. If the rules become unreadable, CSM retries at the next scheduled check after you repair them. This also applies during independent confirmation. A matching rule accepts the entry even if you remove the rule later.

CSM checks names along the chain of directory and library links, including links to a specific version. It checks both `/lib` and `/usr/lib` spellings when they refer to the same directory and file. If the package manager cannot answer for one name, CSM keeps the affected entries and checks the others separately.

If the list, a library or its names change during the check, CSM leaves the changed entry for another check. When concurrent edits conflict, the action log gives the location of any copy retained for recovery.

Other entries and comments stay, and the library stays in place so that you can inspect it. CSM removes the file when only separators remain. If the file was locked with `chattr +i`, CSM clears the lock first and says so in the finding. Programs that already run keep the library until they restart.

Some monitoring agents install a preload library without a package. Before you install one, add a suppression rule for `sensitive_file_modified` with the path `/etc/ld.so.preload`. Without the rule CSM checks the entry again each time it returns.

The action finding and the action log hold the command that restores the previous file, from a copy in `/var/lib/csm-hardening-undo`. Add the suppression rule before you run it.

#### False owners

A library on this list loads into `rpm`, `dpkg` and CSM's first worker. It can claim an owner for itself or deny that another library has one. Only the independent check can authorize a removal.

1. CSM saves the list and prepares a replacement for rollback before taking unverified new entries off the list. Previously confirmed libraries stay in place while their content is unchanged.
2. A new process, which no longer loads those libraries, asks the package system again.
3. An entry that belongs to a package goes back. An entry that no package owns stays off. CSM reports when this contradicts an earlier claim of ownership.

This normally takes a few seconds. Programs that start in that time run without the new libraries. If the list was a link, the entries go back into a regular file. CSM remembers a confirmed owner across restarts. A change to the library's content prompts another check. CSM preserves read-only permissions and restores the original immutable or append-only flags when it puts the list back.

CSM reports `CSM cannot verify a new entry in /etc/ld.so.preload` when no answer can be trusted. The entry then stays in place, except where noted:

- The package system fails without the new entries as well.
- An entry comes back, or somebody else changes the list, before the second answer.
- The list is deleted before the second answer. CSM then writes a new list with only the entries that a package owns, and names the others in the finding. If the package system does not answer, no list is written, and CSM asks again every ten minutes. The finding has the command that restores the old list.
- The entry is still on the list after CSM removed it.
- CSM itself was started with the library loaded. This also happens to a packaged library when the server or CSM restarted before CSM confirmed the owner, or when the library was updated after such a restart. Add the suppression rule above if you trust the library. System libraries that CSM loads anyway do not count.

After an inconclusive check CSM waits a day before trying the same content again. If CSM stops while entries are off the list, it tries to finish before shutdown and resumes unfinished checks at startup. Turning the response off, suppressing the change or losing access to the settings causes CSM to restore the held entries. If it cannot restore them, CSM reports the problem and retries every ten minutes.

The state and undo directories must belong to root. CSM refuses an unsafe directory or a damaged recovery record. An attacker with root who changes the package database itself is not covered. Neither is one who puts the entry back for just the moment between CSM's own look at the list and the start of the second process.

### Lost hardening fixes

When the [daily hardening audit](detection-deep.md#daily-hardening-audit) finds that a setting you fixed from the Server Hardening page was lost, CSM applies the fix again. This needs `auto_response.enabled: true` and `dry_run: false`, and never happens in observe mode. Otherwise the finding says why CSM left the setting alone.

CSM applies a fix again only when all of these hold:

- You applied it from the Server Hardening page, and its [undo record](cli.md#undo-records) still exists. A fix you undid is not applied again.
- The check passed after that and now reports a failure or warning. The worker verifies the setting before changing it.
- The audit, the regression finding and the individual check are all enabled.
- No suppression rule matches the `hardening_regression` finding, and CSM can read the rules.

CSM checks the original finding against the current rules before each change. A suppression saved during the audit can still stop pending changes. A shared service reload runs only if at least one eligible repair needs it. If the rules become unreadable, CSM reports the [pause](#suppression-rules-and-blocking). A repair that never started costs no attempt. A partial repair counts as an attempt and keeps its undo records.

When the check passes again, CSM reports the change as an `auto_response` finding with both values. If the fix fails or does not hold, the `hardening_regression` finding stays and says so.

CSM tries each fix at most 3 times in 30 days. Failed and interrupted attempts count. A restart or a new baseline keeps the count. If the setting still fails or is lost again at the limit, CSM stops and the finding says so. Find the cause, then apply the fix from the Server Hardening page. Automatic retries resume once the audit confirms your fix.

The [action log](action-log.md) records each attempt as `respond.reapply_hardening`.

### WordPress files

WordPress core, plugin and theme files are cleaned in place, with eleven exceptions:

| Case | What CSM does |
|------|---------------|
| Cleaning would leave nothing of a file that sends no page output | Quarantines the whole file. A stub would lose the same content, and quarantine keeps it for a restore. |
| The main file of a plugin [creates an administrator and hides it](signatures.md#plugins-that-hide-an-administrator), and CSM has no official release listing for that file | Quarantines the main file so WordPress stops loading the plugin. |
| Cleaning would erase the file's page output | Leaves the file untouched for review. |
| Malicious code the cleaner cannot remove would remain | Leaves the file untouched for review and does not report it as cleaned. One sign of such code is enough. |
| The last PHP block after a closing tag includes a file by a computed or temporary path, calls a function through a value or a callback, runs a command or writes a file | Leaves the file untouched for review. Appended code goes there, and CSM cannot tell what such code does. |
| Any PHP block does one of these things when PHP loads the file | Leaves the file untouched for review. CSM follows direct calls between named functions in the file. Plugin main files and theme `functions.php` files that include their parts through a constant or a variable need this review. |
| A first PHP block looked like an injection but could belong to the site, and after cleaning it holds more than plain settings, or any code in the file calls a function through a value or a callback, runs a command or writes a file | Leaves the file untouched for review, even when the code is the site's own. |
| The code that stays builds text with a series of `chr()` calls | Leaves the file untouched for review, because the text cannot be read. This includes a site's own character tables. |
| What looks like an injection is page text, or PHP would read the rest of the file differently without it | Leaves the file untouched for review. An XML declaration on the same line as the injection is one example. |
| The file is larger than about 1 MiB after cleaning | Leaves the file untouched for review, because CSM cannot check all of it. |
| The WordPress core release, or the wordpress.org plugin release, that the site runs does not ship the file | The file was planted. CSM quarantines it. |

CSM removes a first PHP block as a whole only when nothing in it could belong to the site, and a chain of `chr()` calls only when the file runs its value. It checks that an appended call stands alone before removing it. If a removal could take a site setting with it or change which statement a condition controls, CSM leaves the file for review. A blank line or a suspicious string alone does not identify the end of the site's code. A removed line leaves its PHP tags and page text in the file.

Page output is any text outside PHP code, including short and echo tags.

CSM trusts the release a site names only when its `version.php`, or the plugin's `<slug>.php` main file, is that release's own copy, and only from the checksums the realtime file monitor has cached. A plugin whose main file has another name stays with the cleaner.

Whole-file quarantine rechecks the original content under the same protection as other verified file responses. A changed file stays in place. `csm clean` refuses a file it would leave empty.

### Files written back after removal

When CSM quarantines or cleans a file, it clears the alert state it kept for that file. If the file is detected there again, the finding is reported as new, not held back as a repeat. Dismissals remain in effect.

CSM also remembers, for seven days, the content each quarantine or clean took away. A process that writes the same bytes back to the same path raises `removed_file_restored_realtime` (Critical). With `quarantine_files` on and dry run off, CSM repeats the quarantine or cleaning. Automatic [directive cleaning](detection-deep.md#automatic-htaccess-cleaning) uses `clean_htaccess` independently of `quarantine_files`.

What counts as the file coming back:

- Any restore of the same bytes, including the account's own through SSH, cPanel or FTP. A stolen login replays a payload the same way.
- Removed files are watched whatever their extension.

What does not:

- A restore from the Web UI quarantine page. To keep a file, restore it from there.
- CSM's own writes and official WordPress release files.
- A file cleaned with `csm clean` from the command line. It is not remembered.
- A file whose content at detection differs from the removed bytes. CSM checks the bytes again before repeating whole-file quarantine.

The finding says how the bytes came back: an SSH, cPanel, cron or FTP session, a web request, a terminal, or a process detached under init. Sessions take precedence over PHP workers in the ancestry, so running PHP from cron or a terminal does not make it a web request. Incomplete ancestry is reported as untraceable.

The finding also gives the expiry time of the current removal. Each successful removal starts a new seven-day window, so repeated restores can extend it.

Each new version of `.htaccess` is eligible for cleaning, even during an earlier cleanup. CSM checks the current directives and respects suppressions for the check and path. Only the exact name `.htaccess` qualifies. To keep a flagged directive, suppress it before restoring the backup.

The daemon keeps this memory across restarts, in a private file it owns. A damaged or unsafe file is logged and ignored, and detection carries on without it.

#### Stopping the process that wrote the file back

With `kill_processes` on and dry run off, CSM also stops the process that wrote the file back, together with its parent processes of the same account, parents first, so a loop cannot start another writer.

It does so only when those processes trace back to the web server or run detached under init, the shape of a loop a webshell leaves behind. These are left running, and the file is still handled:

- a PHP worker that serves the site, unless it wrote the file itself
- a process with a terminal
- a process with an SSH, cPanel or cron session still in its ancestry, even above a PHP worker
- any process whose ancestry CSM cannot read in full
- root processes, always

CSM checks systemd service membership only for EL8's system Python. It can stop a detached shell or PHP loop even if it remains in the cron service.

On EL8, system services and account scripts can share this interpreter. CSM can stop an account's Python script that writes the file back or starts the writer. It leaves the chain running if the interpreter:

- started the web server
- runs under a system account
- belongs to a service other than a recognized web server or PHP-FPM, including cron
- has unknown service membership

The processes are named when the write is seen. Each is checked again through a kernel process handle just before the signal, as in [Signaling the right process](#signaling-the-right-process).

### Restoring quarantined files

Restore a file from the Web UI quarantine page. Restore puts back the content together with the saved modification time, owner, group and permissions.

What restore refuses:

- A symbolic link in a destination directory.
- An existing file or directory at the destination. Restore never replaces one.
- A destination that changes during the restore. CSM reports a conflict and keeps the quarantine entry.

When a restore fails or is interrupted:

- Check the original location before retrying. A partial file can remain in the directory that was opened for the restore. CSM keeps it, because removing it could discard a file someone else wrote there meanwhile.
- A failure after a move or unlink reports partial completion and keeps the recovery metadata where it can. Inspect both the original and the quarantine locations named in the error. A copy may already be restored while the quarantine cleanup is incomplete.
- An ownership or timestamp failure keeps the recovery evidence and reports an error.

A whole directory can be quarantined and restored too. When CSM has to copy it, because it cannot be renamed into the quarantine:

- Owners, permissions, times, extended attributes, hard links, symbolic links, pipes, sockets and sparse files are kept. The service sandbox cannot set setuid and setgid bits. If anything is lost, the fix result, the quarantine record and the restore name it.
- A directory with more than 100,000 entries, 10 GiB on disk or 256 levels, one with a mount point inside, and one that does not fit in the free space is refused before anything is moved. Handle it by hand.
- If entries change while the original is being deleted, or the quarantine filesystem cannot hold one, such as a sparse file over its size limit, the finding stays open. The error names the private directory beside the original location that holds them. They are offline. Review them there.
- If the original name is taken again during the move, check the replacement. The finding stays open.
- Restore removes only the quarantine entries it copied. If a writer adds or changes an entry during restore, check both locations before retrying.
- If a restore fails after the directory goes live, the error names the private directory holding any new or changed files.

Custom account roots take part in manual remediation and restore. Set up [service write access](custom-account-roots.md) for roots outside the packaged grants before using these operations.

Older quarantine entries:

- Entries without a saved quarantine date sort last. Entries that use the old `quarantine_at` spelling are still listed and restored.
- Older entries have no recorded original modification time. Restore leaves the new file's modification time in place.
- Some older access-file cleanup backups lack trustworthy ownership and permission data. Check those attributes when you restore them.

[Quarantine and restore durability](#quarantine-and-restore-durability) lists the storage guarantees.

### Exposed-file virtual patches

`virtual_patch_exposed_files` denies HTTP access to confirmed exposed files with reversible `.htaccess` rules. `off` only alerts, `manual` applies with `csm virtual-patch --apply`, and `auto` applies confirmed findings when `dry_run` is false, except warning-only sample SQL.

A preview comes from `csm virtual-patch` without `--apply`, or from `auto` mode in dry run. It writes nothing and shows each access-file change as a unified diff:

- Each diff header names the SHA-256 of the file before and after. The after digest is the one the rollback copy expects.
- Later changes to the same file start from the previous planned change.
- The local command shows context. Automatic alerts show only the proposed deny rules and mask any existing line that needs a final newline.
- A file that cannot be shown as text fails the preview.

CSM checks the directory holding the exposed file and any parent directory that needs a rule. If the account replaces a directory during the write, CSM rolls back that write and reports the failure. If a directory moves after a write finishes, CSM keeps the backup and reports the failure. The next scan tries again.

Each applied deny keeps a rollback copy under `/opt/csm/quarantine/pre_clean/`. Applying the same rollback state again reuses that copy. A change in content, ownership, permissions, modification time, or between remove and replace, keeps a separate restore point. A later edit with identical bytes but a new modification time therefore gets its own.

Rollback replaces or removes the access file only when the saved content, owner and permissions still match, so later customer edits are preserved. It uses the same directory confinement as restore.

All-in-One WP Migration rewrites the access file inside `wp-content/ai1wm-backups`. CSM therefore also denies `.wpress` filenames, and only those, from the parent `wp-content` access file. It adds no parent-wide `.zip` or `.gz` rules, because those can be legitimate downloads elsewhere under `wp-content`.

## Mailbox suspension

After confirmed credential abuse, CSM can suspend a mailbox through cPanel or disable sign-in through the [Stalwart API](detection-realtime.md#suspending-stalwart-mailboxes). Suspension follows `auto_response.enabled` and dry run.

Set `auto_response.suspend_mailboxes: false` to keep every finding and incident without suspending mailboxes. Account holds for a domain are unaffected.

### When a mailbox is suspended

| Evidence | Response |
|----------|----------|
| A login after failed logins on the same mailbox (`mail_account_compromised`) | A trusted login from an unfamiliar source after a few failures adds one sign. The High finding can contribute to mailbox suspension with other evidence. When that source reaches `mail_bruteforce_threshold` failures (`smtp_bruteforce_threshold` for SMTP) on the mailbox, its successful login is Critical and can suspend the mailbox on its own. |
| Several signs for one mailbox | Suspended with a single Critical `email_mailbox_compromise` finding. See [Mailbox Compromise Evidence](detection-realtime.md#mailbox-compromise-evidence). |
| Confirmed sending abuse, such as a Critical `email_compromised_account` finding | CSM can suspend the mailbox on this finding alone, even after it reaches the hourly suspension limit. A weaker sign, such as a forged sender, needs other evidence. |
| A login by the cPanel account's own username | Names no mailbox. After `mail_bruteforce_threshold` failures (`smtp_bruteforce_threshold` for SMTP) CSM holds the account's outgoing mail, since that password also opens cPanel and every mailbox. A Critical `email_mailbox_response` finding says what was done. After fewer failures it only alerts. |

With `mail_bruteforce_threshold: 0`, an IMAP or POP3 login after repeated failures needs other evidence to suspend a mailbox. It cannot trigger an account hold on its own.

Account logins older than the mailbox evidence retention period do not trigger holds.

### What CSM does

On cPanel, CSM tries to suspend both the mailbox's logins and its outgoing mail. Either success stops the escalation. A partial suspension names the restriction that succeeded and does not claim both.

The account-wide outgoing mail hold is the fallback when both fail, when no account owns the domain, or when the target is a bare domain. Evidence that includes no sending never falls back to the account hold.

- If cPanel cannot report the mailbox state, CSM suspends anyway and records the suspension as its own. Sending evidence can still fall back to an account hold.
- Restrictions and holds that were applied outside CSM are not offered for release.
- Each attempted suspension or hold is recorded in the action log with its quoted release command. Dry run writes one planned-action record and runs no command. Disabled auto-response writes none.
- If CSM cannot save an applied hold, the response finding sends staff to the action log and a manual release on the mail server.

CSM runs `/usr/local/cpanel/bin/uapi` as a transient systemd service outside the daemon's filesystem sandbox. Hosts without a usable `systemd-run` run it directly. Each call has a time limit, the JSON result decides success, and mailbox names are always passed as literal arguments. WHM holds and releases also check the JSON API result before reporting success.

### Suspensions per hour

On login evidence, CSM suspends at most three mailboxes of one hosting account in any rolling hour. Mailboxes no hosting account owns share their domain's allowance.

- The hourly limit does not prevent suspension for sending abuse. It still counts toward the hour, including during concurrent login responses.
- When a guessed login reopens a muted incident, the hourly limit still applies. Only new sending abuse can then trigger an account-wide mail hold.
- New sending evidence triggers a response even if an earlier login-only incident was held back.
- Past the limit CSM leaves the mailbox open, reports that it would have suspended it, and raises one Critical `email_mailbox_suspension_paused` finding for the account in that hour. The notice includes mailboxes held back by redirect evidence in the same batch.
- A released suspension still counts during that hour. Suspending the same mailbox again uses no extra slot.
- Stalwart aliases count as the mailbox they resolve to. A reassigned address counts as a new mailbox.
- Account holds and alias changes do not reset the counts. Counts survive a daemon restart.

### Releasing a mailbox or account

After you resolve the credential abuse, release the mailbox or account on the Email page, Suspended tab. The tab lists every suspension and hold CSM made, with its state on the mail server.

- A suspension lifted directly in cPanel shows as released outside CSM.
- An incomplete or unreadable status stays unknown. A delayed status reply cannot release a newer suspension.
- Release undoes the recorded restrictions. It never changes a password.
- When you release a mailbox or its account hold in CSM, evidence up to and including the release cannot suspend that mailbox again. This includes the country of a webmail session opened before the release, even if it still sends mail. New abuse can, even after a restart.
- For a release outside CSM, the recorded time is when CSM noticed the change. At restart, CSM counts sends after the suspension to catch abuse that resumed before then.
- If the clock moves back, CSM ignores future dates in mail history. If the release date is unavailable, the suspension date still separates old sends from new ones.
- Cleanup failures are reported so you can retry the release.

Releasing an account hold delivers the mail cPanel held. Delete spam from the Queue tab first; the confirmation says so.

The action log keeps the release commands, quoted for the shell. For example:

```bash
/usr/local/cpanel/bin/uapi '--user=account' Email unsuspend_login 'email=alice%40example.com'
```

and the matching `unsuspend_outgoing` command. The address is URI-encoded because uapi decodes its values.

## Mail auth backend recovery (cPanel)

CSM opens the `cpdoveauthd` socket on a short interval. During a `cpdoveauthd` outage dovecot keeps answering on its IMAP and POP3 ports, so cPanel's own service checks notice nothing, yet every login fails whatever the password.

When the socket is unreachable, CSM raises `mail_auth_backend_degraded` and pauses automatic blocking for both mail and SMTP brute force, so customers are not blocked for the outage.

With `auto_response.mail_auth_recovery.restart_enabled`, CSM can restart the mail service even with auto-response disabled or in dry run. It attempts recovery after the backend has been down without a break for `down_grace` (10 minutes by default). Restarts are rate-limited, and a short interruption during maintenance does not trigger one. Changes to the mail auth recovery settings need a daemon restart.

Muting `mail_auth_backend_degraded` hides the outage alert. Recovery continues even if CSM cannot read the suppression rules. A separate `auto_response` alert reports the restart result.

The log-based outage signals are described in [Real-time detection](detection-realtime.md#mail-auth-brute-force-tracker).

## Network dry-run precedence

Three settings combine for direct-SMTP BPF enforcement. If any of them is true, traffic is not denied. Live network denial needs all three set to false.

| Layer | Key | Default | Effect when true |
|-------|-----|---------|------------------|
| Auto-response | `auto_response.dry_run` | true | Records automatic block decisions without applying firewall denial |
| Detector | `detection.direct_smtp_egress.dry_run` | true | Suppresses the detector's own action |
| Kernel | `bpf_enforcement.dry_run` | true | The BPF program reports its decision and allows the traffic |

The daemon combines the three settings when it loads the kernel policy. All three default to true on a first install, so a configuration mistake cannot start blocking traffic.

## Safety guards

Processes:

- CSM never kills root processes, system daemons or cPanel services.

Addresses:

- Infrastructure IPs (`infra_ips` and `firewall.infra_ips`) are never blocked or sent to the challenge page.
- A block of an address that recently logged in as a customer is alerted at once and never exempted.
- Failed mail logins confined to mailboxes an address regularly logs in to raise an advisory, not a block. See [login standing](detection-realtime.md#login-standing).
- Subnet blocks refuse the default route and any range that covers infrastructure, local host, allowed or port-specific allowed IPs.
- IP blocks are limited by `auto_response.max_blocks_per_hour`: 1000 an hour for admission and 50 an hour for the older scan budget, by default.

Files:

- Quarantined files keep their full metadata for restoration.
- Every regular file is copied from its verified open descriptor into a private quarantine copy before the detected name is removed. Other hard links are reported after removal. A file swapped into the detected path is reported as a refused remediation: the captured copy is kept as evidence and the replacement is left untouched.
- Quarantine for a realtime signature or a YARA match needs high confidence: a critical rule, category `webshell` or `dropper`, a file of at least 512 bytes, and either Shannon entropy of 5.5 or more, or hex density over 20% with an obfuscated-execution signal. A YARA match on a [plugin that hides its administrator](signatures.md#plugins-that-hide-an-administrator) needs neither. YARA matches also need [evidence of executable malware](signatures.md#yara-matches-that-act-on-a-file).

Alerts:

- Critical alerts and threat-intel reputation sightings always bypass the operator email and webhook rate limit (30 an hour by default). Lower-severity findings batched with them still count against it.
- Attacks CSM blocked or challenged, and its applied block and challenge notices, go to the daily summary, not to alert email and the generic webhook. An attack is alerted immediately when its block failed, is still queued or ran in dry run. So are a block of a Cloudflare-covered address and the web attacks from it.
- Trusted countries (`trusted_countries`) suppress login alerts from expected locations.

<a id="what-csm-detects-in-real-time"></a>

The detections behind these actions are described in [Real-time detection](detection-realtime.md).

## Details

The sections below are reference material for edge cases. You do not need them to run auto-response.

### How admission decides a block

Every automatic block the blocking code selects is handed to admission. What admission does with it depends on the mode:

| Mode | What happens |
|------|--------------|
| Live: `dry_run` false, firewall on, outside observe mode | Admission applies the block itself, within the hourly ceiling and the free slots of the temporary block set. |
| Dry run | Admission forecasts the block. |
| Firewall disabled, or observe mode | Admission previews the block. Nothing is applied. |
| Firewall engine starting or unavailable | Queued live blocks wait. New responses stay on the older blocking path. |

A refusal is final. The older blocking path does not apply a block that admission refused, and neither does a queued retry of the same finding. Independent evidence for the same address keeps its own response. A challenge whose evidence was refused keeps that refusal, so its timeout follows the same rule.

Status, `csm doctor` and the findings history show the results. Forecast endings add no per-attempt row to the [action log](action-log.md).

#### Blocks that stay on the older path

- 30-day repeat-offender blocks, mail spray blocks, and derived blocks (challenge timeouts, central intelligence and incident blocks) that ask for longer than `auto_response.block_expiry`. The 7-day second block of an incident is the exception: admission applies it at any `auto_response.block_expiry`. The hourly comparison shows previews for temporary spray and longer derived blocks and refusals for repeat-offender lengthening. If a separate request for the same address turns a queued preview into a live block, its response switches and lifetime govern that block. While admission enforces blocks, these blocks still need their response switched on: with it off, neither path blocks. When admission executes blocks, a derived block of any duration keeps a refusal for a forged address, a writable log, a final rewrite, a known CDN edge or a client behind a trusted proxy.
- A block refused only because admission could not take new work at all.
- A block refused because the web server rewrote the client address from a proxy header, in one of two cases: Apache, while CSM has never trusted its current web peer-log reader; or nginx reading a proxy header, in a configuration CSM reads whole and without PROXY protocol.

An incident keeps the address attribution decision even after its timeline is trimmed or the daemon restarts. A restored incident, including a credential spray, waits for a new finding that identifies the address as a threat before requesting another block. The same wait applies if trimming removes its only such finding. While admission is live, derived requests recheck the current CDN inventory before a fallback can block the address.

A rewrite refusal is final, and nothing goes to the older path, in these cases:

- On LiteSpeed. It also applies proxy headers to requests from the host itself, so any local user can choose the address it logs.
- With a log format that writes request data where CSM reads the client, even when the same configuration also enables proxy-header rewriting.
- With a detected nginx `proxy_protocol` source, for queued retries and 30-day blocks too. Only sources covered by `web_server.trusted_proxies` can pass verification. The shipped CDN ranges alone never authorize a PROXY protocol address.

`csm doctor` tells these final refusals from the Apache and nginx header-only exception.

#### When the block set is full

Work the temporary block set has no room for waits as `set_full` until a slot frees.

- Of the slots that operator, unknown and subnet blocks leave, a fifth is kept for direct or corroborated attacks.
- Automatic blocks from the older path occupy general slots.
- A range block admission applies takes two slots, whether or not its outcome is proven yet. If CSM cannot read set occupancy, the range waits without spending an attempt.
- A set without a size limit counts as 10000 entries.
- A Critical local attack, or one with direct compromise or independently corroborated evidence, may take the general slot of an older automatic block that recorded its origin.

#### Responses you turned off

With the firewall on, a queued response that the current policy disables ends as `disabled`, without a withheld alert. That also happens when its evidence expires before a restart or config reload. Turning the response back on needs a new eligible observation. Ended work is not replayed.

### Which addresses can be blocked

A block is only as good as the address it targets. Admission refuses a block when it cannot be sure the address is the real attacker.

#### Evidence needs a trusted address source

- Admission checks how each finding's address was read. It compares that with the address sources the check declares and with the check's current policy. It does this when evidence is created and every time stored evidence is used.
- A check without a trusted address source cannot produce evidence. This rules out PHP relay findings, whose client address comes from a mail header a local account can forge. In dry run these findings cannot produce a successful forecast.
- Each response target is bound to its evidence. Only the mail subnet and ASN crawl entries may widen one address to a containing prefix. Queue requests, retained candidates and reservations repeat the check, so a response queued earlier cannot bypass it.
- A log reader that starts in the middle of a line still passes the rest of that line to the checks, but the fragment cannot supply evidence. Complete lines after it are unaffected.

#### Sources that supply evidence

`auto_response.dry_run` decides whether admission forecasts these blocks or applies them.

- Scheduled cPanel, ModSecurity audit, per-site and central access log scans supply evidence from complete records with a verified address source and a server time. Rereading a record does not refresh its time or count as independent evidence. Unfinished or ambiguous records supply nothing.
- SMTP password sprays read from Postfix mail logs supply evidence.
- ModSecurity observations expire with the denial's recent-log window.
- The startup Exim history scan names the newest counted send of the account it reports, with Exim's full timestamp and zone, as the realtime mail log reader does. An invalid zone supplies no observation. When the realtime cloud relay window is full, it still keeps the address of the current send.
- An IP reputation finding supplies evidence only with a local sighting: a record whose log parser read the address, dated by the server within the last 24 hours. An HTTP or cPanel sighting never uses an address listed in `web_server.trusted_proxies` or `challenge.trusted_proxies`. Rescans keep the original intel source and expiry, including after a restart. Intel expires at the earlier of the provider deadline and six hours after the sighting. If a shorter deadline cannot support the original claim, the finding still alerts without supplying admission evidence. The normal freshness check still applies.
- The scheduled command-and-control connection scan supplies evidence for established IPv4 connections this server opened. See below.

Command-and-control connection details:

- CSM names each connection by its socket during the current boot, and reports both endpoints and the socket owner.
- The first-seen time survives a restart when the state save completed. Listener changes and overlapping scans do not refresh it.
- Socket inodes can be reused between scans. Such a report keeps the earlier time. Lost first-seen state can make a forecast conflict with retained evidence.
- A connection on a local port that also listens still alerts but supplies no evidence, because the socket table does not show which side connected.
- Without a socket identity the alert still shows but supplies no evidence.
- Connections still waiting for a reply, and those in the IPv6 socket table, are not reported.
- Blocking the address drops its replies. It does not stop data this server sends to it.

#### Clients behind a proxy

A single-address HTTP finding whose counts or bot-majority decision use forwarded addresses names a client behind a trusted proxy. That includes mixed direct and forwarded traffic. The firewall cannot reach such a client, so the finding is refused as unreachable.

How CSM reads the forwarded header:

- The client is the first untrusted address reached from the right of the header.
- An address in `web_server.trusted_proxies` or `challenge.trusted_proxies` is never read as the client. This is true even when CSM ignores the header that proxy sent, because the proxy address is this server's own or because CSM could not read this server's addresses.
- An address of this host is never trusted as a proxy.
- CSM refuses a header over 4 KiB, or a walk that must read more than 32 hops, the client included. Hops left of the client never count.
- Periodic scans keep a bounded tail of complete addresses. Padding to the left of a retained client does not hide its count. A missing or unreadable right end, or a tail that holds only trusted proxies, names no client and is not counted.

Known CDN and website-firewall edges are refused as `proxy_peer`:

- This applies to HTTP, cPanel, Stalwart mail and IP reputation findings, whether or not `cloudflare.enabled` is set.
- An edge is an address in the Cloudflare, QUIC.cloud and Sucuri ranges CSM ships. A replacement `http_proxy_ranges.yaml` does not change them.
- When the ASN database names it, a network in `thresholds.http_asn_crawl_reverse_proxy_asns` is an edge too.
- The refusal does not apply to SSH, FTP or other mail session peers.

#### When the web server rewrites the logged address

A web server can replace the client address in its log with one taken from a proxy header. CSM then cannot trust that log by itself. New HTTP findings are refused as `rewritten_log`, and access-log lines are not IP reputation sightings. cPanel access lines still are, even when the same address also appears in a rewritten web log.

CSM treats the log as rewritten when it finds any of these, or when it cannot read the configuration files completely:

| Web server | Setting |
|------------|---------|
| Apache | `RemoteIPHeader`; `RemoteIPProxyProtocol On`; a loaded or configured mod_cloudflare, including `DenyAllButCloudFlare`; mod_rpaf with `RPAF_Enable On` or `RPAFenable On` |
| nginx | `set_real_ip_from` |
| LiteSpeed | Use Client IP in Header, in its own configuration or, on cPanel, the Apache configuration it loads |
| Any | An access log format that writes request data into the first client token |

A mod_rpaf that is disabled or only loaded does not count as a rewrite.

These access logs carry no original-peer field CSM reads. The separate [web peer log](detection-realtime.md#web-peer-log-and-forged-client-addresses) supplies the connecting peer, and with it CSM can verify each address.

#### Verifying an address with the web peer log

Where the web server rewrites client addresses, CSM checks each one against the web peer log:

| What the peer log shows | Response |
|-------------------------|----------|
| The address connected for itself | Blocked, as on a host without a proxy |
| A client behind a trusted proxy or a known CDN edge | Challenged only |
| An address that a different connecting peer supplied | Refused as `forged_client` |

Timing rules:

- Verification uses the request time in the access or ModSecurity log, including delayed reads and scheduled scans. A request without a valid log time stays unverified.
- CSM checks for forged or proxied visits back through the entire second one hour before the request. The peer log records whole seconds even when the finding has a more precise time.
- The peer log must show a direct connection from the address in the request's second or within the forward-skew window after it. Direct visits at other times do not count.
- Before an address counts as connected for itself, CSM reads the peer log again about two seconds after it read the finding. A peer line the web server flushed after its access line still decides.
- Reputation sightings use the same check. Findings read together share one wait. A finding without a valid read time stays unverified. A refusal that is already final does not wait.
- Once CSM has trusted a peer-log reader, losing that trust keeps unverified addresses refused until the daemon restarts. It does not bring back blocking on the older path.

nginx needs no peer log when all of these hold. Its web findings are then blocked as on a direct host.

- `real_ip_header` is set at `http` scope, and every server and location uses that same header.
- For `CF-Connecting-IP`, every `set_real_ip_from` lies in Cloudflare's ranges. Other edges and proxies may pass on a client's own `CF-Connecting-IP`, so that header counts only from Cloudflare.
- For `proxy_protocol`, every source lies in `web_server.trusted_proxies`. Code that customers run on a shared edge can open connections from the edge's own addresses and write any PROXY header.
- No source can reach a loopback, unspecified or host address, including through IPv4-mapped IPv6.
- The whole configuration tree is readable, all includes included, and no used log format has request data in the client field.

nginx stays unverified with unresolved hostnames or variables, the default `X-Real-IP` header, or conflicting per-server or per-location headers. For each verification admission uses the current `web_server.trusted_proxies` and reads the host addresses afresh; a failed address lookup refuses verification. Without a loaded CSM configuration, only Cloudflare's header and ranges can qualify.

#### When CSM reads the web server configuration

CSM reads the configuration when admission starts, at the start of every reload attempt and Web UI settings save, and every 10 minutes. A settings save refreshes this state before applying its changes, including a save that fails or needs a restart.

`web_server.config_dir` selects the Apache or nginx root, including the Apache tree that cPanel LiteSpeed uses. LiteSpeed XML stays at its standard location. The main file is:

| Platform | Main file |
|----------|-----------|
| Debian Apache | `apache2.conf` |
| RHEL or cPanel Apache | `conf/httpd.conf`. A cPanel root ending in `conf` already names that directory. |
| nginx | `nginx.conf` |

If the selected Apache main file is absent, the state is unknown, even if a default tree exists elsewhere.

CSM treats malformed nginx blocks and unreadable includes as incomplete configuration. It still checks readable sibling blocks for client address rewrites.

An empty quoted key in an nginx `map` needs exactly one result, which may also be empty. CSM accepts an empty quoted MIME type in `types`. These rules also apply to entries in included files.

Limits of this check:

- Files on disk can differ from what the web server loaded until it reloads.
- A setting in any virtual host applies to the whole host.
- Responses already queued are not checked again.

#### Log format rules

CSM reads every log format in use, to see whether request data can end up where it reads the client address. When it cannot prove a format safe, the state is unknown and the log is treated as rewritten. A valid format that no `CustomLog`, `GlobalLog`, `TransferLog` or nginx `access_log` uses does not count.

All web servers:

- Leading whitespace and extra spaces after cPanel's `splitlogs` virtual-host field cannot hide the client token.
- A leading quote, brace or other non-address character guards normally escaped output. Brackets do not guard a request value, because scheduled scans accept bracketed IPv6 peers, with or without ports.

Apache:

- Format nicknames ignore case, including the `TransferLog` default.
- A definition in another virtual host or an unrelated conditional section cannot hide a log's inline or common-format fallback.
- With `HostnameLookups On` in any scope, `%h` counts as a request value, because it then logs the client's unverified reverse DNS name.
- The built-in `CLF` nickname is also checked after piped logging removes its leading field.
- An `ErrorLogFormat` that writes a request value before an unconditional message, in any output record, counts too. A message that shares its field with another placeholder does not protect later request values, because that field may disappear.
- A nonempty `expr=` condition does not change how its format is read.
- A `${...}` variable that starts a log target leaves the state unknown, except Debian's `${APACHE_LOG_DIR}/`. The exception does not apply when `Define` or `UnDefine` can change the variable, including inside a macro.
- Section suffixes are ignored only where Apache accepts them. A rewrite directive found beside a parsing gap still counts as active.

Apache state is unknown with:

- unresolved configuration variables in log formats, format names or server names, or ones that could make or hide a piped log target
- unsupported format handlers, or blank server names
- custom time formats that can write a line break
- unproven time formats, or process, port and duration arguments, in or before the field CSM reads
- empty logging conditions, including whitespace-only expressions
- malformed legacy-module arguments
- malformed closing tags, or comments on closing tags, for read-time conditions such as `IfModule`
- Cloudflare trusted-proxy hostnames or variables, when CSM cannot establish another active rewrite. Only Apache can resolve those values.

Apache mod_macro, inside a `<Macro>`:

- A parameter in a log format, format name, piped log target, module name or directive name leaves the state unknown. That includes a parameter that spells `ServerName`.
- A parameter later in a log file path, or in a server name, is harmless.
- A macro parameter that starts a log target leaves the state unknown.
- Quoted macro names and parameters keep their boundaries.

LiteSpeed:

- Formats with unsupported escapes, modifiers, handlers or ambiguous brace arguments are unknown, in both native XML and cPanel Apache configuration.

nginx:

- HTTP and stream format namespaces are checked separately. Stream byte counts, session duration and transport protocol remain server values in the stream namespace.
- A log selects the first earlier declaration of a format with the same name, ignoring ASCII case. Later case variants do not count as used formats.
- Unresolved names and malformed log declarations leave the state unknown.
- Entries inside maps are values, including entries read from included files.
- With `escape=none`, any request variable can start another log record, even after the normal client field or a quote.
- Binary address variables have unknown output framing.
- Empty server-name, hostname and port fields cannot hide a following request value.
- User-defined variables do not inherit trust from a name that looks built in.
- Original-peer variable names and stream server names stay unproven, because their availability depends on the installed modules and version, and captures or scripts can supply request values under those names. CSM applies this caution even when the variables come from nginx itself.

### Dry-run forecasts

A forecast answers one question: would this block have fitted? It never becomes a block. A restart, or going back into dry run, starts a new session and restores nothing from the stored examples.

What the example count means:

- CSM stores a bounded number of examples of successful capacity predictions, not every attempted block.
- The count includes older examples until they are pruned or purged.
- It is not a count of unique addresses, and not the number of blocks that would still be active.
- Lost examples and incomplete comparisons appear in status.

How the forecast models capacity:

- It fills the temporary block set as live admission will. Of the slots that operator, unknown and subnet blocks leave, a fifth is kept for direct or corroborated attacks. A set without a size limit is modeled as 10000 entries.
- In forecasts and previews, each new automatic lifetime, challenges included, is capped at `auto_response.block_expiry`. Longer requests are cut and shorter ones stay short.
- A live retry keeps its first expiry unless customer standing shortens it. Blocking on the older path keeps its own lifetimes.
- A mail spray or ASN crawl range needs two free slots in one partition and one unit of the hourly ceiling. Without those slots its prediction is `set_full`. Only address blocks can replace each other, ask the panel or appear in stored examples.
- An enclosing forecast range that lasts long enough covers a narrower request without another charge. An ASN crawl range can be a /16. The ledger's own address blocks inside a forecast range keep their slots, so a forecast beside a wide crawl range can predict `set_full` where live work would find room.

When the modeled set is full:

- A forecast block may take the place of a lower-priority one, as live admission would. That is an earlier forecast block of a lower class or severity, or an automatic block from the older path that recorded its origin.
- A new attack may rotate out an earlier forecast block of the same class and severity once that block has held its slot for 30 minutes, as long as it stays within the part of the set its kind of block may use.
- An address whose forecast block was replaced or rotated out cannot rotate again before that block's expiry.
- If an address returns after the forecast replaced its earlier block, its new forecast block lasts only until the earlier block would have ended. A return with too little time left for a firewall block is refused, with no forecast charge and no stored example.

### Quarantine and restore durability

These guarantees depend on the filesystem and storage device honoring sync requests.

Quarantine:

- For a regular file, quarantine and pre-clean backup write and sync the private content copy, the metadata and the directory entries before the original is removed or changed.
- Quarantine checks the saved restore record before removing the original file.
- Directory quarantine syncs the tree and metadata before a rename.
- The packaged service sees account and quarantine directories as separate mounts, so no rename can connect them. CSM then copies the directory, moves the original into a private directory next to it, copies what changed meanwhile, and syncs the copy. Only then does it delete the original.
- A storage failure never counts as a successful remediation.
- New quarantine and pre-clean records store the original modification time, owner, group, permissions and size.

Restore:

- Restore applies the saved attributes to the opened destination before syncing it. Linux keeps modification times at the precision the destination filesystem supports.
- Restore can verify the destination even after the saved permissions remove all read access. The restored file keeps those permissions, including a mode that grants no access to anyone.
- Restore syncs the replacement and its directory before deleting the quarantine evidence.

When a restore is rolled back:

- CSM moves displaced entries into a private directory.
- If another writer changes the destination, CSM keeps the live replacement and names any retained recovery directory in the error. Check that directory beneath the original destination or quarantine location before retrying.
- If another writer moves a restored directory, CSM cannot recover it from its old name and will not put a different entry into quarantine in its place.
