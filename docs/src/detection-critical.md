# Critical Checks

Critical checks run every 10 minutes. On a busy shared host a run typically takes a few seconds of wall-clock time. The periodic scanner finishes its current run before it starts another.

The tables below name the scheduled checks and some of the findings they emit, grouped by area. `disabled_checks` accepts both, except `java_spawned_shell`, `detached_web_process_respawn`, `kernel_mitigation` and `unexplained_root`, which no scheduled check produces. Suppression rules need the finding name shown on the alert, which can differ: `fake_kernel_threads` emits `fake_kernel_thread`. Most are standalone scheduled checks. A few are produced by a parent scheduled check and are not scheduled on their own:

- The `http_*` traffic findings come from the access-log brute-force scan.
- `bad_asn_outbound` comes from the periodic connection scan.

Checks that need cPanel are skipped on plain Linux hosts. See [Platform Support](#platform-support).

### Checks that cannot finish

No scheduled check takes a failed read for a clean host. When a file, listing or command it needs fails or times out:

- Its earlier findings stay active until a run can look again.
- What the run did find is still reported.

A log, file or program that the host does not have is not a failure.

If a scan stops during shutdown, CSM saves pending changes to watched files for delivery on restart. The next poll skips changes already reported at the same or higher severity.

The memory check updates swap usage and out-of-memory alerts independently. If the kernel log is unreadable, a normal swap reading still clears a high swap alert.

If the mail queue cannot be read, CSM keeps the last buildup alert and shows only the latest read error.

`csm doctor` names each check that three or more scans in a row could not complete. See [scheduled checks complete](cli.md#scheduled-checks-complete).

## Process & System

| Check | Description |
|-------|-------------|
| `fake_kernel_threads` | Non-root processes masquerading as kernel threads (rootkit indicator). A title in brackets that reads like a kernel thread name, such as `[kworker/0:1]`, is Critical. Any other title in brackets, such as the status text of a Celery worker, is High and never stops the process. |
| `suspicious_processes` | A shell that takes its commands from a network connection is Critical, and so is a program named like GSocket (`gsocket`, `gs-netcat`, `gs-sftp`, `defunct`). A command line that only looks like a reverse shell or GSocket is High, and so is a program running from `/tmp/`, `/dev/shm/` or `/.config/`. For a suspicious path in a separate mount namespace, inspect `/proc/PID/exe` while the process runs. This link also works for a deleted executable. |
| `detached_web_process` | A non-root process that a web request started and that outlived the request. A shell is Critical; anything else is a Warning. See [Processes left running by a web request](#processes-left-running-by-a-web-request). |
| `detached_web_process_respawn` | A shell from `detached_web_process` came back after CSM stopped it. See [Shells that come back](#shells-that-come-back). |
| `docroot_binary_exec` | A non-root program running from a document root. See [Programs running from a document root](#programs-running-from-a-document-root). |
| `java_spawned_shell` | A Java process started a shell, downloader or network tool. A shell is a Warning; a downloader, network tool, reverse shell or exploit payload is High. See [Shells started by Java](#shells-started-by-java). |
| `php_processes` | `lsphp` processes that run a script from a system temporary directory, a WordPress uploads directory, or a `tmp` or `.config` directory. Critical, or High for a site's own `tmp` or `.config` directory. See [PHP scripts in unusual directories](#php-scripts-in-unusual-directories). |
| `shadow_changes` | /etc/shadow modification outside maintenance windows |
| `uid0_accounts` | Accounts other than `root` with user ID 0 |
| `kernel_modules` | Kernel module loading (post-baseline). High, with two Warning cases. See [Kernel module severity](#kernel-module-severity). |
| `af_alg_socket_use` | AF_ALG socket use that may indicate Copy Fail exploit activity |
| `kernel_mitigation` | A kernel CVE mitigation from the [catalog](cve-mitigations.md#kernel-mitigation-catalog) refused or reported an exploit precondition |
| `unexplained_root` | A process holds root that no legitimate route granted, or the kernel tried to start a helper from a user-controlled file. See [Unexplained root](cve-mitigations.md#unexplained-root). |
| `af_alg_enforcement` | AF_ALG hardening policy drift and correction status |

### Processes left running by a web request

`detached_web_process` reports a non-root process that meets all of these conditions:

- It has been running for at least five minutes.
- It holds a PHP handler listener (LiteSpeed LSAPI or PHP-FPM).
- It has no PHP or web server runtime in its ancestry.

Together these mean that a web request started the process and it outlived the request.

| Process | Severity | Response |
|---------|----------|----------|
| A shell | Critical. This is the loop shape a webshell leaves behind. | With `kill_processes` on and dry run off, CSM stops it together with its shell parents of the same account. |
| Anything else, such as a site's PHP worker or an image job | Warning for review | Never stopped on this evidence. |

CSM stops the shell under the rules for loops that write back a removed file; see [Auto-Response](auto-response.md). It does not stop the shell when a terminal or an SSH, cron or cPanel session is in its ancestry.

BusyBox is treated as a shell only when running a shell applet. Processes with incomplete ancestry, and listeners in other network namespaces, are not classified.

If the kernel cannot print an executable path because it is too long, CSM still reports the process but leaves the chain running.

### Shells that come back

`detached_web_process_respawn` means a shell from `detached_web_process` came back after CSM stopped it. CSM raises it on the second stop of a shell within 24 hours for the same account, or for the same user outside an account.

- The finding is raised once per account per day. It carries the latest PHP handler socket, which names the site starting the shell.
- For a hosting account CSM also queues a malware scan of the account. That scan quarantines only as automatic quarantine would.
- Stopping never backs off. Every shell that comes back is stopped again.

### Programs running from a document root

`docroot_binary_exec` reports a non-root program running from a document root. The live exec monitor judges each start. This check judges programs still running.

| Case | Result |
|------|--------|
| The program matches a YARA rule, whoever started it | Critical, or the rule's severity |
| A PHP interpreter started it and no rule matched | Warning |
| CGI programs run by the web server, build tools such as esbuild and other launchers | Quiet unless a rule matches |

Scripts are not programs here, because their interpreter lives outside the document root.

Starts that arrive faster than the live monitor can inspect them are counted in the `bpf.execution.docroot` queue health row. [How program verdicts are cached](#how-program-verdicts-are-cached) has the remaining rules.

### PHP scripts in unusual directories

`php_processes` finds the script each `lsphp` process runs, follows links from the worker's filesystem root, and reports `php_suspicious_execution` by where the script is. A script behind more links or directories than any real site needs is reported as High.

| Script location | Severity | Stopped with **Kill processes** on |
|-----------------|----------|------------------------------------|
| `/tmp`, `/var/tmp` or `/dev/shm`, also through a link in a site | Critical | Yes |
| A WordPress uploads directory | Critical | Yes |
| A `tmp`, `dev/shm` or `.config` directory outside every site, such as `~/.config` | Critical | Yes |
| A `tmp`, `dev/shm` or `.config` directory inside a site, or reached through a link in a site | High | No |
| A `tmp`, `dev/shm` or `.config` directory while CSM cannot list all sites | High | No |
| Unknown, but what is known points to one of these places | High | No |

CSM can list all sites on cPanel, and on a host without a panel when it can read the whole web server configuration. It cannot on Plesk, DirectAdmin and native LiteSpeed, whatever `account_roots` names. A document root that an account links to its home, to another account or to a private directory does not make that place a site.

LiteSpeed shows only the end of a long script path. CSM completes it from the working directory of the process, from the sites of the account, or from files of the account in the system temporary directories. If no file fits, or a temporary directory and a site can both hold it, the location stays unknown. If CSM cannot read a whole temporary directory because the account itself filled a large part of it, it reports that directory as High, even when a site of the account can hold the script. If other accounts are the reason, or a directory was removed during the search, CSM only marks the check as incomplete.

CSM recognizes the script after the `lsphp` options `-q`, `-s`, `-l` and `-c`. The argument after `-c` names the settings file. In listener mode (`-b`), CSM checks the worker title and ignores command line arguments after the socket address. If command line options leave the script name uncertain, CSM reports a visible suspicious directory as High and leaves the worker running.

A process can show a worker title and name another script on its command line. CSM reports the one with the higher severity. The name on the command line can also be the rest of an older title. If that file does not exist or belongs to another user, and a site of the account has a script whose path ends the same way, CSM reports the name as High and does not stop the process for it.

[Process termination](auto-response.md#process-termination) lists the programs that are never stopped, such as the `lsphp` of cPanel EasyApache.

### Shells started by Java

`java_spawned_shell` reports a Java process that starts a shell, a downloader or a network tool. Remote code execution in a Java application, such as Log4Shell, usually starts this way: the injected code runs a shell or fetches a second stage.

| What the Java process started | Severity |
|-------------------------------|----------|
| A shell | Warning |
| A shell whose command runs a downloader or network tool | High |
| A reverse shell or exploit payload: a shell that takes its commands from the Java process, code piped into a shell, a disguised command, or a network redirect such as `/dev/tcp` | High |
| `curl`, `wget`, `nc`, `ncat`, `netcat`, `socat`, `telnet` or `tftp`, including the BusyBox versions | High |

How CSM decides:

- A Java process is one whose program is named `java`.
- Only programs the Java process starts itself count. Recent Java versions start each program through a helper, `jspawnhelper`, that turns into the program, so the Java parent stays visible. A wrapper that starts the program as its own child, such as `timeout`, hides it.
- The live exec monitor judges each start. In legacy mode CSM checks the running processes at each poll, so a short command can finish unseen. With the exec monitor off, the check does not run.
- Root Java services are covered. The live monitor can identify their children after the parent exits, even if it missed the parent's start. The finding shows `java` when the launch path is unavailable. A root child has no hosting account.

Build servers such as Jenkins, Gradle and Maven daemons, and some applications start shells as part of their work. A plain shell is a Warning, including a shell that runs a local script through redirected input.

- Each account reports a plain shell once a day. On an account whose application starts shells, a later plain shell the same day is part of that report. Downloads, network tools and exploit payloads are reported on their own.
- Java findings do not appear on the Active tab of the Findings page. They appear on its History tab and in Incidents. The process owner determines the hosting account. A system service without a hosting account stays unattributed.
- To quiet a build account, dismiss its shell finding through the API: `POST /api/v1/dismiss` with the key `dedup:java_spawned_shell:uid:<uid>:shell`. See [Dismissals](api.md#dismissals). The dismissal holds while the account keeps starting shells and lapses after a day without one. It never hides a High finding.
- A suppression rule for `java_spawned_shell` on the Rules page silences the check on the whole host, High findings included. Path patterns do not apply because command arguments can name any path.
- CSM never stops a process because of this check. A shell controlled over the network is also a `suspicious_process` finding, which [automatic termination](auto-response.md#reverse-shells) can stop.

A Java process that also connects out to an LDAP or RMI port shows up as `user_outbound_connection`. Together the two findings point at a JNDI injection such as Log4Shell.

The `bpf.execution.java_child` queue health row counts starts lost before inspection. The finding ingest queue counts findings lost after inspection.

### Kernel module severity

`kernel_modules` findings are High, with two exceptions:

- `af_alg` and `algif_hash`, which upgrades load on demand, are a Warning when a package was installed or updated since the previous scan.
- A firewall dependency is a Warning only if it appeared during the operation that needed it, including a verified rollback. CSM checks that the same module is still loaded on the same boot.

Other new modules stay High, including `algif_aead` (Copy Fail). A firewall Warning does not silence a later load outside the firewall operation.

## SSH & Access

| Check | Description |
|-------|-------------|
| `ssh_keys` | Changes to `/root/.ssh/authorized_keys` (Critical) and to each account's `.ssh/authorized_keys` (High) |
| `sshd_config` | SSH hardening (PermitRootLogin, PasswordAuthentication, etc.) |
| `ssh_logins` | SSH access anomalies with geolocation. Logins from the host itself are not reported. |
| `api_tokens` | cPanel/WHM API token usage |
| `whm_access` | WHM/root login patterns, multi-IP access |
| `cpanel_logins` | cPanel login anomalies, multi-IP correlation |
| `cpanel_filemanager` | File Manager usage for unauthorized access |

If CSM cannot read the SSH server configuration, it keeps the last readable version for comparison. An overlong line or deeply nested Include leaves the hardening audit incomplete. CSM still reports changes to the files it read.

## Network

| Check | Description |
|-------|-------------|
| `outbound_connections` | Established IPv4 and IPv6 connections of any user to an address in `c2_blocklist`, or using a port in `backdoor_ports` locally or remotely. See [Backdoor ports](#backdoor-ports). |
| `user_outbound` | Per-user outbound connections (non-standard ports). See [Exempt system accounts](#exempt-system-accounts), [Load balancers](#load-balancers) and [Container networks](#container-networks). |
| `bad_asn_outbound` | Outbound connection whose destination resolves (via GeoLite2-ASN) to a bad or unexpected autonomous system. Off by default. See [Bad ASN egress](#bad-asn-egress). |
| `dns_connections` | IPv4 and IPv6 connections to DNS servers the host is not configured to use. A connection of a name server such as BIND, Unbound or PowerDNS is exempt when its own program runs under its own system account and no other program there shares the connection. |
| `firewall` | Firewall status and rule integrity |

### Backdoor ports

`outbound_connections` raises `backdoor_port` for a connection on a listed local port and `backdoor_port_outbound` for one to a listed remote port. Two ordinary cases raise nothing:

- a client connection to a well-known service whose own port the kernel picked from its ephemeral range
- a client connected to a listening service of root or a system account from a listed source port

### Exempt system accounts

`user_outbound` exempts two kinds of system account, each on one port only:

- The system account for Knot DNS, on TCP 853.
- The system accounts for chrony or ntpsec, on TCP 4460 (NTS key exchange).

Hosting accounts with those names are still reported.

### Load balancers

`user_outbound` leaves out connections that HAProxy or Nginx makes to the backends in its own running configuration. This applies to the packaged `haproxy.service` and `nginx.service`, and only to the system account the proxy runs as. The same connection from another account is reported, and so is a connection by the proxy to any other address or port.

- **HAProxy:** the address on a `server` or `server-template` line, and the address its health check uses when `port` or `addr` is set, also through `default-server`. The port must be fixed.
- **Nginx:** each `server` in an `upstream` block and each address in `proxy_pass`, in `http` and `stream` blocks. Includes are followed. The address and port must be written out, not taken from a variable.

A backend can be an IP address or a hostname. CSM asks the host resolver about up to 128 names per proxy with a shared one-second deadline. A proxy keeps the address it looked up when it started, so CSM keeps up to 256 addresses per name for an hour after DNS last returned them, while the same workers and destinations remain configured. A name that never resolved exempts nothing.

At each refresh, CSM checks that only root controls the configuration files, links and directories, including directories with no matching files. CSM reads `nginx.conf` in the detected Nginx directory or in [`web_server.config_dir`](configuration.md). If CSM cannot verify the running configuration or an Nginx configuration exceeds the read limits, the usual checks apply.

The live BPF tracker verifies proxy destinations in the background. If all verification slots are busy, it reports the connection immediately. On shutdown it finishes processing queued events and pending checks. An edit takes effect after the service reloads and CSM refreshes its cache.

### Container networks

`user_outbound` leaves out connections to local containers. This covers containers talking over a Docker network and a proxy on the host reaching its containers.

CSM uses the host route to a private address. It must lead directly to a bridge with at least one port. Every port must be a virtual Ethernet pair leading into another network namespace. An incomplete list of links, a physical port or a tunnel port leaves the usual checks in place.

This assumes the peer namespaces terminate the traffic. CSM cannot see an uplink attached to a second bridge inside a peer namespace.

### Bad ASN egress

`bad_asn_outbound` is off by default. Configure it under `detection.bad_asn_outbound` with one or both of these lists:

- `blocked_asns` lists systems that are always bad.
- `allowed_asns` turns on allowlist mode: anything outside the list is bad.

The periodic connection scan classifies connections for every process, including root. The live BPF tracker also flags non-root connections in real time.

This finding is the third leg of the `host_takeover` incident chain.

## Brute Force & Auth

| Check | Description |
|-------|-------------|
| `wp_bruteforce` | WordPress login brute force (wp-login.php, xmlrpc.php) |
| `http_scanner_profile` | Source IPs whose traffic is mostly probe-error responses across many distinct paths in one scheduled scan window |
| `http_claimed_bot_unverified` | High-volume claimed crawler traffic while reverse-DNS verification is still pending; challenge-routed when the challenge subsystem is enabled |
| `http_ua_spoof` | IP hitting the per-IP spoof threshold with a search-engine bot UA that fails reverse-DNS verification, or with scripting/headless/empty UAs when those opt-in flags are enabled |
| `http_distributed_flood` | Many already-abusive HTTP source IPs hitting the same vhost in one scheduled scan window |
| `wp_comment_flood` | One source IP repeatedly posting WordPress comments or product reviews on one or more sites |
| `http_asn_crawl` | A single ASN distributing expensive, uncacheable requests across many addresses while one account's PHP worker pool is saturated. See [ASN crawl](#asn-crawl). |
| `webshell_caller` | A client that requested a PHP file CSM flagged as a webshell. cPanel hosts only. Alert only: no automatic response. See [Webshell callers](#webshell-callers). |
| `webshell_path_public` | A flagged PHP file requested by many distinct clients across all domains serving it. See [Webshell callers](#webshell-callers). |
| `ftp_logins` | FTP access patterns and failed auth |
| `webmail_logins` | Ten or more refused webmail logins from one address within an hour. Successful logins do not count. |
| `api_auth_failures` | Ten or more cPanel API authentication failures from one address within an hour |

### ASN crawl

For `http_asn_crawl`, request classification is a heuristic, not proof of backend cost. Reverse-proxy ASNs and operator allowlists are excluded. Critical findings can carry the specific source CIDRs eligible for temporary blocking.

### Webshell callers

`webshell_caller` reports a client that requested a PHP file CSM flagged as a webshell. There is one finding per client and account. It carries request and POST counts, the files and a sample request.

A request alone does not prove the client operated the shell. A compromised page can direct visitors there. The finding is alert only, with no automatic response, and it runs on cPanel hosts only.

- Requests keep counting after CSM removes the file.
- Attribution counts probes, including 404 responses, and does not prove that PHP ran.
- A file detected only in real time counts once a scheduled scan reports it.
- CSM reads the recent tail of each site log, so a single request on a busy site can be missed.
- When a client accesses the same file through several domains, its account finding does not name a single domain.

These are excluded from caller attribution:

- Known site entry points.
- Files the installed WordPress or plugin release ships.
- A document root's own index.

These exclusions affect caller attribution only. File scanning is unchanged.

`webshell_path_public` is the summary for a flagged file that many distinct clients requested, across all domains serving it. Its clients are not reported one by one as `webshell_caller`. Infrastructure addresses and verified bots count toward this summary but never receive individual caller findings.

[How webshell requests are matched to files](#how-webshell-requests-are-matched-to-files) has the path rules.

## Email

| Check | Description |
|-------|-------------|
| `mail_queue` | Mail queue buildup (spam outbreak indicator). See [How CSM runs Exim queue commands](#how-csm-runs-exim-queue-commands). |
| `mail_queue_unavailable` | The queue depth could not be read, so buildup detection is inactive. Reported instead of assuming the queue is empty. |
| `mail_per_account` | Per-account email volume spikes |

## Data & Integrity

| Check | Description |
|-------|-------------|
| `crontabs` | Suspicious cron jobs and scheduled commands |
| `shell_startup` | Backdoor loaders in account shell startup files |
| `mysql_users` | MySQL user accounts and privileges |
| `database_dumps` | Database exfiltration attempts |
| `exfiltration_paste` | Connections to pastebin/code-sharing sites |

`crontabs` raises `suspicious_crontab` (Critical) for known persistence markers, reverse shells, and commands that pipe a download or decoded base64 into a shell. It looks for the same text inside base64 values. Downloading a file, passing it to a named script or starting a shell only on failure (`||`) does not count as a pipe into a shell.

`shell_startup` reads each account's bash and zsh startup files, such as `.bashrc`, `.profile` and `.zshrc`. It raises `shell_startup_backdoor` (Critical) for two things: the marker comment a known persistence installer leaves, and a line that decodes an embedded base64 command into a shell. The finding shows the decoded command for standalone loaders and asks for inspection when shell syntax or NUL bytes make the match uncertain. A startup file that is a symlink is not read. See [Shell startup files and crontabs](auto-response.md#shell-startup-files-and-crontabs) for the automatic response.

The MySQL audit exempts `mysql@localhost` only when MariaDB confirms its stock socket authentication setup with password authentication disabled. These remain reportable:

- Modified authentication.
- Other host literals.
- Accounts whose setup cannot be verified.

If the lookup fails, CSM keeps the last verified list. It still reports new superusers, including a local MySQL account missing from the last successful scan.

## Threat Intelligence

| Check | Description |
|-------|-------------|
| `ip_reputation` | IPs against external threat databases and optional rspamd history. See [IP reputation sightings](#ip-reputation-sightings). |
| `modsec_audit` | ModSecurity audit log parsing |

### IP reputation sightings

The severity of an `ip_reputation` finding depends on where the address was seen:

| Sighting | Severity |
|----------|----------|
| Passive HTTP or cPanel sighting | High |
| SSH or mail-auth activity | Critical |

Only a log record from the past 24 hours is a sighting, and an address seen only in older records raises no finding. A record CSM cannot date, or one dated after the scan, can still raise an alert but carries no dated evidence. A trusted proxy's own requests count as undated.

CSM also weighs which log named the address:

- A sighting in a log the service wrote outranks one in a log file any local user can write.
- An address named only by such a user-writable file never causes a block and gets no AbuseIPDB lookup.
- Where syslog goes through journald, SSH sightings come only from journal entries sshd sent as root, and the auth log file is not read. A login in the past 24 hours can then trigger a block of a threat-listed address.
- A rewritten HTTP sighting cannot use a syslog record as proof that the address connected.

### The local threat score

The local threat score ranks addresses on the threat page and feeds the unified verdict. No scheduled check turns it into findings or blocks. The checks that provide attack evidence apply their own response policies.

These rules decide what builds the score:

- The attack database counts a finding only against the source address the finding carries as a structured field.
- Addresses that appear only in message text, such as a connection's destination, a process name or a file path, never build a score.
- Each ModSecurity escalation counts once, even in dry run. Individual denies and scan summaries add no points.
- Replaying the same escalation after a restart adds no points. CSM ignores expired evidence and checks [rewritten client addresses](detection-realtime.md#web-peer-log-and-forged-client-addresses) before scoring.
- A settings reload cannot cancel a required address check. If CSM blocks the address before verification finishes, the verified record still shows the block.
- Only the hosting account that owns the requested site counts as a target of a ModSecurity escalation. Request text cannot supply an account name.
- Raw mail and SMTP login failures are not counted. The mail and SMTP brute-force detectors decide those blocks.
- The score retains evidence attributed to the server itself.

The mail and SMTP brute-force detectors account for successful logins and mail authentication backend outages. A mistyped password or a backend outage therefore never raises an address's local threat score.

Records attributed to the server itself can represent forwarded attacks or a compromised local process. Firewall protection against blocking the server does not establish that traffic is safe.

[Threat score changes on upgrade](#threat-score-changes-on-upgrade) covers scores and findings stored by older versions.

## Performance

| Check | Description |
|-------|-------------|
| `perf_load` | CPU load average thresholds |
| `perf_php_processes` | PHP process count and memory |
| `perf_memory` | Swap usage and OOM killer activity |

## Health

| Check | Description |
|-------|-------------|
| `health` | Missing commands CSM needs, CSM auditd rules not loaded, BPF egress enforcement without its BPF tracker, state directory not writable |

## Platform Support

Checks run on every supported platform unless noted below. The daemon auto-detects OS and panel at startup and silently skips cPanel-specific checks on plain Linux hosts (no "not found" spam).

### cPanel-only checks

These are skipped on plain Ubuntu/AlmaLinux:

| Checks | What they read |
|--------|----------------|
| `api_tokens`, `whm_access`, `cpanel_logins`, `cpanel_filemanager` | WHM API and cPanel session logs |
| `webshell_caller`, `webshell_path_public` | Per-domain access logs and cPanel's map of domains to document roots |
| `webmail_logins`, `api_auth_failures` | `/usr/local/cpanel/logs/access_log` |
| `mail_per_account` | `/var/log/exim_mainlog` |

The checks of the cPanel access log skip direct requests from the host itself, on any loopback address, and from `infra_ips`. A request through a service subdomain still counts, but its logged address cannot identify the peer. WHM and File Manager actions that the server refused are not reported. Webmail and API alerts describe the latest group of failures that reached the threshold within an hour.

Web access logs can show a loopback address supplied by a proxy or a request header. When CSM cannot confirm a direct connection, it still reports login, XML-RPC, user enumeration, comment and URL scanning attacks and known attack tools, without naming that address as a block target. It does not report request volume or other user agents, because the server's own crawlers and cron jobs look the same.

The `wp_bruteforce` domlog pass ranks recent logs first and honors `thresholds.domlog_max_files`, `thresholds.domlog_tail_lines`, and `thresholds.domlog_max_age_min`. On cPanel it reads each site's plain-HTTP log as well as its HTTPS log, so an active site can use two of the `domlog_max_files` slots. These come from the server's own `/usr/local/apache/domlogs`, not from the account's home.

A log that a site account can write, by owner, group or world permission, is read after the server's own logs. Attacks in it raise one alert per site and kind, for at most ten sites of one log owner. The alert names the site and the log but no address, and never blocks anyone. An attack that crosses a limit only over several such logs, or over such logs and the server's own together, raises an alert that lists the sites and blocks nobody. Attacks on the sites of one log owner share one such alert, which describes the largest. There are at most ten alerts of one kind. When attacks are left out, the last alert gives their number and names every site the others do not. This includes request floods and clients of a flagged file. A crawl from one network names the network operator but no subnets, and its severity ignores the PHP worker load. Such a log cannot mark a flagged file as public.

Successful requests in a log an account can write do not hide a URL scan that other logs show. When the logs of most owners show an ordinary visitor, CSM reports no scan. It leaves one such owner out of that count, because it may have invented its visitor. The alert counts every request in the logs it names, so its error rate can be below the limit.

The default cPanel scan skips directories, special files, and numbered or compressed rotations. Multiple names for the same file use one slot. An explicitly configured limit still applies after upgrade.

### Coverage on plain Linux

These plain Linux equivalents still provide coverage:

- `mail_queue` runs on any host where Exim is installed and is skipped when there is no Exim queue.
- Access log brute-force detection (`wp_login_bruteforce`, `xmlrpc_abuse`) runs against the detected web server's access log, `/var/log/nginx/access.log` or `/var/log/httpd/access_log`. WordPress brute-force alerts still fire on non-cPanel hosts. The live log watcher reads that log. The scheduled `wp_bruteforce` check reads it too, together with per-site logs that match the default name patterns, such as `/var/log/nginx/*.access.log`, or `web_server.domlog_globs`. Load balancers are covered through [haproxy's log](detection-realtime.md#haproxy-log-source).
- `modsec_audit` runs on any host with ModSecurity installed.
- `ssh_logins`, SSH brute force, PAM listener, firewall, kernel modules, RPM/DEB integrity, and threat intelligence all run on every supported platform.

## Details

This section is reference material: exact rules and upgrade behavior.

### How program verdicts are cached

These rules apply to `docroot_binary_exec`:

- Program verdicts are cached by file identity and change time, scan-size limit, and detection version.
- Rule reloads and worker restarts invalidate cached verdicts.
- Oversized images and scripts receive only a header read.
- Exited processes are inspected only through canonical absolute paths without symlinks.
- Missing processes and files are quiet.

### How webshell requests are matched to files

Webshell caller attribution uses dated requests from the last 24 hours. It preserves the full request target before resolving dot segments and PHP path info.

- Above-root traversal is rejected.
- URL paths are decoded once, including encoded slashes, before resolving dot segments.
- Double-encoded slashes are not decoded again.
- For a directory request, a trailing decoded slash permits an `index.php` lookup.

This assumes decoded path separators. CSM does not infer server settings that preserve them, such as [Apache's NoDecode policy](https://httpd.apache.org/docs/2.4/mod/core.html#allowencodedslashes). It does not infer URL rewrites or custom directory indexes either.

### How CSM runs Exim queue commands

Exim aborts when it cannot write its own log, and the daemon's sandbox makes `/var/log` read-only. The `mail_queue` query therefore runs as a transient unit forked by PID 1. Hosts without systemd-run query exim directly.

All Exim queue reads and actions started by the daemon run as transient services outside its read-only filesystem sandbox. This includes queue composition, safe backscatter flushing, and PHP relay freeze or thaw actions.

- If `systemd-run` is unavailable, CSM runs them directly.
- A host without Exim skips the Exim-only queue check.
- If a queue listing is blank, CSM asks Exim for the message count. Only a count of zero confirms an empty queue. Otherwise the listing is unavailable and any pending removals stay unconfirmed.
- The target command is attempted at most once.
- Cancellation during the wrapper probe stops the command before execution.

### Threat score changes on upgrade

Scores that earlier releases built from message text are corrected automatically when the daemon starts. Blocks they already caused are not lifted. The correction has no setting; `auto_response.block_ips` controls new automatic blocks.

At the upgrade restart, CSM re-scores stored attack records. It removes retired scoring state on the next successful save, including for records whose score is unchanged.

- Existing counts and event history are retained.
- Existing blocks stay until expiry or operator removal.
- Rolling back before that save can restore the retired scoring state. An older daemon also resumes scoring new raw mail failures.

### The retired `local_threat_score` finding

No check produces `local_threat_score` findings. The database malware response reports the addresses of live WordPress sessions in its notice and does not block them, since the site owner's sessions are among them.

- Findings that older versions stored under that name clear after the next completed critical scan.
- A legacy `disabled_checks: [local_threat_score]` value is still accepted, but it does not disable `ip_reputation` or its health checks.
- Queued score findings and block retries under that name are discarded.
- Existing blocks stay until expiry or operator removal.
