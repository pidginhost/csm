# Capability matrix

This page lists every operation CSM performs that needs privilege beyond reading its own files, or that writes outside its own directories. For each operation it gives the privilege it needs and the setting that stops it.

Print the list on any host, before or after install:

```bash
csm privileges              # table
csm privileges --json       # machine-readable
```

The command prints a static inventory. It does not load CSM configuration or probe host privileges, so you can use it before you install the service. If the output cannot be written, the command exits with a nonzero status in the text, JSON and Markdown formats.

## How to read it

Each row of the matrix is one operation. The columns are explained below in the order they appear.

### Needs

The Needs column is what the operation requires from the kernel. `root` means uid 0 rather than one capability: the operation reads or writes files owned by many different accounts, or drives a panel tool that assumes root.

The daemon runs as a single root process. A split into a small privileged helper and a reduced-privilege main process is planned, and this inventory is its first stage.

Capability names describe the privileged kernel interfaces as well as the root filesystem access. For BPF the requirements follow the [kernel program-load checks](https://github.com/torvalds/linux/blob/v6.6/kernel/bpf/syscall.c):

- Tracing and LSM programs need `CAP_BPF` plus `CAP_PERFMON`.
- Cgroup socket programs need `CAP_BPF` plus `CAP_NET_ADMIN`.
- `CAP_SYS_ADMIN` is the broader fallback on older kernels.

### Trigger

The Trigger column is `automatic` when the daemon may start the operation on its own. It is `operator` when the operation runs only in response to a command or a button. To turn off an operator operation, do not run the command.

### Risk tier

The risk tier says what can go wrong if an operation acts on the wrong target.

| Tier | Effect on a wrong target |
| --- | --- |
| 0 | Changes nothing outside CSM's own directories. |
| 1 | Records a recommendation or a dry-run decision. |
| 2 | Makes a low-risk change such as a probe, challenge gate or mail hold. |
| 3 | Quarantines, blocks or denies a target. |
| 4 | Signals processes, reloads services, or rewrites content or configuration. |

The tier is the operation's maximum live effect. It is not the severity of the finding that triggered the operation. Because rows describe the maximum live effect, the preview-only tier 1 has no row of its own.

A tier does not promise automatic rollback. See [Risk tiers and recovery coverage](#risk-tiers-and-recovery-coverage) and the current contracts in the JSON inventory.

### Writes

The Writes column lists what the operation writes while it runs, including writes made by a tool it invokes.

- A value starting with `/` is a filesystem path.
- Everything else is a resource named `<kind>:<name>`.
- "nothing (read-only)" means the operation only reads.

Paths describe default locations. Configured account roots, state, rule, log, spool and policy paths replace those defaults and may require service drop-ins.

Writes to shared CSM state and to the audit log are grouped in the rows whose operation name starts with `state.`, instead of being repeated in every row that makes them. The column is not a list of every possible path written by an external panel tool.

### Turn it off

The "Turn it off" column gives the config key and YAML value that stops the named operation. Dotted keys describe nested YAML mappings; they are not literal top-level keys.

- Apply a change before you restart the daemon. Several controls are read only at startup.
- A row saying "not configurable" has no single config switch that stops all its callers.
- `disabled_checks` takes a list and only affects scheduled checks.
- Stopping new work does not undo installed rules, hooks, quarantines or blocks. Use the subsystem removal commands for that.
- Disabling the forward guard or antispam removes its existing Exim and rspamd configuration. That removal is itself a host write, so both rows name `mode: observe`.

### Action record

The "Action record" column says whether the operation writes to the [action log](action-log.md). "no" does not mean the operation is silent. It means the operation writes no record under its own ID. The Copy Fail kill is recorded as `respond.kill_process`, and manual clean, quarantine and kill requests as the matching `respond.` operation. The others appear in the daemon log.

### Without the privilege

The "Without the privilege" column says what you lose if you withhold the privilege, so you can treat each row as a decision.

## Relationship to the systemd sandbox

The daemon runs under `ProtectSystem=strict` with an explicit writable-path allow-list; see [service confinement](service-confinement.md). Tests compare that allow-list with this inventory:

- Every filesystem path the inventory says the daemon writes must fall under a writable path in the packaged unit.
- Every writable path in the unit must be written by an operation that runs inside the daemon.
- An empty inventory or an empty list of writable paths fails.
- Paths are compared on directory boundaries.
- An operation that runs outside the sandbox does not count as a reason for a writable path in the unit.

The unit parser rejects invalid paths and unsupported syntax, including continuations, specifiers and directory flags. It does not guess which locations are writable.

Tests cannot discover omitted operations, and they cannot prove the privilege and disable claims. Those require tracing the runtime code.

### Operations outside the sandbox

Operations marked "outside the systemd sandbox" run as standalone operator commands or as transient services forked by PID 1. When systemd cannot start a transient service, the helper runs directly, without systemd, only if that helper permits it. The archive parse worker does not: it has no fallback when systemd is unavailable.

An operation that writes both inside the daemon and outside the sandbox has a separate row for its in-daemon writes, such as the AF_ALG marker repair and the forward-guard lookup refresh. The service sandbox does not bound external tools.

Archive worker memory limits are also written inside the daemon sandbox. Their `cgroup:` resources are kernel controls, not ordinary writable directories in the unit's allow-list. They are writable because the packaged unit keeps `ProtectControlGroups=no`.

## Turning most of it off at once

`mode: observe` stops automatic remediation and integration deployment, and refuses configurations that enable those subsystems. It is not a guarantee of zero host writes. In observe mode CSM still does the following:

- It maintains CSM state.
- It loads temporary BPF capability probes in BPF builds.
- It invokes the KernelCare probe, which can update its own cache.
- On RHEL family hosts, the security update check uses a private temporary directory for dnf.
- It runs the archive worker startup cleanup.
- It launches archive and remote reply worker units on demand. These are transient systemd units; see the `detect.parse_worker_units` row in the matrix.

See [observe mode](observe-mode.md).

## The matrix

<!-- BEGIN GENERATED MATRIX -->
| Operation | Needs | Trigger | Risk tier | Writes | Turn it off | Action record | Without the privilege |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `state.control_socket`<br>create the private control socket used by operator commands | root | automatic | 0 | /var/run/csm | not configurable | no | CLI commands cannot reach the daemon |
| `state.mail_relay_policies`<br>load operator-supplied mailer classes and proxy ranges for the PHP-relay detector | none | automatic | 0 | nothing (read-only) | `email_protection.php_relay.enabled: false` | no | only policy files readable by the daemon uid can be loaded |
| `state.php_shield_events`<br>receive PHP Shield events over a socket and append their local archive | root | automatic | 0 | /var/log/csm-php-shield | `php_shield.enabled: false` | no | PHP runtime events are not collected |
| `state.php_shield_exempt`<br>write the list of accounts PHP Shield reports on instead of blocking | root | automatic | 0 | /opt/csm/shield | not configurable | no | changes to exempt accounts reach the Shield only when it is installed again |
| `state.scheduled_backup`<br>export the state store on the backup schedule and delete its own archives older than the retention | root | automatic | 0 | /var/lib/csm | `backup.enabled: false` | no | state backups need an operator-run csm store export |
| `state.sign_config`<br>rewrite CSM's own integrity hashes into csm.yaml after an approved change, through csm config-write in a transient unit that can write only the config's directory | root | operator | 0 | /etc/csm (outside the systemd sandbox) | do not run the command | no | the integrity hashes cannot be re-recorded, so the next restart refuses to start after any config edit |
| `state.update_advisories`<br>download and verify vulnerability advisories, and have a parse worker read them | root | automatic | 0 | /var/lib/csm/state/advisories | `advisories.enabled: false` | no | only the plugin list built into CSM and the operator's own advisory file are used |
| `state.update_forge`<br>download and verify YARA Forge rules independently of YAML updates | root | automatic | 0 | /opt/csm/rules | `signatures.yara_forge.enabled: false` | no | YARA Forge rules are not refreshed |
| `state.update_signatures`<br>download and signature-verify YAML malware rule updates | root | automatic | 0 | /opt/csm/rules | `signatures.update_url: ""` | no | detection freezes at the ruleset shipped with the installed package |
| `state.web_peer_log`<br>read the web peer log the web server writes and empty it past its size cap | root | automatic | 0 | /var/log/csm-web | not configurable | no | rewritten web client addresses stay unverified and the peer log grows without bound |
| `state.write_logs`<br>write the daemon log and the audit-log sinks that feed a SIEM | root | automatic | 0 | /var/log/csm | not configurable | no | no local record of findings or actions |
| `state.write_store`<br>write the bbolt state database, baselines, incidents and scan reports | root | automatic | 0 | /var/lib/csm, /opt/csm/state | not configurable | no | CSM cannot run: without state there is no baseline, no dedup and no incident history |
| `detect.account_databases`<br>read account MySQL credentials and scan databases for injected content and stored objects | root | automatic | 0 | nothing (read-only) | not configurable: db_object_scanning only stops stored-object scans; content and requested scans remain | no | no database detection: injected admin users, poisoned options and malicious triggers stay invisible |
| `detect.af_alg_sockets`<br>deny AF_ALG sockets through BPF LSM, or observe socket use through the audit-log fallback | CAP_BPF, CAP_PERFMON, root | automatic | 3 | kernel:AF_ALG socket denial | `detection.af_alg_backend: none` | no | the live monitor is gone; the periodic critical check still reports an exposed kernel |
| `detect.af_alg_writes`<br>report writes into AF_ALG sockets from nonzero host UIDs, or refuse them in block mode | CAP_BPF, CAP_PERFMON, root | automatic | 3 | kernel:AF_ALG write denial | `kernel_mitigations.enabled: false` | no | the catalog cannot report or refuse writes into AF_ALG sockets |
| `detect.audit_rules`<br>query loaded audit rules with auditctl to check detection coverage | CAP_AUDIT_CONTROL, root | automatic | 0 | nothing (read-only) | not configurable | no | audit-rule coverage cannot be verified |
| `detect.bpf_probe`<br>load and briefly attach BPF LSM, tracepoint and cgroup programs to discover kernel support | CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN, root | automatic | 2 | kernel:temporary BPF programs and maps | not configurable: capability discovery runs independently of monitor settings in BPF builds | no | BPF capabilities report unavailable; configured automatic backends use their fallbacks |
| `detect.file_placement_bpf`<br>watch files renamed or hard-linked into watched trees through BPF LSM rename and link hooks | CAP_BPF, CAP_PERFMON, root | automatic | 2 | kernel:BPF programs and maps | `detection.placement_backend: none` | no | auto mode falls back to the fanotify placement group where the kernel has it; an explicitly selected BPF backend stays unavailable |
| `detect.file_placement_fanotify`<br>watch files renamed or hard-linked into watched trees through a fanotify group that reports directory handles, opened with open_by_handle_at | CAP_SYS_ADMIN, CAP_DAC_READ_SEARCH, root | automatic | 0 | nothing (read-only) | `detection.placement_backend: none` | no | files renamed or hard-linked into a site are checked by the next deep scan instead of at once |
| `detect.filesystem_events`<br>fanotify stream over account roots and world-writable temp directories | CAP_SYS_ADMIN | automatic | 0 | nothing (read-only) | not configurable | no | no real-time file detection; scheduled scans still run, so a webshell lives until the next cycle |
| `detect.kernel_livepatch_probe`<br>run kcarectl --patch-info to see whether a KernelCare livepatch covers Copy Fail; kcarectl rewrites its own cache on every run | root | automatic | 2 | /var/cache/kcare | not configurable: the startup kernel probe and hardening audits also invoke kcarectl, including in observe mode | no | a patched kernel reads as vulnerable, so the AF_ALG finding cannot be cleared |
| `detect.kernel_oom`<br>read the restricted kernel message buffer with dmesg to find recent OOM kills | CAP_SYSLOG, root | automatic | 0 | nothing (read-only) | not configurable | no | swap statistics remain available, but OOM kills are not reported |
| `detect.mail_queue_probe`<br>query the Exim queue through a transient unit, because Exim opens its logs even to answer a read | root | automatic | 2 | /var/log/exim_mainlog, /var/log/exim_paniclog, /var/log/exim4 (outside the systemd sandbox) | `disabled_checks: [mail_queue]` | no | queue depth is unknown, so a queue-size spam outbreak may go undetected |
| `detect.os_updates`<br>query dnf, offline, for pending security updates through a private directory that links to the downloaded metadata | root | automatic | 2 | /tmp | `disabled_checks: [os_security_updates]` | no | pending security updates are reported as unknown |
| `detect.outbound_connections`<br>watch outbound connections through BPF cgroup hooks, or by polling /proc/net/tcp | CAP_BPF, CAP_NET_ADMIN, root | automatic | 2 | kernel:BPF programs and maps | `detection.connection_tracker_backend: none` | no | auto mode uses polling; an explicitly selected BPF backend stays unavailable |
| `detect.pam_events`<br>receive authentication attempts from the pam_csm.so hook over a private socket | root | automatic | 0 | /var/run/csm | not configurable | no | no immediate brute-force or credential-stuffing block; log parsing lags by up to a minute |
| `detect.parse_worker_memory`<br>cap the memory and swap of the archive, mail, advisory and remote reply parse workers through kernel cgroup controls inside the daemon sandbox | root | automatic | 2 | cgroup:/sys/fs/cgroup/memory/system.slice/system-csm\x2dparse\x2dworker*.slice/csm-parse-worker-*.service, cgroup:/sys/fs/cgroup/system.slice/system-csm\x2dparse\x2dworker*.slice/csm-parse-worker-*.service | not configurable: disabled_checks only suppresses scheduled phishing checks and email_av.enabled: false stops the mail workers, advisories.enabled: false the advisory worker; requested account scans remain | no | a worker gets no request if its memory and swap cannot be capped: the phishing check reports itself incomplete and email attachments are handled as incomplete scans under email_av.fail_mode; new vulnerability advisories are not installed; downloaded address lists, central lists, rule updates and reputation replies are refused |
| `detect.parse_worker_units`<br>start the archive, mail, advisory and remote reply parse workers as locked-down transient units and attempt to kill leftover parse worker units at startup | root | automatic | 2 | systemd:transient units, systemd:runtime slice CPU weights (outside the systemd sandbox) | not configurable: disabled_checks only suppresses scheduled phishing checks and email_av.enabled: false stops the mail workers; requested account scans and startup cleanup remain | no | tenant zip archives are not checked for phishing kits, signature rules see a PHP archive as one piece, the phishing check reports itself incomplete, email attachments are handled as incomplete scans under email_av.fail_mode, and downloaded address lists, central lists, rule updates and reputation replies are refused |
| `detect.phptaint_worker_memory`<br>cap the memory and swap of the PHP taint worker through kernel cgroup controls inside the daemon sandbox | root | automatic | 2 | cgroup:/sys/fs/cgroup/memory/system.slice/system-csm\x2dphptaint\x2dworker.slice/csm-phptaint-worker-*.service, cgroup:/sys/fs/cgroup/system.slice/system-csm\x2dphptaint\x2dworker.slice/csm-phptaint-worker-*.service | not configurable: disabled_checks with php_taint_deep stops new analyses; startup cleanup of leftover units remains | no | PHP files are not analyzed for remote-input taint |
| `detect.phptaint_worker_units`<br>start the PHP taint worker as a locked-down transient unit and attempt to kill leftover PHP taint worker units at startup | root | automatic | 2 | systemd:transient units, systemd:runtime slice CPU weights (outside the systemd sandbox) | not configurable: disabled_checks with php_taint_deep stops new analyses; startup cleanup of leftover units remains | no | PHP files are not analyzed for remote-input taint |
| `detect.process_exec`<br>watch process execution through a BPF tracepoint, or by walking /proc | CAP_BPF, CAP_PERFMON, root | automatic | 2 | kernel:BPF programs and maps | `detection.exec_monitor_backend: none` | no | auto mode uses periodic /proc sampling; an explicitly selected BPF backend stays unavailable |
| `detect.read_service_logs`<br>read mail, authentication, web server and ModSecurity logs | root | automatic | 0 | nothing (read-only) | not configurable | no | no mail abuse, brute-force or WAF detection: these logs are root-readable only |
| `detect.scan_account_files`<br>read every account's files for scheduled, real-time and on-demand scans | CAP_DAC_READ_SEARCH, root | automatic | 0 | nothing (read-only) | not configurable: disabled_checks only suppresses scheduled checks; realtime and requested scans remain | no | only files readable by CSM's own uid are scanned, which on a shared host is close to nothing |
| `detect.sensitive_file_writes`<br>watch writes to /etc/shadow and comparable files through a BPF LSM hook | CAP_BPF, CAP_PERFMON, root | automatic | 2 | kernel:BPF programs and maps | `detection.sensitive_files_backend: none` | no | sensitive-file changes are found by periodic hashing instead of at the moment of the write |
| `detect.unexplained_root`<br>trace process creation, program starts, credential changes and exits through BPF kprobes and tracepoints to report root that no legitimate path granted | CAP_BPF, CAP_PERFMON, root | automatic | 2 | kernel:BPF programs and maps | `kernel_mitigations.enabled: false` | no | a process that gains root through a kernel exploit is not reported as it happens |
| `detect.yara_worker_memory`<br>cap the memory and swap of the YARA scan and compile workers through kernel cgroup controls inside the daemon sandbox | root | automatic | 2 | cgroup:/sys/fs/cgroup/memory/system.slice/system-csm\x2dyara\x2dworker.slice/csm-yara-worker-*.service, cgroup:/sys/fs/cgroup/system.slice/system-csm\x2dyara\x2dworker.slice/csm-yara-worker-*.service, cgroup:/sys/fs/cgroup/memory/system.slice/system-csm\x2dyara\x2dcompile\x2dworker.slice/csm-yara-compile-worker-*.service, cgroup:/sys/fs/cgroup/system.slice/system-csm\x2dyara\x2dcompile\x2dworker.slice/csm-yara-compile-worker-*.service | `signatures.yara_worker_enabled: false` | no | files and mail attachments are reported as not scanned by YARA |
| `detect.yara_worker_units`<br>start the YARA scan and compile workers as locked-down transient units and attempt to kill leftover YARA worker units at startup | root | automatic | 2 | systemd:transient units, systemd:runtime slice CPU weights (outside the systemd sandbox) | `signatures.yara_worker_enabled: false` | no | files and mail attachments are reported as not scanned by YARA |
| `integrate.antispam`<br>install, update or remove CSM's rspamd settings, optional feeds, learning files, the webmail Junk-button include and Exim spam-filter hooks, rebuild the Exim configuration and reload Exim and rspamd; on Postfix hosts only CSM's rspamd files and an rspamd reload | root | automatic | 4 | /etc/rspamd/local.d, /etc/rspamd/override.d, /etc/rspamd/lua.local.d, /usr/local/cpanel/base/3rdparty/roundcube/config/inc.d, /usr/local/cpanel/etc/exim/acls, /etc/exim.conf.local, /etc/exim.conf, /var/lib/csm, exim:rebuild artifacts and service reload, service:rspamd reload (outside the systemd sandbox) | `mode: observe` | no | CSM's spam-filter settings and hooks cannot be installed, updated or removed; existing mail filtering keeps its current configuration |
| `integrate.antispam_ip_map`<br>write the CSM IP map rspamd reads, readable only by root and rspamd's group, and delete it once no rule reads it | root | automatic | 2 | /var/lib/csm-rspamd | `mode: observe` | no | rspamd gets no scores from CSM's own evidence; other filtering is unchanged |
| `integrate.antispam_learn`<br>learn an operator's file as spam in rspamd's local fuzzy storage, or forget the clusters it matches, keeping one anchor message per cluster | root | operator | 2 | /var/lib/csm/antispam/learning, rspamd:fuzzy storage | `email_protection.antispam.learning.enabled: false` | yes | operators cannot teach or correct antispam learning; rspamd's other scoring is unchanged |
| `integrate.antispam_record`<br>invalidate pending antispam workers before reconciliation and record each new request under the shared Exim lock inside the daemon sandbox | root | automatic | 0 | /var/lib/csm/forward_guard | not configurable: pending workers must be invalidated even when antispam is disabled or mode is observe | no | pending antispam workers cannot be invalidated and new antispam changes are not handed to the root worker |
| `integrate.auditd_rules`<br>write CSM's auditd rules and reload them through a transient unit, so audit-backed detection survives package upgrades | CAP_AUDIT_CONTROL, root | automatic | 4 | /etc/audit, kernel:audit rules (outside the systemd sandbox) | `mode: observe` | no | audit-backed detection layers stay inactive after an upgrade |
| `integrate.challenge_port_gate`<br>install the separate nftables port gate for the public challenge listener | CAP_NET_ADMIN, root | automatic | 2 | nftables:challenge port gate | `challenge.port_gate.enabled: false` | no | the listener remains reachable without the challenge port filter |
| `integrate.challenge_snippet`<br>refresh the web server snippet and rewrite maps that route challenged visitors to CSM's proof-of-work listener, and reload the web server when the snippet changed | root | automatic | 4 | /etc/apache2/conf.d, /etc/apache2/conf-enabled, /etc/httpd/conf.d, /etc/nginx/conf.d, /usr/local/lsws/conf/templates, /var/cache/csm, service:web server reload | `mode: observe` | no | suspicious visitors are blocked outright instead of being offered a challenge |
| `integrate.firewall_ruleset`<br>build and load CSM's nftables table, including the operator's port policy and rate limits | CAP_NET_ADMIN, root | automatic | 4 | nftables:csm table | `firewall.enabled: false` | yes | no firewall management; another tool owns the host's packet policy |
| `integrate.modsec_include`<br>install CSM's ModSecurity rules as separate files on Apache and Nginx outside cPanel, and reload the web server when they change | root | automatic | 4 | /etc/apache2/conf-enabled, /etc/httpd/conf.d, /etc/nginx/conf.d, /var/lib/csm, service:web server reload (outside the systemd sandbox) | `mode: observe` | no | CSM's virtual-patch WAF rules are not installed |
| `integrate.modsec_section`<br>refresh the managed ModSecurity section at startup and during periodic WAF checks, preserving operator configuration | root | automatic | 4 | /etc/apache2/conf.d, /usr/local/apache/conf | `mode: observe` | no | CSM's virtual-patch WAF rules are not installed |
| `integrate.panel_plugin`<br>deploy the WHM plugin CGI and its AppConfig entry, and register it with the panel | root | automatic | 4 | /usr/local/cpanel/whostmgr/docroot/cgi, /var/cpanel | `mode: observe` | no | no panel plugin; the web UI is still reachable on its own port |
| `integrate.php_shield`<br>install the PHP runtime hook and register its shared event directory for an operator-scheduled CageFS remount | root | operator | 4 | /opt/csm, /var/log/csm-php-shield, /etc/cagefs, /etc/csm, /opt/cpanel, /opt/alt, /usr/local/lsws, /etc/php, /etc/php.d, /etc/opt/remi, /var/mod_lsapi, php:runtime configuration, service:PHP-FPM restart and web server reload (outside the systemd sandbox) | do not run the command | no | no PHP runtime blocking of uploads and temp-directory execution |
| `integrate.php_shield_versions`<br>add the PHP runtime hook to PHP versions installed after it was enabled, through a transient unit, and restart the PHP that changed | root | automatic | 4 | /opt/cpanel, /opt/alt, /usr/local/lsws, /etc/php, /etc/php.d, /etc/opt/remi, /var/mod_lsapi, php:runtime configuration, service:PHP-FPM restart and web server reload (outside the systemd sandbox) | `php_shield.enabled: false` | no | PHP versions installed later run without the Shield until an operator enables it again |
| `integrate.waf_vendor_rules`<br>ask the panel to update stale ModSecurity vendor rulesets when a periodic check finds them out of date | root | automatic | 4 | /etc/apache2/conf.d, /usr/local/apache/conf, /var/cpanel, service:web server reload | `mode: observe` | no | stale WAF rules are reported but not refreshed |
| `integrate.web_peer_log`<br>add a server-level access log recording each request's connecting peer beside the client address the web server logged, and reload the web server | root | operator | 4 | /etc/apache2/conf.d, /etc/apache2/conf-enabled, /etc/httpd/conf.d, /var/log/csm-web, service:web server reload (outside the systemd sandbox) | do not run the command | no | rewritten web client addresses stay unverified |
| `operate.apply_hardening`<br>apply the hardening audit's mechanical fixes for one section on an admin's web UI request, in a root worker started outside the sandbox, record each fix's previous state for undo, then reload the services that read them | root | operator | 4 | /etc/ssh/sshd_config, /etc/ssh/sshd_config.csm-bak, /etc/sysctl.d, kernel:sysctl values, /etc/shadow, /tmp, /var/tmp, /etc/cpupdate.conf, /usr/bin, cpanel:tweak settings, /opt/cpanel, /etc/php, /etc/php.d, /usr/local/lsws/admin/tmp, /var/mod_lsapi, /var/lib/csm-hardening-undo, service:sshd, PHP-FPM and Apache reload (outside the systemd sandbox) | do not run the command | no | each fix is applied by hand from the audit's suggested fix |
| `operate.clear_stalwart_ban`<br>lift Stalwart's own automatic bans of an address unblocked, allowed or unbanned in CSM or allowed through a DynDNS name, through the Stalwart API; other Stalwart bans stay | root | operator | 2 | stalwart:blocked address list (outside the systemd sandbox) | do not run the command | yes | Stalwart keeps refusing the address until its ban ends or is lifted in Stalwart |
| `operate.delete_forwarder`<br>delete one destination of a mail forwarder through uapi, as the account that owns it, on an admin's web UI request | root | operator | 4 | cpanel:mail forwarders (outside the systemd sandbox) | do not run the command | no | forwarders are deleted in cPanel |
| `operate.export_archives`<br>read protected configuration, state or account evidence and export backup or forensic archives, temporary snapshots and checksum sidecars | root | operator | 4 | filesystem:operator-selected archive destinations (outside the systemd sandbox) | do not run the command | no | protected configuration, state and account evidence cannot be exported completely |
| `operate.harden_host`<br>apply a supported CVE mitigation: a modprobe blacklist, or seccomp drop-ins for the services that need one | CAP_SYS_MODULE, root | operator | 4 | /etc/modprobe.d, /etc/systemd/system, service:restart, kernel:modules (outside the systemd sandbox) | do not run the command | no | the mitigation is applied by hand from the command the audit prints |
| `operate.install_service`<br>install or remove CSM itself: the systemd unit, the PAM hook, logrotate and the panel integrations | CAP_AUDIT_CONTROL, CAP_LINUX_IMMUTABLE, root | operator | 4 | /opt/csm, /etc/csm, /var/lib/csm, /var/log/csm, /etc/systemd/system, /etc/pam.d, /etc/logrotate.d, /etc/audit, /usr/sbin/csm, /lib64/security, /usr/lib64/security, /lib/security, /lib/x86_64-linux-gnu/security, /usr/lib/x86_64-linux-gnu/security, /lib/aarch64-linux-gnu/security, /usr/lib/aarch64-linux-gnu/security, /usr/local/cpanel/whostmgr/docroot/cgi, /var/cpanel, service:csm and panel integrations, /etc/cron.d, /var/cache/csm, /opt/cpanel, /etc/php, /etc/php.d, /etc/opt/remi, /var/run/csm, /etc/apache2/conf.d, /etc/apache2/conf-enabled, /etc/httpd/conf.d, /etc/nginx/conf.d, /usr/local/apache/conf, /usr/local/lsws/conf/templates (outside the systemd sandbox) | do not run the command | no | CSM cannot be installed as a service |
| `operate.manual_firewall`<br>block, allow, tempban or flush addresses on request, and roll a firewall apply back | CAP_NET_ADMIN, root | operator | 3 | nftables:csm sets | do not run the command | yes | firewall changes are made with nft or the panel's own tooling |
| `operate.manual_remediation`<br>clean or quarantine files and spool messages, truncate malicious crontabs, kill verified malware processes, or change database objects on request | CAP_KILL, root | operator | 4 | /home, /tmp, /var/tmp, /dev/shm, /var/spool/cron, /var/spool/exim/input, /var/spool/exim4/input, /opt/csm/quarantine, mysql:account databases, process:signal | do not run the command | no | remediation is done by hand over SSH |
| `operate.rehash`<br>re-hash configuration, converge legacy config copies, set binary immutability and refresh the launcher, service and log rotation | CAP_LINUX_IMMUTABLE, root | operator | 4 | /opt/csm, /etc/csm, /etc/systemd/system, /etc/logrotate.d, /usr/sbin/csm, service:daemon reload (outside the systemd sandbox) | do not run the command | no | hash recording and upgrade integration refresh cannot complete |
| `operate.reset_clock`<br>set the saved admission clock, and the times of the ledger and firewall rows with it, back to the system time while the daemon is stopped | root | operator | 0 | /var/lib/csm (outside the systemd sandbox) | do not run the command | yes | automatic blocks wait until the system time passes the saved time |
| `operate.restore_backup`<br>stage and restore protected configuration, drop-ins and state from a backup while the daemon is stopped | root | operator | 4 | /etc/csm, /var/lib/csm, /opt/csm, /tmp (outside the systemd sandbox) | do not run the command | no | configuration and state cannot be restored |
| `operate.stalwart_setup`<br>prepare Stalwart through its admin API: log failed logins, log rejected spam, trust the webmail client address behind CSM's port lock, match ban length to CSM's blocks, and create the role, service account and API key CSM acts through | root | operator | 2 | stalwart:failed-login and spam-verdict log levels, HTTP client address source, ban periods, settings reload, stalwart:response role, service account and API key, /etc/csm/stalwart-api.key (outside the systemd sandbox) | do not run the command | no | Stalwart is prepared by hand in its admin interface |
| `operate.truncate_error_log`<br>empty an account error log that has grown large enough to threaten the filesystem | root | operator | 4 | /home | do not run the command | no | a bloated log is reported and truncated by hand |
| `operate.undo_hardening`<br>put back what one applied hardening fix changed, from the state the root worker recorded when applying it, on an admin's web UI request, in a root worker started outside the sandbox, then reload the services that read it | root | operator | 4 | /etc/ssh/sshd_config, /etc/ssh/sshd_config.csm-bak, /etc/sysctl.d, kernel:sysctl values, /etc/shadow, /tmp, /var/tmp, /etc/cpupdate.conf, /usr/bin, cpanel:tweak settings, /opt/cpanel, /etc/php, /etc/php.d, /usr/local/lsws/admin/tmp, /var/mod_lsapi, /var/lib/csm-hardening-undo, service:sshd, PHP-FPM and Apache reload (outside the systemd sandbox) | do not run the command | yes | an applied fix is reverted by hand |
| `operate.release_mailbox`<br>release a mailbox suspension or account outgoing-mail hold CSM made, on an operator's request | root | operator | 2 | cpanel:mailbox login and outgoing suspension, cpanel:account outgoing mail hold, stalwart:account sign-in permission (outside the systemd sandbox) | do not run the command | yes | the suspension stays until it is released in cPanel or Stalwart |
| `respond.af_alg_enforce`<br>unload the AF_ALG kernel modules again when an opted-in mitigation marker is present | CAP_SYS_MODULE, root | automatic | 4 | kernel:modules (outside the systemd sandbox) | `auto_response.disable_enforce_af_alg: true` | no | a module reload silently reopens the Copy Fail exposure |
| `respond.af_alg_kill`<br>kill a verified AF_ALG socket caller through the separate Copy Fail response setting | CAP_KILL, root | automatic | 4 | process:signal | `auto_response.copy_fail_kill_process: false` | no | the process is reported but remains running; this path is independent of kill_processes |
| `respond.af_alg_marker`<br>restore a changed AF_ALG mitigation marker after the operator has opted in | root | automatic | 4 | /etc/modprobe.d | `auto_response.disable_enforce_af_alg: true` | no | a changed module blacklist is reported but cannot be repaired |
| `respond.block_ip`<br>add an attacker address or subnet to the firewall's deny sets | CAP_NET_ADMIN, root | automatic | 3 | nftables:csm sets | `auto_response.block_ips: false` | yes | attacks are reported but not stopped; dry-run records what would have been blocked |
| `respond.bpf_deny_egress`<br>deny matched outbound connections in the kernel through a BPF cgroup hook | CAP_BPF, CAP_NET_ADMIN, root | automatic | 3 | kernel:bpf cgroup program | `bpf_enforcement.enabled: false` | no | direct-to-MX spam egress is detected but not stopped at the source |
| `respond.clean_file`<br>strip injected code from a PHP, access or shell startup file or a user crontab, keeping a pre-clean backup | root | automatic | 4 | /home, /tmp, /var/tmp, /dev/shm, /var/spool/cron, /opt/csm/quarantine | `auto_response.enabled: false` | yes | injected files are reported and left in place |
| `respond.database_cleanup`<br>revoke WordPress sessions on a compromised site, sanitize poisoned options, and drop confirmed malicious stored objects after recording their definition | root | automatic | 4 | mysql:account databases | `auto_response.clean_database: false` | no | database persistence survives file cleanup and re-infects the account |
| `respond.enforce_permissions`<br>chmod a world-writable or group-writable PHP file back to 644 | root | automatic | 3 | /home | `auto_response.enforce_permissions: false` | no | writable code files are reported only |
| `respond.fix_wp_cron`<br>disable WP-Cron for an account and install a per-user system cron entry instead | root | automatic | 4 | /home, /var/spool/cron, /tmp | `auto_response.fix_wp_cron: false` | no | runaway WP-Cron load is reported only |
| `respond.forward_guard`<br>install or remove the managed Exim block that holds forwarded spam and backscatter, and rebuild the Exim configuration | root | automatic | 4 | /etc/exim.conf.local, /etc/exim.conf, /var/lib/csm, exim:rebuild artifacts and service reload (outside the systemd sandbox) | `mode: observe` | no | forwarded spam keeps damaging the host's sending reputation |
| `respond.forward_guard_check`<br>record the latest forward-guard request and check whether a rule is installed under the shared Exim lock; cancel pending requests in observe mode without waiting for the lock, inside the daemon sandbox | root | automatic | 0 | /var/lib/csm/forward_guard | not configurable: pending forward-guard workers must be canceled even in observe mode | no | forward-guard changes are not handed to the root worker, pending workers cannot be canceled, and the installed guard stays as it is |
| `respond.forward_guard_lookup`<br>refresh the forward-guard bad-sender lookup inside the daemon sandbox | root | automatic | 0 | /var/lib/csm/forward_guard | `email_protection.forward_guard.enabled: false` | no | Exim continues using the last successfully written sender lookup |
| `respond.freeze_mail`<br>freeze queued Exim messages attributed to a confirmed PHP-relay finding | root | automatic | 2 | /var/spool/exim/input, /var/spool/exim4/input, /var/log/exim_mainlog, /var/log/exim_paniclog, /var/log/exim4 (outside the systemd sandbox) | `auto_response.php_relay.freeze: false` | no | a compromised script keeps sending until an operator freezes the queue |
| `respond.hold_outgoing_mail`<br>request a cPanel account outgoing-mail hold through whmapi1 after sustained mail abuse | root | automatic | 2 | cpanel:account outgoing mail hold | `auto_response.enabled: false` | yes | the mail abuse finding is reported but the account can continue sending |
| `respond.kill_process`<br>signal a malicious process through a kernel process handle, never a recycled PID, never root | CAP_KILL, root | automatic | 4 | process:signal | `auto_response.kill_processes: false` | yes | reverse shells and miners keep running until an operator kills them |
| `respond.mail_delivery_gate`<br>defer Exim delivery with fanotify permission responses when tempfail policy requires it or a message makes its parse worker fail | CAP_SYS_ADMIN, root | automatic | 2 | fanotify:mail delivery decisions | `email_av.enabled: false` | no | mail AV falls back to notifications and cannot defer delivery on scan failures |
| `respond.quarantine_file`<br>move a confirmed malicious file out of an account tree into CSM's quarantine, preserving owner, permissions and mtime | CAP_LEASE, root | automatic | 3 | /home, /tmp, /var/tmp, /dev/shm, /opt/csm/quarantine | `auto_response.quarantine_files: false` | yes | malware is reported and left in place |
| `respond.quarantine_mail`<br>move an infected message out of the Exim spool after an antivirus match | root | automatic | 3 | /var/spool/exim/input, /var/spool/exim4/input, /opt/csm/quarantine | `email_av.quarantine_infected: false` | no | infected mail is reported and delivered |
| `respond.reapply_hardening`<br>apply a hardening fix again when the daily audit finds that a setting an operator fixed through CSM was lost, in the same root worker, at most 3 times in 30 days | root | automatic | 4 | /etc/ssh/sshd_config, /etc/ssh/sshd_config.csm-bak, /etc/sysctl.d, kernel:sysctl values, /etc/shadow, /tmp, /var/tmp, /etc/cpupdate.conf, /usr/bin, cpanel:tweak settings, /opt/cpanel, /etc/php, /etc/php.d, /usr/local/lsws/admin/tmp, /var/mod_lsapi, /var/lib/csm-hardening-undo, service:sshd, PHP-FPM and Apache reload (outside the systemd sandbox) | `auto_response.enabled: false` | yes | the lost setting is reported only |
| `respond.remove_preload_entry`<br>remove a new entry from /etc/ld.so.preload when no package owns the library, in a root worker started outside the sandbox | CAP_LINUX_IMMUTABLE, root | automatic | 4 | /etc/ld.so.preload, /var/lib/csm-hardening-undo (outside the systemd sandbox) | `auto_response.quarantine_files: false` | yes | the new entry is reported and every process keeps loading it |
| `respond.remove_privilege_bits`<br>take a setuid or setgid bit away from a packaged file when its package does not ship the bit, in a root worker started outside the sandbox | root | automatic | 3 | filesystem:mode bits of files from the checked system packages (outside the systemd sandbox) | `auto_response.enforce_permissions: false` | yes | the added bit is reported and the program keeps it |
| `respond.restart_mail_auth`<br>restart the panel's mail authentication service after a sustained outage | root | automatic | 4 | service:mail authentication | `auto_response.mail_auth_recovery.restart_enabled: false` | no | an authentication backend outage is alerted but not repaired |
| `respond.suspend_mailbox`<br>suspend one mailbox's logins and outgoing mail through uapi, or its Stalwart sign-ins through the Stalwart API, after its credentials are abused | root | automatic | 2 | cpanel:mailbox login and outgoing suspension, stalwart:account sign-in permission (outside the systemd sandbox) | `auto_response.enabled: false` | yes | the credential abuse finding is reported but the mailbox keeps logging in and sending |
| `respond.virtual_patch`<br>write a reversible deny rule into an account access file to close an exposed file | root | automatic | 3 | /home, /opt/csm/quarantine | `auto_response.virtual_patch_exposed_files: off` | no | exposed backups, dumps and configs stay reachable until the account owner fixes them |
<!-- END GENERATED MATRIX -->

Regenerate the table with `go run ./cmd/csm privileges --markdown`. A gate in `internal/ci` fails when the page and the inventory disagree.

## Risk tiers and recovery coverage

`csm privileges --json` reports each operation's risk tier as a number from 0 to 4. The TIER column of `csm privileges` uses the same numbers. A row with no tier would report -1. The test suite refuses such an inventory, so a release never ships one.

Eleven operations carry a safety contract in the JSON inventory: `respond.block_ip`, `operate.manual_firewall`, `integrate.firewall_ruleset`, `integrate.challenge_port_gate`, `integrate.challenge_snippet`, `integrate.modsec_include`, `integrate.web_peer_log`, `integrate.antispam_ip_map`, `respond.remove_preload_entry`, `respond.quarantine_file` and `respond.clean_file`. Each states four things:

- The authority it needs.
- How the target is checked again before the change.
- How the change is reversed.
- The limit that bounds it.

The contracts describe current behavior, including what it does not cover.

Every other operation that changes the host states the recovery this inventory does not yet cover:

| Operations | Recovery gap |
| --- | --- |
| `detect.bpf_probe`, `detect.outbound_connections`, `detect.process_exec`, `detect.sensitive_file_writes`, `detect.file_placement_bpf`, `detect.af_alg_sockets`, `detect.af_alg_writes`, `detect.unexplained_root`, `respond.bpf_deny_egress` | This inventory does not yet specify verified detach, map restoration and crash recovery for these kernel hooks. |
| `detect.kernel_livepatch_probe`, `detect.mail_queue_probe` | This inventory does not specify recovery of incidental external cache or log writes by probe commands. |
| `detect.os_updates` | An interrupted query can leave links, logs and rebuilt indexes in a private temporary directory until the system cleans it up. |
| `detect.parse_worker_memory`, `detect.phptaint_worker_memory`, `detect.yara_worker_memory` | Memory and swap limits end with the worker cgroup; this inventory specifies no separate cleanup contract. |
| `detect.parse_worker_units`, `detect.phptaint_worker_units`, `detect.yara_worker_units` | Worker units and their cgroups end with the unit; empty slices and their runtime CPU weights remain until reboot. Startup attempts to kill leftover workers and logs failures. |
| `respond.mail_delivery_gate`, `respond.hold_outgoing_mail`, `respond.suspend_mailbox`, `respond.freeze_mail`, `respond.quarantine_mail`, `operate.release_mailbox` | This inventory does not yet specify identity checks for releasing or restoring mail, or recovery after a restart. |
| `respond.af_alg_enforce`, `respond.af_alg_marker`, `respond.forward_guard`, `respond.fix_wp_cron`, `integrate.auditd_rules`, `integrate.modsec_section`, `integrate.panel_plugin`, `integrate.php_shield`, `integrate.php_shield_versions`, `integrate.waf_vendor_rules`, `operate.harden_host`, `operate.install_service`, `operate.rehash`, `operate.restore_backup` | This inventory does not specify an action-wide snapshot and verified rollback of configuration, service and external-tool side effects. |
| `respond.af_alg_kill`, `respond.kill_process`, `respond.restart_mail_auth` | Process termination and restart cannot restore lost process state; this inventory does not yet specify a full recovery contract. |
| `respond.database_cleanup`, `respond.virtual_patch`, `respond.enforce_permissions`, `operate.manual_remediation`, `operate.truncate_error_log` | Current remediation may retain local recovery evidence, but per-operation identity-checked undo and partial-failure recovery are not specified by this inventory. |
| `respond.reapply_hardening` | Each apply leaves an undo record, so the Server Hardening page can undo a fix that was applied again while its setting still holds the applied value. The limits on undoing a first apply hold here too. |
| `respond.remove_privilege_bits` | The action log keeps the old mode and the chmod command that restores it; nothing checks that the file is still the same before an operator runs it. |
| `integrate.antispam` | Rollback cannot change existing SMTP sessions; failed rollback or an interrupted worker needs another apply or remove transaction. |
| `integrate.antispam_learn` | Forget removes CSM's contribution but cannot restore the near-match coverage other learned messages lost to it, and a lost reply is settled by reconciliation, not undone. |
| `operate.export_archives` | Export can replace an existing operator-selected archive; removing the new archive does not restore overwritten bytes. |
| `operate.delete_forwarder` | The web UI audit log names the deleted destination and its account; nothing re-creates the forwarder. |
| `operate.apply_hardening` | sshd_config keeps a .csm-bak copy and is restored when sshd -t rejects the change. The Server Hardening page can undo a fix while its setting still holds the applied value. A WHM tweak whose earlier value whmapi1 cannot set back (none, empty, or one cPanel refuses) and a fix applied without an undo record are reverted by hand, and undoing through cPanel's compilers script sets cPanel's modes, not the earlier ones. |
| `operate.undo_hardening` | Applying the fix again reverses an undo. A failed undo puts the applied state back and keeps the record for a retry; when that rollback fails too, the error names what is left to repair by hand. |
| `operate.stalwart_setup` | Setup prints the previous values; undoing a change is done by hand in Stalwart's admin interface. |
| `operate.clear_stalwart_ban` | Stalwart bans the address again on new abuse; a cleared ban is not restored. |
