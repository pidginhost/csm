# Firewall (nftables)

CSM includes a native nftables firewall that replaces LFD and fail2ban. It writes rules straight to the kernel through the netlink API, using `google/nftables`. Integrity monitoring reads the installed structure with the `nft` command. The firewall is off until you set `firewall.enabled: true`.

## Turning it on

1. Set `firewall.enabled: true`, in `/etc/csm/csm.yaml` or in the Web UI. See [Configuration](#configuration).
2. Check access to each management port. The shipped list opens SSH port 22 to the public. For private SSH, configure [source-scoped access](configuration.md#firewalltcp_in_allow). Run `csm doctor` to see the [lockout warnings](#lockout-warnings).
3. Apply the change. After a YAML edit, run `csm rehash` and `systemctl restart csm`. In the Web UI, **Apply with rollback timer** restarts the daemon and undoes the change unless you confirm it. See [Tentative apply](#tentative-apply-rollback-timer).
4. Run `csm firewall status` to check the result.

Automatic IP blocks from [auto-response](auto-response.md) need the firewall on. See [Auto-response interaction](#auto-response-interaction).

## Turning it off

1. Set `firewall.enabled: false`, run `csm rehash` and `systemctl restart csm`.
2. Remove the rules: `nft delete table inet csm`. The `nft` command is in the `nftables` package.
3. If you used the [challenge port gate](challenge.md), run `systemctl restart csm` once more. CSM then removes the gate, which keeps the challenge port closed until then.

CSM never removes its rules by itself, so a restart or a crash does not open the host. Until you remove them or reboot, the old rules and blocks keep enforcing. CSM reports this in three places:

- `csm firewall status` prints DISABLED, says the old rules are still enforcing and prints the command that removes them.
- `csm doctor` warns under `firewall rules left`.
- `/api/v1/status` and `csm status --json` set `automation.firewall_rules_left`.

CSM checks for the table without loading kernel modules. If it cannot tell whether the table exists, `automation.firewall_rules_left_error` gives the reason. This does not degrade health. You can check manually with `nft list table inet csm`.

If CSM cannot read its saved blocks and allowances, `csm firewall status` shows their counts as unknown and still reports the kernel table.

## Features

| Feature | What it does |
|---------|--------------|
| **Atomic ruleset** | Applies the rules and saved blocks together. Country ranges load in separate batches. |
| **Named IP sets** | Keeps blocked, allowed, infra and country addresses in named sets. Temporary IP blocks expire individually. |
| **IPv4 options drop** | Drops inbound IPv4 TCP packets that carry IP options. See [IPv4 options drop](#ipv4-options-drop). |
| **Rate limiting** | Meters SYN floods, UDP floods, connection rate and concurrent connections. See [Rate limits](#rate-limits). |
| **Country blocking** | Drops new connections from the countries you list. See [Country blocking](#country-blocking). |
| **Outbound SMTP restriction** | Restricts outbound SMTP by UID, to prevent spam from compromised accounts. See [Outbound mail restriction](#outbound-mail-restriction). |
| **Local port locks** | Lets only listed users and root open new connections to a port on this host. See [Local port locks](#local-port-locks). |
| **Subnet/CIDR blocking** | Blocks whole ranges, with automatic escalation from individual IPs and safety guards for infra, local and allowed addresses. |
| **Repeat-offender escalation** | Lengthens the block to 30 days after repeated temp blocks. |
| **Dynamic DNS** | Resolves hostnames every 5 min, with a grace-period guard against transient resolver failures. |
| **IPv6 dual-stack** | Filters IPv6 with separate sets. |
| **Commit-confirmed safety** | Rolls a change back on a Juniper-style timer unless you confirm it. |
| **Infra IP protection** | Refuses to block infrastructure IPs. |
| **Auto-response dry-run** | A safety default that forecasts eligible IP blocks and keeps bounded examples without applying them. |
| **Verdict callback** | An optional advisory hook to the panel before each auto-block (allow / block / attach metadata). |
| **cphulk integration** | An unblock flushes cphulk too. A flush that takes longer than 30 seconds is stopped; the unblock stays applied. |
| **Mail spray history** | Unblock, allow, undoing a block and flush also clear the released addresses' mail login spray history and failure counts. |
| **Audit trail** | A JSONL log with 10MB rotation. |
| **State persistence** | Saves state with atomic writes. |

### IPv4 options drop

CSM drops inbound IPv4 TCP packets with IP options before conntrack, NAT to containers and every accept. This closes the CVE-2026-98432 trigger on unpatched kernels. Set `drop_ipv4_options: false` only for workloads that need IP options, such as CIPSO labels.

### Forwarded traffic

While `block_forwarded` is on, the default, a block also drops traffic this host forwards. The drop runs in prerouting, before conntrack and NAT, so it covers:

- ports published from bridge networks, such as container ports;
- port forwards;
- routed and VPN traffic;
- guests bridged through netfilter.

A blocked source keeps its exemptions for `infra_ips`, `protocol_allow` peers, `tcp_in_allow` sources on their port, and Cloudflare addresses on TCP 80 and 443. The early check uses the port the client dialed. If the host redirects a new connection to a local service, the input chain also checks the translated port. A blocked source relying on a port exemption needs one on both ports.

A new block cuts live connections too, forwarded ones included. Replies from a blocked address to connections opened from the host or from behind it are dropped as well.

CSM never opens or closes a forwarded port. Which ports are published stays with whoever publishes them. The country block and the rate limits cover only ports the host serves itself.

The gate has limits:

- Datapaths that bypass netfilter are not covered.
- Containers attached through macvlan or ipvlan are not covered.
- Flows on a flowtable fast path skip it.
- A blocked private or bridge address loses forwarded connectivity too.

Set `block_forwarded: false` only where the host must carry other parties' traffic untouched. Hosts that support the key report the `firewall.block_forwarded.v1` capability. A config that names the key does not start on an older release, so upgrade before you add it.

After rollback, the firewall check follows the restored gate. If only one of its two chains is present, CSM reports the missing chain and refuses automatic block batches. Reapply the intended firewall configuration to restore protection.

### Rate limits

| Meter | Coverage |
|-------|----------|
| SYN flood, UDP flood and per-IP connection rate | Dual-stack. IPv6 is metered per /64. |
| Per-port flood meters | Dual-stack, per source address. IPv6 is metered per /64. |
| Concurrent connection limit | IPv4-only. |

## Configuration

You can edit the firewall settings in two places:

- In the Web UI, under Firewall in Settings. Port lists, rate limits, flood protection, deny caps, country block and outbound SMTP restriction are all editable there. Changes are restart-class: they take effect after a restart. The save endpoint warns if the WebUI listen port is missing from `tcp_in`. The `port_flood` per-port rule list is YAML-only.
- In YAML, by editing `/etc/csm/csm.yaml` directly. Then run `csm rehash` and `systemctl restart csm`.

If the firewall is already running, `csm firewall restart` reads the firewall settings from disk without restarting the daemon. This applies changes such as setting `firewall.ipv6: false` or clearing `firewall.country_block` in the main file and all drop-ins. It also applies added and removed hostnames in `infra_ips` and `dyndns_hosts`. SIGHUP reapplies the current firewall settings.

```yaml
firewall:
  enabled: true
  ipv6: false                  # false = ALL IPv6 traffic bypasses the firewall; CSM raises a finding on dual-stack hosts
  conn_rate_limit: 200         # new connections per minute per source (IPv6 per /64; 0 = disabled; null = default)
  syn_flood_protection: true   # per-source SYN flood meter (IPv6 per /64)
  conn_limit: 400              # max concurrent connections per IPv4 source (0 = disabled)
  drop_ipv4_options: true      # drop inbound IPv4 TCP carrying IP options (default: true)
  block_forwarded: true        # blocks also drop forwarded traffic, such as container ports (default: true)
  smtp_block: false            # restrict outbound SMTP
  log_dropped: true
  dyndns_hosts:                # resolved every 5 min and whitelisted
    - "monitoring.example.com"
```

Full firewall reference: [Configuration - Firewall](configuration.md#full-reference).

### Country blocking

`firewall.country_block` drops new connections from the countries you list:

```yaml
firewall:
  country_block: [XX, YY]   # two-letter ISO country codes
geoip:
  account_id: "YOUR_MAXMIND_ACCOUNT_ID"
  license_key: "YOUR_MAXMIND_LICENSE_KEY"
```

Downloads require a free MaxMind account. See [GeoIP](geoip.md). Without an account, you can copy `GeoLite2-Country.mmdb` or `GeoLite2-City.mmdb` to `<state_path>/geoip` yourself or supply your own country lists.

- `csm firewall update-geoip` updates the database, writes an IPv4 and an IPv6 list for each country, and has the running firewall load them. It needs root and systemd, because an unprivileged [worker](service-confinement.md#what-a-worker-can-reach) reads the database.
- After you change `country_block`, supply the new lists or run `csm firewall update-geoip`, then run `csm firewall restart`.
- Leave `country_db_path` empty for automatic updates in `<state_path>/geoip`. With MaxMind credentials and `geoip.auto_update` on, the daemon refreshes the lists at every GeoIP update. The first update runs 5 minutes after the daemon starts.
- To supply your own lists, set `country_db_path` and provide `XX.cidr` for IPv4 and `XX.cidr6` for IPv6, one range per line. The daemon leaves these lists alone even if you specify the default folder. Running `csm firewall update-geoip` replaces lists of the same name.
- On a start or restart, the firewall loads its rules first, then the country ranges in batches. If a batch fails, earlier batches and the other rules stay active. The next automatic update retries the incomplete load.
- A running firewall keeps its old country blocks until the replacement takes effect. If the full update exceeds the socket limit, CSM sends only the differences. It can add new ranges in batches. Any removal must fit in one transaction with all additions. Otherwise the update fails and the old lists stay active until you run `csm firewall restart`.
- Automatic updates skip lists that cover the same addresses. After a rollback or an unconfirmed ruleset replacement, CSM checks which address families are active before retrying. `csm firewall update-geoip` always requests a refresh.
- CSM excludes private and reserved networks from generated lists. It rejects a country that covers more than half of IPv4 or a sixteenth of public IPv6. Other countries still update.
- A new list with less than half of the addresses of the previous one is refused, and the previous one stays. The command reports it and exits with an error. To accept the new list, delete the old file and run the command again.
- At startup, a country without a list is not blocked. The firewall log, `csm validate` and `csm doctor` name countries without usable IPv4 lists.
- A refresh keeps the live sets if a previously loaded list disappears or has no usable ranges. Restore the list and retry. To remove a country, change `country_block` and restart the firewall.
- CSM refuses an update if another update is writing lists in the same folder or the database changed while the worker read it. Retry after the other update finishes.

[Allow rules and infrastructure addresses](#allowlist-precedence) are checked before the country block.

### Outbound mail restriction

`firewall.smtp_block` lets only root, the host's own mail server and the users in `smtp_allow_users` open new connections to `smtp_ports` on other hosts. It works the same with and without a `tcp_out` list. Websites can still send through the mail server on this host.

- The mail server is recognized by its system user, such as `mailnull`, `postfix` or `Debian-exim`. List any other mail service's user in `smtp_allow_users`.
- An address in `infra_ips` is no exception. An account that must send straight to your own relay needs an entry in `smtp_allow_users`.
- IPv6 mail is restricted only while `firewall.ipv6` is on.

Before you turn it on, or restart into a version that starts to apply it, see which accounts it cuts off:

- `csm doctor`, `csm validate --deep` and the Web UI firewall save name the users with a mail connection open to another host at that moment.
- The daemon raises a firewall warning before it applies the rules. It also names users that [direct SMTP detection](direct-smtp-egress.md) saw sending to other hosts on those ports in the last 7 days. This includes service users such as `www-data`. Detection can miss senders if it is off, omits a restricted port or skips addresses and networks listed in `infra_ips`.
- Even without known senders, CSM warns once when a restriction starts or the allowed users change. If the change fails or rolls back, CSM warns again when you retry it.

The Email page reads the saved setting, including drop-ins, so it shows pending edits before a restart. If CSM cannot load the files, it uses the daemon's settings. The page shows the ports and users of the restriction CSM can verify in the live rules. It says when the setting is on but not applied. The status API reports the verified restriction in `automation.firewall_smtp_block`.

### Passive FTP range

When `passive_ftp_start` and `passive_ftp_end` are both unset, CSM decides by host whether to open TCP 49152-65534 for passive FTP data connections:

| Host | Passive FTP range |
|------|-------------------|
| cPanel hosts | Open |
| Hosts with pure-ftpd, proftpd or vsftpd installed. This includes Plesk's ProFTPD and Debian's MySQL, PostgreSQL and LDAP Pure-FTPd packages. | Open |
| Other hosts | Closed |

Explicit values take precedence. Set both endpoints to `0` to keep the range closed.

## CLI Commands

```bash
# Status
csm firewall status                              # Show status and statistics
csm firewall ports                               # Show configured port rules

# Block / Allow
csm firewall deny <ip> [reason]                  # Block IP permanently
csm firewall allow <ip> [reason]                 # Allow IP (all ports)
csm firewall allow-port <ip> <port> [reason]     # Allow IP on specific port
csm firewall remove <ip>                         # Remove from blocked and allowed
csm firewall remove-port <ip> <port>             # Remove port-specific allow

# Temporary
csm firewall tempban <ip> <dur> [reason]         # Temporary block
csm firewall tempallow <ip> <dur> [reason]       # Temporary allow

# Subnets
csm firewall deny-subnet <cidr> [reason]         # Block subnet
csm firewall remove-subnet <cidr>               # Remove subnet block

# Search
csm firewall grep <pattern>                      # Search blocked/allowed IPs
csm firewall lookup <ip>                         # GeoIP + block status lookup

# Bulk operations
csm firewall deny-file <path>                    # Bulk block from file
csm firewall allow-file <path>                   # Bulk allow from file
csm firewall flush                               # Clear all blocked IPs (subnet blocks kept)

# Safety
csm firewall apply-confirmed <minutes>           # Apply the firewall block from csm.yaml with auto-rollback timer
csm firewall confirm                             # Confirm applied changes
csm firewall rollback status|confirm|revert      # Manage pending config rollback
csm firewall restart                             # Reapply full ruleset

# Profiles
csm firewall profile save|list|restore <name>    # Profile management

# Audit
csm firewall audit [limit]                       # View the last entries of the audit log (default 50, a positive number)

# GeoIP
csm firewall update-geoip                        # Update the lists of the blocked countries

# Cloudflare
csm firewall cf-status                           # Show Cloudflare IP whitelist status
```

`remove` prints every error and exits 1 if either list could not be changed. An address that is in neither list is not an error. `deny-file` and `allow-file` exit 1 when an entry failed; invalid lines are only counted. `apply-confirmed` takes 1 to 60 minutes, 3 when omitted, and refuses any other value.

`csm firewall lookup` accepts any spelling of an IPv6 address. It stops with an error when it cannot read the saved firewall state. `restart` and `apply-confirmed` still report that the rules were applied, and say that the counts are unavailable.

`tempban` and `tempallow` take a duration such as `30m`, `4h` or `7d`. Zero, negative and out-of-range durations are refused. Use `deny` or `allow` for a permanent entry.

Port-specific allow additions and removals (`allow-port`, `remove-port`) update saved state only. Run `csm firewall restart` to apply them to the kernel. The command acknowledgment states that a reload is required.

`profile restore` replaces only the `firewall` section of `csm.yaml` and signs the file. It stops without a change if the result is not valid, a config rollback is pending, or `csm.yaml` or a drop-in changed since the last `csm rehash`. Run `csm firewall restart` to apply the restored settings.

## Applying changes with a rollback timer

A wrong firewall setting can lock you out of the host. CSM has two rollback timers that undo a change unless you confirm it: one for config saved in the Web UI, and one for `csm firewall apply-confirmed`. They are separate and use different commands.

### Tentative apply (rollback timer)

The Firewall section in the Web UI offers two save buttons. **Save** writes the new config and prompts you to restart. **Apply with rollback timer** writes the new config, restarts the daemon, and starts a timer. The default is 5 minutes and the range is 1-30. Both buttons check the change together with the `conf.d` drop-ins and refuse a result the daemon cannot start with.

The restart signs every browser out. Sign in again and you land on the Firewall settings, where the Confirm banner shows the time left. The tab that applied the change also shows its warnings. If that tab cannot verify the restart, it displays a restart error.

If you do not click **Confirm** before the timer expires, the daemon restores the previous config and restarts again. This protects against locking yourself out by, for example, removing the WebUI port from `tcp_in`.

When the Web UI is unreachable (firewall mistuned, daemon broken), use the CLI escape hatch:

```
csm firewall rollback status
csm firewall rollback confirm
csm firewall rollback revert
```

Rollback state survives daemon restarts: the snapshot and its firewall configuration are saved in the state directory. On startup the daemon checks for a pending rollback:

- If the deadline has passed, it restores the previous config and restarts.
- Otherwise it restores the running firewall configuration and rearms the timer for the remaining window.
- If the daemon refuses to start because the config is invalid, the first start after the deadline still restores the previous config.

If CSM cannot save your confirmation, the timer stays armed. Check the rollback status and confirm again before the deadline to keep the change.

If the previous config cannot be restored when the timer expires, the rollback stays pending and CSM retries it, first after seconds and then at most 5 minutes apart. A failed `csm firewall rollback revert` starts the same retries immediately, even before the deadline.

If the previous config is restored but the restart fails, the rollback is no longer pending, but the unconfirmed settings stay live until CSM restarts. CSM retries the restart on the same schedule until it succeeds, you stop CSM, or you start a new tentative apply.

Backup and store export omit this transient state, so restoring an archive cannot re-arm an old confirmation window.

### CLI confirmation window

`csm firewall apply-confirmed <minutes>` applies the firewall settings from disk and starts a rollback timer. `csm firewall confirm` accepts the current ruleset and engine configuration and cancels that timer.

CSM stops before applying the change if it cannot list the tables or save a complete copy of its own table. If the table was absent, rollback removes the table created by the change.

If the timer runs out, CSM rolls back. CSM restores its own firewall table and saved blocks from the start of the window, then restores the engine configuration. Rollback leaves other tools' rules, including Docker's published ports, untouched.

Rollback does not edit `csm.yaml` or its drop-ins. The rejected settings stay there, and the next daemon start applies them without a timer. CSM logs a warning, and `csm status` and `csm doctor` report the difference until the files match the running settings. Do one of these before you restart the daemon:

- Put the previous firewall settings back in the file.
- Correct the change and run `csm firewall apply-confirmed` again.

CSM also warns if `csm firewall restart` or `apply-confirmed` rejects the saved settings, or if it restores the previous rules after the firewall engine fails to start.

The window also survives a power loss or hard reset: CSM stores the previous rules and the deadline on disk before it applies the change, and settles the window at the next start. If the clock is behind after the restart, the rollback runs at most 60 minutes later. If the copy of the saved blocks is empty, CSM restores the rules, keeps the current saved blocks and allows, and logs a warning.

A confirmation is on disk before the command reports it. If CSM cannot save it, the command fails with the timer already off: run `csm firewall confirm` again, because a power loss could bring the window back.

If the rollback fails, CSM raises a Critical `firewall` finding and retries it, first after seconds and then at most 5 minutes apart, until it succeeds or you run `csm firewall confirm`. `csm status` and `csm doctor` show the error. If it cannot write the saved blocks, for example on a full disk, the current ones stay complete until the retry succeeds.

An older version may have saved every table. If CSM cannot isolate its table after an upgrade, it logs a warning and loads the original snapshot to recover access. This can undo changes to other tables. An empty or incomplete snapshot header leaves the window pending for inspection.

The firewall check uses the baseline from the last successful apply before the window opened. Outside edits still trigger a finding. If the window has no saved baseline, reapply the firewall to restore integrity monitoring.

After rollback, IPv4 subnet changes still work even if the rollback turned IPv6 filtering off. IPv6 address and subnet blocks, allows and DoS exemptions follow the restored ruleset. If CSM cannot list the restored sets, it logs a warning. Reapply the intended configuration to restore IPv6 updates.

While confirmation is pending, CSM skips the firewall apply on SIGHUP, refuses `csm firewall restart` and another `apply-confirmed`, and says what settles the window. Waiting helps only while the rollback is scheduled and can restore the saved configuration. `csm status` and `csm doctor` show a pending window, when it rolls back and why it cannot settle by itself.

This CLI window is separate from the Web UI config rollback above, which uses `csm firewall rollback status|confirm|revert`.

#### Temporary blocks when the window ends

When the window ends, CSM retimes temporary blocks from readable saved state. This includes IPv6 blocks when a restart during the window had disabled IPv6 filtering. A retiming failure logs a warning and releases the hold, so restored timers may still outlast the displayed expiry. Older windows with no saved block snapshot keep their restored timers.

#### If the saved configuration cannot be read

If startup cannot read the saved engine configuration, rollback still restores the kernel ruleset and state, but the window stays pending. You end it in one of two ways:

| You want to | Do this |
|-------------|---------|
| Keep the current state | Inspect the current ruleset and configuration, then run `csm firewall confirm`. Confirmation accepts the current configuration. It does not recover the unreadable settings. |
| Recover the saved settings | Repair the saved configuration and restart the daemon. CSM restores the settings and rebuilds the ruleset with the current blocks. The window ends only once that rebuild applies. |

Removing the saved configuration does not end a recorded window.

Restarts behave as follows while such a window is pending:

- Once the ruleset restore is recorded, later restarts keep the blocks added since. They do not restore the window's start again.
- A missing, truncated or mismatched record makes the next restart restore again.
- An empty or corrupt marker is recorded like any other.
- After such a ruleset-only rollback, a restart applies the configured settings, so the old kernel ruleset does not survive a reboot.

Confirmation or rollback can report a leftover snapshot cleanup error after ending the window. Fix that cleanup error before starting another window.

## Allowlist precedence

The firewall checks an inbound packet in this order:

1. While `drop_ipv4_options` is on, inbound IPv4 TCP packets with IP options are dropped in prerouting, before any of the rules below, infra included. Hosts that support the key report the `firewall.drop_ipv4_options.v1` capability.
2. While `block_forwarded` is on, a source in `blocked_ips` or the blocked subnets is dropped in prerouting unless it is in `infra_ips`, a `protocol_allow` peer, a `tcp_in_allow` source on its port or a Cloudflare address on TCP 80 or 443. See [Forwarded traffic](#forwarded-traffic).
3. The nftables input chain accepts `infra_ips`.
4. It accepts each `tcp_in_allow` source on its declared port. This accept sits ahead of the blocked address, blocked subnet and country rules.
5. It drops sources matched by `blocked_ips` and the blocked subnets.
6. It accepts `allowed_ips` and port-specific allows.
7. It drops sources matched by the country rules.

The drop in step 5 comes before the accept in step 6. An allowlisted address that lands in `blocked_ips` would still be dropped, and so would an address with a port-specific allow. To keep operator allows effective, the automatic block path refuses to add an address to `blocked_ips` when the address:

- is on `allowed_ips`, set by `csm firewall allow`;
- has a port-specific allow, set by `csm firewall allow-port`;
- is in a verified-bot range, built-in or from `reputation.verified_bots`.

CSM skips automatic subnet blocks that overlap verified crawler ranges, built-in CDN edges, trusted proxies or [DoS-exempt ranges](#dos-exempt-ranges). If a distributed crawl's proposed IPv4 /16 overlaps one of them, CSM considers the observed /24s individually. Overlapping /24s and IPv6 /64s do not use up the prefix limit. Single attacking addresses beside a proxy or an edge are still blocked.

While IP auto-response is live, CSM removes overlapping blocks that it recorded as automatic. Manual blocks and older blocks with unproven ownership stay in place.

That gives three levels of protection:

| Entry | Level | What it means |
|-------|-------|---------------|
| `infra_ips` | Hard protect | Never blocked by anything, automatic or manual. Subnet blocks that contain one are refused. |
| `tcp_in_allow` sources | Firm, one port | A block of that source, automatic or manual, takes effect on every other port and never on the declared one. To cut a source off, remove it from the entry. See [firewall.tcp_in_allow](configuration.md#firewalltcp_in_allow). |
| `allowed_ips`, port-specific allows and verified-bot ranges | Soft allow | The automatic block path skips them. An explicit operator deny (`csm firewall deny`, Web UI manual block) still applies. |

Operator commands use a forced block (`BlockIPForce` in the code) that bypasses the soft-allow check.

### Operator block lifetimes

An operator block carries the lifetime the operator chose. The block list identifies the CLI or Web UI as its source.

| Action | Lifetime |
|--------|----------|
| `csm firewall deny` | Never expires. |
| Web UI permanent block | Never expires. |
| Web UI 24 hour block | Expires in the firewall and takes its threat-database evidence with it, so the address does not keep scoring as malicious after the block is gone. |

The Web UI 24 hour action refuses to shorten a permanent or longer block. Unblock explicitly before changing its lifetime.

Undo of a bulk block or unblock restores each saved source and original deadline, including permanent blocks, and never extends an expired block. A later operator decision supersedes the older undo action. Undo skips an address if newer threat evidence has replaced the record it would change. If the evidence changes while the firewall applies the undo, CSM reports the partial change and keeps the new evidence.

A bulk whitelist skips an address if its firewall block, allow rules or threat evidence have changed during the operation. If the firewall refuses the allow rule, CSM keeps the threat evidence and tries to put back the previous block. If the whitelist succeeds but clearing subnet history fails, the page shows a warning and still offers Undo.

Undo of a bulk whitelist removes only the allow rule that whitelist added. It restores the address's earlier block and an earlier whitelist entry with its end, and leaves other allow rules in place. It skips an address that was blocked since, or whose allow rules or whitelist entry changed since, and names it in the warning.

Blocking a subnet that CSM already blocks automatically replaces its confirmed automatic blocks with one operator block. It keeps the longer remaining lifetime. A permanent block stays permanent. Unbanning an address inside the subnet or lifting the old automatic block leaves the operator block in place. If an earlier request still appears automatic, repeat it.

For operator subnet blocks, the legacy firewall audit and the action log show the remaining lifetime on success, including after a retry. Permanent blocks have no duration. On failure, only the action log records the attempt and shows the requested duration.

With `firewall.ipv6` off, CSM refuses IPv6 subnet block requests even when it has a saved block for the same range.

### Targets CSM refuses to block

CSM refuses these targets as a safety measure:

| Block | Refused targets |
|-------|-----------------|
| Single address | Loopback, unspecified, link-local, multicast and the limited broadcast address. |
| Subnet | The default route, and the unspecified or broadcast address as an individual address. |
| Subnet | A range that overlaps loopback, link-local or multicast ranges. |
| Subnet | A range that overlaps infrastructure addresses (resolved infra hostnames included), host interface addresses, full-IP allows or port-specific allows. |

The default route is forbidden to prevent operator lockout. The kernel drops multicast and limited-broadcast sources before the input chain. Other ranges that contain the unspecified or broadcast address, such as `0.0.0.0/8` or `240.0.0.0/4`, remain blockable.

When an allow makes CSM refuse a subnet block, remove the allow or narrow the CIDR before applying the block.

CSM records every one of these safety refusals as refused in the action log, for subnets as for single addresses. Invalid targets and storage or kernel errors remain failures. [How refusals are handled](#how-refusals-are-handled) has the finer rules.

## Auto-response interaction

Automatic blocks go through the firewall engine, so they need `firewall.enabled: true`. Before it applies one, the engine consults two policy hooks: the verdict callback and the dry-run switch.

### Verdict callback

When `auto_response.verdict_callback` is enabled, the engine POSTs a signed JSON request to the panel. It does so after local validation and the infra-IP safety checks. The panel can:

- downgrade the block to `allow`, which leaves an audit record only;
- attach `tenant_id` for downstream correlation;
- add a note.

When a secret is configured, CSM rejects unsigned callback replies by default. CSM fails open on hook errors. In dry run, admission also asks the panel about each block it forecasts. Admission is the part of auto-response that decides whether an automatic block goes ahead.

The wire contract is in [verdict callback contract](verdict-callback-contract.md).

### Dry run

When `auto_response.dry_run` is true or absent (the safety default), the automatic block call, `BlockIP()`, skips the automatic IP mutation. Manual firewall block commands bypass dry run. Target protections still apply.

When admission forecasts blocks in dry run, it keeps a limited number of them as examples of what it would have blocked. A forecast becomes an example only if it was saved and passed the capacity checks. A dry-run outcome from the older blocking path alone does not guarantee an example.

After a policy change, check `automation.auto_response_dry_run` in `csm status --json` while the daemon is running. Manual blocks also appear in the firewall's block list and audit log. See [Auto-response - Dry-run safety default](auto-response.md#dry-run-safety-default).

## Incident auto-block escalation

An incident can request a block more than once. CSM requests a new block whenever the previous one has lapsed and the incident is still active and still receiving qualifying findings. An attacker who keeps going past the expiry is blocked again, and each request lasts longer than the last:

| block | lifetime |
|-------|----------|
| first | `auto_response.block_expiry` (24h by default) |
| second | 7 days |
| third and later | 30 days |

An address with [customer standing](auto-response.md#customer-standing) gets the first lifetime every time.

The 30-day block is re-requested each time it lapses while the incident stays active. A ladder from an older build that holds a permanent block keeps it. Concurrent findings still collapse into one firewall call. A declined or dry-run request is not recorded, so it can retry.

Incident and spray blocks need a finding that identified the address as a threat within the past two hours. The age starts at observation. If the evidence expires before the request, the next qualifying finding can still trigger the block.

### Lifetimes under admission

The lifetimes in the table are what the older blocking path applies. Admission follows its own rules:

- Each path keeps its own lifetime, at most 30 days or `auto_response.block_expiry` when that is longer. Dry-run forecasts show these lifetimes.
- Lifetimes longer than `auto_response.block_expiry` stay with the older path while admission previews them. The 7-day second block of an incident is the exception: admission applies it.
- An unknown outcome that outlasts `auto_response.block_expiry` is checked once that time has passed since the block was reserved, and frees its slot when nothing of it remains. Shortening the lease brings this check forward. If the firewall still holds the block, recovery checks again at its original expiry.
- When a block might have evicted another admission block, early retirement releases only the new block's slot. The earlier block stays claimed until its own expiry.
- When several requests for one address wait together, the block lasts as long as the longest request admission applies. A request it only previews never lengthens the block.
- A retry keeps its earlier expiry unless customer standing limits it to a shorter block. The incident records the expiry the firewall applied.
- It does not turn a non-positive lifetime into a permanent block.
- The older path never lengthens a block that admission applied while it stands.
- With `permblock` on, admission can extend a repeat offender's next block to 30 days if the episode permits the full extension. When the long-block slots are full, or the address has customer standing, the ordinary expiry applies.

### When the ladder resets

The ladder survives restarts and quiet intervals while the incident remains active. After a restart, the next rung waits for a new finding that identifies the address as a threat. An advisory that only mentions the address cannot advance the ladder on its own.

Closing the incident resets the ladder, whether an operator closes it or the stale-incident sweep does. A later recurrence starts at the bottom and does not inherit a months-old episode. A pending block callback cannot restore the old ladder after that close.

### Blocking from the incident view

The incident view carries a Block button whenever the incident has one unambiguous source address. Mixed-source or truncated timelines without an address in the correlation key do not offer a block target.

The button asks for confirmation and blocks permanently. It notes the block on the incident timeline as `operator_block`. It also settles the ladder, so the automatic hand-off does not re-request a block for an address the operator just blocked.

### Blocking through the API

The block API accepts an optional `incident_id`.

- An invalid, unknown or address-mismatched incident ID does not prevent the firewall block, but does not change the incident.
- Refreshing an existing temporary block does not advance the escalation rung.
- Blocks recorded on closed incidents remain audit actions and do not restart the ladder.

## Lockout warnings

Config validation warns when an enabled firewall would cut off the management plane. These are warnings and never block a save or a start. Fronting the Web UI with a reverse proxy or reaching it over a VPN are legitimate reasons to leave the port out of `tcp_in`.

`csm doctor`, daemon startup and the Web UI save path all run the Web UI port and restricted port checks below. The Web UI returns each warning once. The sshd and open connection checks run in fewer places; see their sections.

### Web UI port not open

CSM warns when the enabled Web UI port is missing from `tcp_in`. With IPv6 filtering enabled it also warns when the port is missing from an explicit `tcp6_in` override. An empty `tcp6_in` inherits `tcp_in`.

A port opened by the passive FTP range or to a usable source in `tcp_in_allow` does not trigger a lockout warning.

### Restricted port reachable from nowhere

CSM warns when a `restricted_tcp` entry also appears in an effective public TCP allow list, but no usable `infra_ips` are configured.

The restricted list filters ports from `tcp_in` and `tcp6_in`. Infrastructure addresses and usable `tcp_in_allow` sources can still connect. CSM warns separately if the passive FTP range opens a restricted port to the public.

### sshd port not open

CSM warns when the inbound TCP policy would drop new connections to an SSH listener. A port in `restricted_tcp` can still be unreachable even if it appears in `tcp_in` or `tcp6_in`.

The shipped `csm.yaml` lists 22 in `tcp_in`. A config that omits `tcp_in` falls back to a list without 22. For public SSH on a custom port, include it in the public list for each listening address family.

This warning compares the configured port policy with the SSH listeners on the host. Check saved `allow-port` entries separately. The check runs in `csm doctor`, `csm validate --deep` and the Web UI firewall save.

The check reads the sshd configuration as follows:

- Every `Port` directive counts, including ones in `Include`d drop-ins under `/etc/ssh/sshd_config.d/`.
- For an SSH port in `restricted_tcp`, an infrastructure address must match a listening address family. CSM treats infrastructure hostnames as potentially reachable over either family.
- A usable `tcp_in_allow` source in either listening family is sufficient for that SSH port.
- `AddressFamily` and `ListenAddress` limit the check to the IP families sshd exposes.
- Loopback-only listeners do not count, because the inbound firewall always accepts loopback traffic.
- Hosts with no sshd config get no warning.

### Connections open now

CSM warns when a TCP connection that is open on the host would be refused as a new connection under the configured policy. This covers what the config cannot name: the listen ports of a proxy such as haproxy, a container that reaches a service on the host, and the ports this host dials on its backends.

Each warning names one port, the number of open connections and up to three peers. The key to edit depends on the direction:

| Open connection | Open the port in | Or, for chosen addresses only |
|---|---|---|
| A client to a port on this host | `tcp_in`, or `tcp6_in` when it is set | `tcp_in_allow` |
| A client to a port in `restricted_tcp` | | `infra_ips` or `tcp_in_allow` |
| This host to another host | `tcp_out`, or `tcp6_out` when it is set | `tcp_out_allow` |

For a container that reaches a service on the host, list the container network as a source in `tcp_in_allow`.

The check runs in `csm doctor`, `csm validate --deep` and the Web UI firewall save. Run it before the first firewall start, while the host carries traffic. It sees only connections open at that moment. Short connections can go unnoticed. For idle services see [HAProxy ports](#haproxy-ports). A session opened before a policy change can still work even when it cannot reconnect.

CSM infers direction from the local listeners in each Linux TCP table. IPv4 clients on dual-stack listeners use IPv4 policy. Without a matching listener, CSM treats the connection as outgoing. A passive FTP transfer is an exception when the same addresses have a control session on port 21 or 990 and the local data port is open to that client. A closed listener or a custom FTP control port can make direction ambiguous.

A warning that names `country_block` cannot be fixed by opening the port: review the country policy. A peer under a saved address or subnet block is never listed. The block is deliberate, and its connections stay open until they time out. The check uses saved state and local country files in [firewall order](#allowlist-precedence). It does not predict rate limits.

What the check takes into account:

- Saved allows count: `csm firewall allow` and `allow-port` entries, the addresses resolved for hostnames in `infra_ips` and `dyndns_hosts`, and the Cloudflare ranges on ports 80 and 443 while Cloudflare is enabled.
- A hostname in `infra_ips` counts only through its saved addresses. Before the first firewall start there are none, so a peer covered only by a hostname is still listed.
- Traffic between two addresses of this host is skipped, because the firewall accepts the loopback device.
- IPv6 connections are skipped while `firewall.ipv6` is off.
- Outbound mail ports under `smtp_block` are judged per user. See [Outbound mail restriction](#outbound-mail-restriction).
- A port published by a container is forwarded past the port lists, so its clients are not listed.
- UDP is not checked.

### HAProxy ports

For a running packaged `haproxy.service`, the same checks read the configuration files named by the root process. They can warn even before the first client connects. They skip containers and other units. The files on disk may differ from the running configuration until HAProxy reloads.

- A `bind` warning names a listening port missing from `tcp_in` or `tcp6_in`. CSM skips deliberately private ports in `restricted_tcp` and ports with a source rule for a listening family, including saved TCP port permissions and Cloudflare web access.
- A `server` or `server-template` warning names a backend port missing from `tcp_out` or `tcp6_out`. A literal address is checked against `tcp_out_allow`. CSM does not resolve hostnames. For names it accepts any matching destination rule or open port in a possible managed family. A family prefix such as `tcp6@` limits the check to that family.

IPv6 wildcard listeners follow the host default unless the bind specifies `v4v6` or `v6only`. A warning about an open connection takes precedence for the same port and direction.

CSM skips loopback, Unix sockets, UDP, disabled sections and servers, conditional branches, addresses that depend on environment variables and bind ranges wider than 64 ports. It checks fixed forwarding ports only. A server without a port inherits the client's port. The `port` option on a server or `default-server` selects a check port.

### Egress

`tcp_out` is default-drop as well and ends in a TCP reset. A host whose policy omits a port it dials does not lock an operator out. It goes silent: every heartbeat, finding delivery or intel lookup fails at once with "connection refused". That reads like the far end being down, while the host looks healthy locally.

If connection tracking starts with the firewall, CSM lets an open TCP session send data on any port. This keeps SSH sessions waiting for command output alive. New connections still need a listed port, and `smtp_block` still applies. Inbound policy stays the same. An older connection this host opened may have to wait until this host sends data.

The same validation pass therefore warns when an enabled firewall's outbound policy would refuse a connection the daemon itself needs. It checks three groups of ports.

#### Configured outbound endpoints

CSM checks the port of every enabled outbound endpoint in the config against `tcp_out`:

- `alerts.email.smtp`
- `alerts.webhook.url`
- `alerts.heartbeat.url`
- `alerts.audit_log.syslog.address` (tcp and tls transports)
- `auto_response.verdict_callback.url`
- `reputation.rspamd.url`
- `reputation.upstream.url`
- `reputation.report.targets[].url`
- `reputation.central.set_url`
- `signatures.update_url`
- `signatures.yara_forge.download_url`
- `advisories.url`
- `sentry.dsn`
- `updates.github_api_url`

HTTP endpoints use their explicit numeric port, or the scheme default when the port is omitted. SMTP and TCP/TLS syslog addresses also accept TCP service names, matching their dialers.

Disabled features are skipped. So are loopback destinations, which the output chain accepts ahead of any port rule.

#### Built-in HTTPS endpoints

Port 443 is checked once for the built-in HTTPS endpoints: threat feeds, AbuseIPDB, MaxMind, YARA Forge, AI-crawler range feeds and the release check. Dropping it silences all of them at once.

#### Declared ports

Every port under `firewall.required_tcp_out` is checked. That list is a declaration and is never added to the policy. A conf.d fragment owned by an integration can state the ports its service needs. `csm doctor` then reports when the effective policy drops one, and the operator does not have to discover it from a silent node.

The check runs against the merged `tcp_out`, so any config layer that permits the port satisfies the declaration.

This catches the daemon's own egress and whatever has been declared. For other processes see [Connections open now](#connections-open-now) and [HAProxy ports](#haproxy-ports). An agent that ships its own conf.d fragment should declare its ports under `required_tcp_out` there.

#### Mail ports under `smtp_block`

`smtp_block` installs per-user accepts for the mail ports ahead of the port rules, and those ports never get a port rule of their own. This holds without an outbound port list too.

- The daemon runs as root, so its alert mail gets no warning when `tcp_out` omits a port that `smtp_block` still lets root reach.
- A port declared for another service still warns under `smtp_block`, because a port declaration cannot prove that service's user is allowed.

#### IPv6 egress

- When IPv6 is managed, an explicit `tcp6_out` is checked separately. An empty one inherits `tcp_out`, and the single warning covers both families.
- When only the IPv6 lists are set, IPv4 egress is accepted wholesale and the warning names `tcp6_out`.
- A literal IPv4 or IPv6 destination is checked only against its own family.

## Value validation

Unlike the warnings above, these are errors, because the value cannot do what the operator meant:

- A port outside 1-65535 in any port list, including `drop_nolog` and the passive FTP range.
- A passive FTP range that ends before it starts.
- A `country_block` entry that is not a two-letter ISO code.
- A `port_flood` entry with an out-of-range port, a protocol other than `tcp` or `udp`, or a non-positive hit count or window.

Two enums elsewhere get the same treatment, because the code that reads them falls back to a default branch on an unrecognized value and does not fail:

- `reputation.central.action`. Without the check, an unrecognized value becomes a challenge policy.
- `incidents.*.block_at_severity`, which accepts only `high` or `critical`. Without the check, anything else silently disables incident blocking.

## Local port locks

`firewall.local_port_locks` limits which local users may open new TCP connections to a port on this host. Each entry is `PORT:user,user`. Root is always allowed. Other users get a connection reset. Connections to other hosts on the same port and connections already open are not affected.

```yaml
firewall:
  local_port_locks:
    - "8080:www-data,stalwart"
```

Use it for a service that trusts what local clients tell it, such as a mail server that takes the webmail client's address from a forwarded header. List only users that run no site code: a PHP pool running as a listed user can connect too.

A user name that does not exist is reported at startup and skipped. The port stays locked to the others.

The status page and `csm doctor` read the locked ports from the running daemon after successful installation. Unapplied changes, failed replacements, and live rules that do not match the installation do not count as protection.

## Infrastructure IP DNS guard

Hostnames listed in top-level `infra_ips` or `firewall.infra_ips` are resolved every 5 minutes. Their current addresses feed the guard that keeps infrastructure addresses out of automatic blocks.

Use an address, a CIDR range or a hostname. A hostname can end in a numeric label. Entries such as `/32` and `192.0.2.1-9` protect nothing and do not count as access to restricted ports in lockout checks.

A range of prefix length 0, such as `0.0.0.0/0` or `::/0`, covers every address of its family. No address in it can be blocked and the firewall accepts all of them on every port, so CSM treats such an entry like an invalid one.

`csm validate`, `csm doctor` and daemon startup warn about invalid entries. Settings refuses invalid entries in the top-level `infra_ips` list. An invalid `firewall.infra_ips` entry only raises a warning when you save firewall settings.

If a hostname stops resolving, the daemon keeps the last known addresses protected. It raises one `infra_ips_unresolvable` Warning when a lookup fails more than 10 minutes after the last success. If no lookup has succeeded, it counts from the first failure. On recovery, the daemon protects the returned addresses and can warn again on a later outage.

## DoS-exempt ranges

You can declare IP ranges that bypass three DoS meters: the new-connection rate meter for their IP family, the IPv4 concurrent connection limit and the mail-port flood meters. This prevents false-positive throttling and subnet auto-blocks for carrier CGNAT pools or mail-provider egress.

| Key | Ranges |
|-----|--------|
| `firewall.dos_exempt_ranges` | Your own CIDRs. |
| `firewall.dos_exempt_known_mail_providers` | Google and Microsoft mail ranges. On by default. |

See [Configuration - firewall.dos_exempt_ranges](configuration.md#firewalldos_exempt_ranges).

### What exempt sources bypass

Sources in the exempt set skip three categories of metering:

| Meter | What an exempt source skips |
|-------|-----------------------------|
| **Connection rate-limit** | The new-connection rate meter (configured via `conn_rate_limit`) does not apply for the source's IP family. |
| **Concurrent connection-limit** | The IPv4 concurrent connection cap (`conn_limit`) does not apply. |
| **Mail-port flood meters** | The `port_flood` rules on TCP 25, 465, and 587 do not apply for the source's IP family. |

Subnet auto-block (spray, ASN-crawl, and netblock escalation) respects the exempt set too:

- It skips any subnet block whose CIDR intersects an exempt range.
- It leaves exempt IPs out of the per-subnet threshold count, so they cannot push a subnet over the netblock limit.
- Dry run leaves existing subnet blocks in place. With IP auto-response enabled and live, CSM removes overlapping legacy blocks at startup and at the start of each auto-block cycle.
- When admission runs the firewall outside dry run, it checks verified range blocks about once a minute. It tries to remove each overlapping block. If several removals fail, `retirement_error` in status shows the first failure from that check. See [Subnet blocking](auto-response.md#subnet-blocking).

Manually created blocks and subnet blocks with unproven ownership stay in place even if they overlap an exempt range.

### What exempt sources do not bypass

These protections remain in force regardless of exempt status:

| Protection | Why it still applies |
|------------|----------------------|
| **Manual blocks** | `csm firewall deny <ip>` and `csm firewall deny-subnet <cidr>` go through `BlockIPForce`, which bypasses the exempt check. An IP or range that is both exempt and manually blocked is still dropped. |
| **SYN flood protection** | The SYN flood meter is not affected by the exempt set. |
| **UDP flood protection** | The UDP flood meter is independent of the exempt set. |
| **Country blocking** | Country CIDR blocks apply unconditionally. |
| **Port policy** | `tcp_in`, `tcp_out`, and `restricted_tcp` port rules are not modified. |

Rule order makes this work. The nftables input chain evaluates `blocked_ips` and subnet blocks before the DoS-meter rules. A manual block inside an exempt range therefore still drops the traffic: the packet hits the block before it reaches the meter that exempt sources bypass.

### Dynamic mail-provider ranges

When `dos_exempt_known_mail_providers` is true (the default), the daemon resolves Google and Microsoft outbound mail ranges at startup. It pushes them into the firewall exempt sets before the first rule application.

CSM discovers the ranges from the providers' published SPF records (the Google and Microsoft mail SPF roots), so they track provider changes without a CSM update.

- The ranges are cached on disk, so the previous set is available immediately on subsequent starts.
- A built-in snapshot is used if the cache is missing or the first live refresh has not completed.
- The cache is refreshed every 12 hours.
- If a refresh fails or the nftables reapply fails, the previous overlay is preserved unchanged.

## Stalwart bans

On a host whose mail server is Stalwart, Stalwart keeps its own list of banned addresses. CSM lifts Stalwart's automatic bans of one address when that address is:

- unblocked or allowed in CSM, or its block is undone;
- unbanned from a hosting panel;
- allowed through a hostname in `dyndns_hosts` or `infra_ips`. An allow through a hostname counts the same as an operator allow.

CSM does this through the Stalwart API key from `csm stalwart setup`. The lift runs in the background, so the unblock never waits on Stalwart.

| Entry in Stalwart | What CSM does |
|-------------------|---------------|
| A ban Stalwart made on its own, for failed logins, failed recipients, loitering or port scans | Lifts it and writes it to the [action log](action-log.md) as `operate.clear_stalwart_ban`. |
| A block made by hand in Stalwart, or a ban with any other reason | Leaves it. The daemon log says so. |

A flush and a subnet removal leave Stalwart's list alone.

### When a lift fails

A lift that fails is written to the daemon log, which names the address Stalwart may still refuse. It is also written to the action log when it got as far as the delete.

Every unblock ends with Stalwart reloading its ban list, also when no ban was left to lift. Unblocking the address again therefore retries a ban that Stalwart still lists, and finishes a lift whose reload did not happen. Until then Stalwart can keep enforcing a ban that is gone from its list.

## Clearing a stale local threat score

Run `csm firewall forget <ip>` as root against the running daemon to clear one address's accumulated local threat score.

The command accepts exactly one IPv4 or IPv6 address, including equivalent IPv6 spellings. It rejects CIDRs and extra arguments. There is no dry-run option.

The command clears equivalent stored spellings together and reports their highest score and total event count. Forgetting an IPv6 address also forgets the spam evidence of its /64 network, and the reply names that network.

Blocks, allow lists, whitelists and raw event history remain intact.

New findings immediately start a fresh scoring record, even if they arrive while the command runs. The command does not suppress findings about the host's own address.

Persistence is attempted immediately but remains best effort. A success reply confirms removal from memory, not durability across a restart. Check the daemon logs for attack database write failures if an old score returns after restart.

Attack statistics and event queries use the daemon's state database or its configured attack database directory. If neither is available, they do not read event files from the working directory.

## Ruleset integrity check

Integrity checks compare the live rule structure with the snapshot CSM captured after it last applied the firewall. Dynamic set membership does not affect this comparison.

Editing or rehashing configuration alone never approves a changed ruleset.

A failed snapshot capture reports a monitoring gap. After correcting `nft` availability, re-apply the firewall to restore its baseline.

## Startup failures

### The firewall does not apply

CSM tries to initialize and apply an enabled firewall up to three times, with one-second and two-second delays between attempts. Each attempt builds a fresh atomic transaction. A failed apply keeps the previous kernel rules in place. The retry delays stop when the daemon shuts down.

If all attempts fail, CSM continues monitoring but reports degraded health:

- `/api/v1/status` and `csm status --json` expose `automation.firewall_enabled: true`, `firewall_managed: false`, and `firewall_startup_error`. The error remains available for the lifetime of that process.
- `csm doctor` reports a failed firewall check and a recovery step.

To recover, inspect `journalctl -u csm.service`, correct the reported configuration or nftables permissions problem, and restart `csm.service`. A successful startup clears the error and enables the firewall-dependent services.

Disabling the firewall deliberately does not degrade health. See [Turning it off](#turning-it-off) for the rules that stay behind.

### The state file cannot be read

If the firewall state file cannot be read at startup, CSM sets it aside and starts without it:

1. It renames the file to `state.json.unreadable-<UTC time>` in the same directory, with a numbered suffix if needed, before anything can replace it.
2. It starts without the blocked and allowed addresses the file held.
3. It raises a Critical `firewall_state_unreadable` finding. This startup alert bypasses the finding queue and finding suppression rules.
4. `csm doctor` fails its `firewall state` check, naming the kept file, until the next restart. `automation.firewall_state_set_aside` carries the same path.

Review the kept file and add back the entries that must stay.

If the file cannot be renamed or synced, startup fails without retrying, even if installing the base rules also fails. What happens next:

- A running CSM ruleset stays in place with its blocks.
- After a reboot, CSM installs its base rules without saved blocks, allows or port exceptions.
- The failed engine does not adopt replacement state or resume management when storage becomes readable. Correct the storage problem before restarting CSM.

A running engine behaves differently from a starting one. It keeps its known state across an unreadable rewrite, including failed saves, and writes that state back when storage accepts a later save.

<a id="mutation-failures"></a>

## When a firewall change fails

Firewall changes save their intent before they change kernel rules. A failed atomic kernel transaction restores the previous state.

- Failed writes and rollbacks return errors and write no success audit record.
- Expiry cleanup logs the failure and retries on a later pass.
- DNS refreshes also retry failed removals.

If a command reports an error, check which steps took effect before retrying.

### Pending audit records

An audit warning means the firewall change took effect. Do not repeat it. A bulk command counts the affected addresses as successes and warns once for the batch. If a separate step such as clearing block history fails, CSM reports that error too.

When a file import stops partway through, the totals and any audit warning cover the batches the daemon confirmed.

The same applies to Undo in the Web UI. A pending audit does not keep the undo entry open. If CSM cannot read back a bulk block to save its undo information, the blocks still count and the page explains why Undo is unavailable.

### Unconfirmed durability

An unconfirmed-durability error means the replacement is visible on disk, but storage did not confirm that it survives a power loss. For kernel changes, CSM attempts to restore the previous state before it returns the error. A failed rollback is reported as well.

To recover:

1. Correct the storage problem.
2. Inspect the saved state and live rules.
3. Repeat the intended operation, or run `csm firewall restart` to apply the saved state.

### Actions with an uncertain outcome

If the kernel does not answer in time, CSM keeps the change open until it can compare the saved state with the live rules. For an address undo it checks both blocks and allows, including the time left on a block. CSM checks every ten minutes. `csm firewall restart` applies the saved state and settles open changes. CSM never replays a journal entry.

`csm firewall actions` lists the open changes with their IDs. The production daemon does not run the [durable firewall action service](#storage-contract-preparation), so `csm firewall actions resolve <id> applied|rejected [note]` returns `durable firewall actions are not active`.

### Undoing a firewall change

`csm action undo <id>` puts back what one block, unblock, allow or range change replaced. Find the ID with `csm actions`. Check the recorded change with `csm action show <id>`.

- Restored blocks and allows keep their original end times. Address blocks follow the firewall clock. Temporary allows follow the system clock.
- If a new block displaced another address, its old block returns only while still due. CSM leaves that address alone if it is blocked, allowed or protected, or if CSM recorded a later decision for it.
- Port allows are saved at once and take effect after `csm firewall restart`.
- Undo later changes first. Each undo gets its own ID. Undoing that ID counts as a new decision.
- A pending audit warning means the undo took effect. Do not repeat it.

CSM refuses an undo if the target has changed, the change has ended or the history needed to check it is missing. It also refuses to restore a block on a protected address or exceed a deny limit.

A flush or ruleset apply cannot be undone. For an automatic response in the admission ledger, release the address with `csm firewall remove`.

## Details

This section is reference material: exact rules, edge cases and rare failure modes.

### How refusals are handled

- Protected targets are refused before timed-block lifetime checks.
- Subnet dry-runs validate the target before reporting a proposed block.
- Manual requests also record safety refusals when durable action tracking is enabled.
- Refusing to lengthen a block leaves the prior temporary block and its expiry unchanged.
- Legacy entries for protected addresses survive reloads and can still be unblocked.
- WAF attacker reports for link-local addresses stay visible. They advise investigating the traffic source, not a block that CSM would refuse.

### Allow sources

Removing one allow source preserves any other active source for that address. Threat-page allows keep the Whitelist label. The action log records the Web UI as the actor.

Every 10 minutes, CSM removes expired temporary allows and timed range blocks from the firewall. Other firewall changes in between do not affect this.

While `cloudflare.enabled` is on, a firewall restart or reload keeps the Cloudflare ranges in place. At startup, CSM accepts the last downloaded ranges until the first refresh completes. After you turn it off and restart the daemon, a block of a Cloudflare address also stops its web traffic, and CSM no longer reports ports 80 and 443 as still accepted.

When a hostname in `dyndns_hosts` or `infra_ips` moves to a new address, CSM removes the allow for the old one. An address that another listed hostname still uses stays allowed.

CSM looks hostnames up every 5 minutes, and right after `csm firewall restart`, `csm firewall apply-confirmed` or a rollback, for at most 60 seconds in all. If lookups hang and the time runs out, the next round continues with the hostnames that are left.

After a restart, CSM also removes saved addresses that no listed hostname uses any more, including those of hostnames you took out of the configuration. It waits until every other listed hostname has resolved once, because two hostnames may share an address. A hostname that never resolves therefore keeps old addresses allowed: correct it or remove it from the list. A failed lookup never removes an address.

Without a daemon restart, a hostname you take out of the configuration loses its access in the first round after `csm firewall restart` or `csm firewall apply-confirmed`. An address saved before the last daemon start still waits as above. If an unconfirmed change is rolled back, the hostnames of the previous configuration apply again.

### How ranges are merged

CSM merges overlapping, nested, duplicate and adjacent ranges for the kernel, including IPv4 and IPv6 ranges ending at the last address. This applies to the infrastructure, country, Cloudflare, DoS exemption and blocked subnet sets.

CSM lists and restores an admission subnet block only after confirming its range in the firewall. An operator can block the same range while an interrupted admission attempt awaits recovery.

Stored subnet entries keep their own source and expiry. If a wider block expires first, a narrower block stays in force until its own expiry. Removing or expiring one entry rebuilds the remaining coverage in an atomic transaction.

### Blocks held back at startup

The admission ledger is the record admission keeps of each automatic response attempt. Before CSM restores blocks at startup, it asks the ledger about every block that an automatic response attempt wrote. The same check runs after a confirmation window restores its saved blocks.

| Attempt recorded in the ledger | What CSM does with the block |
|--------------------------------|------------------------------|
| Still running | Marks the block unverified and holds it back from the kernel. |
| Ended unknown | Marks the block unverified and holds it back from the kernel. |
| Ended unknown and recovery confirmed it absent at its lease check or expiry | Marks the block unverified, holds it back, then removes it from the saved state. |
| Failed | Marks the block unverified, holds it back, then removes it from the saved state. |

Saving can fail at either step:

- If the unverified mark cannot be saved, the block still stays out of the kernel, but views can list it until a later save succeeds.
- If the removal cannot be saved, the block stays held back and the next start removes it.

Firewall views omit a held-back block once its mark is saved. Firewall and threat views omit unverified addresses, including duplicate spellings. When firewall state exists, threat views use it alone for block status. Legacy tracking entries cannot make held-back blocks appear enforced.

#### If the ledger cannot be read

A ledger that is missing its admission queue state counts as unreadable. With an unreadable ledger:

- Eligible blocks are restored as before, and existing unverified marks are kept.
- None of those automatic blocks is evicted to make room for a new one.
- `csm doctor` warns until a restart reads the ledger. `automation.firewall_ledger_error` carries the reason.

### Replacement at the temporary limit

When the set of temporary blocks is full, a new block can replace an existing one. Which blocks it may replace depends on who asks and on the origin each block recorded.

New timed automatic blocks record their origin explicitly. Operator blocks and operator undo do not acquire that origin from their reason text. Older unstamped rows keep unknown origin.

| New block | What it may replace |
|-----------|---------------------|
| Automatic | Only blocks that recorded an automatic origin. It never replaces an operator's temporary block or a block of unknown origin, and is refused when only those remain. |
| Automatic, through admission | A block that recorded its origin, when the new block has a higher priority. Never a block of unknown origin. |
| Operator | Blocks that recorded an automatic origin, and also an operator's temporary block or a block of unknown origin. |

An automatic alias of an operator block keeps that operator protection and the longer lifetime.

Blocks that an automatic response attempt wrote are never evicted to make room, whether the ledger can be read or not. An operator block that finds the temporary limit reached only because of them is added above the limit.

#### What counts toward the limit

In the rules below, a row is a block in the saved state and an element is its entry in the kernel's blocked set.

- Rows of an address family without a blocked set neither fill the temporary limit nor become replacement victims. Turning off IPv6 filtering therefore does not make saved IPv6 blocks refuse a new temporary block.
- Checking the limit does not remove blocks.
- Dry runs and allowed verdicts keep existing blocks, even when the limit would require a replacement.

At the temporary limit, replacement uses the same live set image as the limit count:

- A saved row without an element in the live set cannot free a slot.
- When no replaceable row has an element, the new block is refused.
- If a complete image cannot be read, the saved rows remain the fallback.
- The element must belong to the address's own family. An IPv4-mapped key in the IPv6 set does not prove that an IPv4 block is present.

### The firewall clock

Temporary IP blocks use a firewall clock that counts elapsed time and never moves backward.

- Setting the system clock back does not add that step to block lifetimes.
- A forward step can shorten restored blocks.
- While the firewall clock leads system time, new blocks show expiry times that much later. Elapsed time alone does not close the lead, but a later clock correction can.
- After a boot whose clock is far ahead of the saved time and not synchronised, only elapsed time counts until it is synchronised, or for the first minutes after boot at most. A wrong clock at boot therefore ends no temporary block. A block placed during that wait keeps its full length. After the wait, `csm action undo` uses the adjusted deadline. Web UI bulk Undo refuses a block placed during the wait. When the wait is over, blocks that expired while the host was down are lifted. The service starts after `time-sync.target`, so on a host that enables `systemd-time-wait-sync` or `chrony-wait` it also waits for those.
- An address whose block expired while the host was down is blocked again on its next attack.
- `csm store reset-clock` is the only thing that sets the clock back. See [Resetting the saved clock](cli.md#resetting-the-saved-clock).
- The journal reports the first lead greater than one second once per firewall start.

#### The clock checkpoint

`lease.json`, beside the state file, stores the firewall clock reading, boot identity and time since boot. CSM attempts to save it after each successful ruleset install. It also saves it before a new temporary block changes state or kernel rules.

| Start | Where the clock resumes |
|-------|-------------------------|
| Restart on the same boot | No earlier than the saved time plus the time elapsed since that checkpoint. |
| After a reboot | No earlier than the saved time alone. A reboot supplies no proof of elapsed time from the previous boot. |

The current wall clock and the admission ledger's saved clock can move the resumed time forward.

| Checkpoint problem | Result |
|--------------------|--------|
| The checkpoint is unreadable or damaged | CSM logs a warning. Restoration uses the remaining clock bounds. |
| A save fails after ruleset installation | CSM warns and does not remove those rules. |
| A save fails before a new temporary block | CSM refuses that block with an error. |

Older CSM versions ignore the checkpoint. If system time still trails the firewall clock at downgrade, saved temporary blocks can be restored for longer by that remaining lead.

### Storage contract preparation

Only tests attach the durable firewall action service to the engine. This section describes the service under test. Production activation, reader cutover, migration, restore and downgrade remain open.

#### What an action records

- Before it changes the kernel, a firewall action records the actor, the source, the linked finding or incident, and the complete before and after state.
- Pending intent is separate from committed state.
- Recovery verifies target identity and expiry before it records an outcome. It does not blindly replay a mutation.
- Repeated request IDs reuse the original action and its admission accounting.
- Audit delivery retries use the same action ID.
- Typed undo checks that the affected targets still match the recorded result.

A conditional lift removes a verified legacy block only while its saved row still matches the decision. An ambiguous address, an admission-owned block or an open confirmation window prevents removal. A lift keeps the address's failure history. Under durable tracking, it records a lift and verifies the blocked address sets for both families.

#### Recovery and operator resolution

The production daemon skips durable action recovery at startup and on each maintenance tick. Only tests attach the service that enables these checks.

With the service attached, the daemon checks pending actions before applying the firewall and retries on each maintenance tick. Pending actions block further changes. If the firewall fails to apply, the daemon can still list and resolve pending actions. Retrying firewall setup after resolution requires a daemon restart.

The list shows each pending action and its ID. Only actions still marked `unknown` accept an operator decision. Resolution checks the kernel again. If the evidence proves the outcome, it takes precedence. Otherwise the service records the operator's decision (`applied` or `rejected`) and optional note for the action log.

A storage error while saving kernel evidence stops resolution. The engine also reports a failure to refresh committed state even if it saved the outcome.

#### Mail login spray blocks

Mail login spray blocks keep their eviction priority through restart, durable batches and undo. Undo restores the original expiry. An operator replacement does not inherit the spray classification. Undoing an unblock restores the block, not the spray history the unblock cleared.

#### How long outcomes are kept

CSM retains proven outcomes for undo and review, bounded two ways:

- The retention sweep drops delivered outcomes older than the findings-history setting.
- A hard cap on retained outcomes and on their total size applies even when sweeps stay off. The size cap includes retained audit evidence.

Some outcomes are exempt:

- Pending actions and outcomes whose audit has not been delivered are never dropped.
- The newest outcome also survives the hard cap, even if it alone exceeds it.

Deleting an outcome ends the undo window for that action. Existing journals are indexed on their first retention operation.

Hourly scan counters keep only the newest windows. After a backward clock correction, scan admission refuses pruned windows, which preserves budget safety.

#### Kernel writes

Applying an action writes only the entries that change, so the kernel write for one block does not grow with the size of the blocked set. Large removals use bounded messages within the same atomic update.

Ranged sets are written whole because their start and end markers move together. If the kernel already expired an entry the action meant to remove, the set is rewritten instead. Both paths end at the same state.

#### State storage

Firewall state storage provides complete snapshot reads and revision-checked replacement using the existing database.

- Reads preserve expired entries, original timestamps, explicit provenance, duplicate allow entries and collection order.
- An uninitialized store, corrupt data or a failed read returns an error without usable state.
- Rejected or rolled-back writes preserve the previous snapshot and revision.
- An error after the transaction body succeeds reports an uncertain commit. Callers must reconcile stored state before retrying and must not assume rollback or confirmed durability.
- Legacy bucket edits invalidate a committed snapshot and do not silently change its revision.
- The contract does not activate runtime cutover.

#### Metrics and benchmarks

Firewall storage metrics separate write wait from transaction duration. They expose read time, pending writes, failures and snapshot batch size using fixed labels.

Repeatable benchmarks exercise competing writers and local snapshot copying. Backup restore and downgrade compatibility require the later migration stage.
