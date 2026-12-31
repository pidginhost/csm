# Privilege separation

This note explains why a minimal privileged helper will own the operations that need root, and what the helper must enforce on its own.

## The problem today

The daemon runs as root: detection, correlation, most parsing, threat intelligence, Web UI and API. It runs inside the systemd confinement described in [service confinement](../service-confinement.md):

- `ProtectSystem=strict`
- syscall filtering
- a `ReadWritePaths` allow-list
- `systemd-run` for the panel scripts that need the whole filesystem

An attacker who can execute code in the daemon gains its root privileges within those limits.

Some work already runs outside the root daemon:

- Unprivileged workers run PHP taint analysis, list zip entries and split PHP archives. When email AV is enabled, mail workers extract attachments without root privileges.
- Unprivileged workers parse downloaded address lists, threat feeds, central lists, rule updates and the replies of reputation and RDAP services. GeoIP archives are unpacked and checked there too, but lookups still read the databases as root.
- By default, unprivileged workers compile YARA-X rules and run scans. Setting `signatures.yara_worker_enabled: false` runs YARA-X in the root daemon.
- The mail forward guard executes a fixed helper subcommand of the same binary.
- Root helpers save configuration, apply hardening fixes and manage their undo records. The standard systemd unit gives the daemon read-only access to `/etc/csm`.

`internal/admissionowner` reads each check's policy from `internal/checkpolicy` and takes finished evidence from the daemon. A test rejects direct and indirect imports of `internal/checks`, `internal/signatures`, `internal/phptaint` and `internal/jstaint`.

The finding adapter also passes block ownership queries to the admission owner. Scans exclude pending central blocks from subnet counts and recognize later local claims for subnet and repeat-offender escalation. The ledger lives in `csm.db` and is implemented in `internal/store`.

## Planned split

The privileged helper will be a separate executable in the host package. It will take over these operations in stages.

- nftables and firewall changes
- process termination
- quarantine and other moves across account boundaries
- fanotify and BPF initialization, with the resulting descriptors passed back over the socket
- privileged filesystem and configuration writes

The agent will retain the privileges needed to read account files, including `CAP_DAC_READ_SEARCH`. It will lose the authority to change those files, signal other users' processes or reconfigure the host directly.

The helper will expose fixed operations over a Unix socket. It must authenticate peers and check the same path, user, process and firewall scopes the actions enforce today.

## The inventory is complete

The inventory stage is complete. `internal/privops` lists every operation that needs privilege beyond reading CSM's own files. For each operation it records:

- what the operation writes
- the config key that stops it
- its risk tier
- what an operator loses by withholding the privilege

`csm privileges` prints the inventory, and the [capability matrix](../capability-matrix.md) ships it. Two gates in `internal/ci` compare it against the packaged systemd unit in both directions, so a writable-path grant that no operation claims fails the build.

The table describes today's privileges. It identifies which operations will need the helper.

## Observe mode today

[`mode: observe`](../observe-mode.md) keeps detection and alerting running but disables automatic remediation and integration deployment. The daemon still runs as root.

## Staging

Each planned stage can ship on its own.

1. The helper for firewall.
2. The helper for signals and quarantine.
3. The helper for privileged configuration and filesystem writes.
4. Descriptor passing for fanotify and BPF.
5. Dropping the remaining unnecessary capabilities in the main process.

The helper's admission code no longer depends on `internal/checks`. Before stage 1, complete the [firewall and ledger migration](firewall-state-migration.md).

Each family first needs its safety classification and [durable action contract](durable-action-lifecycle.md). It does not need every other family's migration to be complete.

## What the helper must enforce

Peer credentials identify the caller. The helper must enforce target and account scope, identity, permitted verbs and safety policy even if the main process is compromised. A caller cannot claim operator privileges by labeling a request manual.

The first stage must meet these requirements.

- Deny the agent access to the helper's database and its directory, even while the agent runs as root. Remove its direct firewall access.
- Bound request sizes and execution time. Expose no arbitrary shell, command execution or unrestricted file writes.
- Test socket ownership, build and protocol mismatches, unknown verbs, malformed requests, stale identities and unauthorized peers.

### Persisted intent and safety admission

Safety admission decides whether an automatic action may go ahead. The agent will send evidence and read results back. Nothing it can write, including a record returned over RPC, counts as approval.

The helper will be the sole live owner of one root-only database. It will hold three kinds of state.

- The firewall state.
- The firewall action journal.
- The entire admission ledger, including budgets, fair shares, priorities and pending blocks.

The helper must commit the admission decision, charge and intent in one transaction.

- Read the mode, limits and protected addresses from root-owned configuration. Honor `auto_response.dry_run` for automatic blocks. Saving settings must not let the agent weaken policy or reset budgets.
- Compile per-check policy into the helper without importing detectors. Test forged intent, replay and attempted budget resets alongside valid requests.
- In observe mode the helper must still own the ledger and only preview automatic work. Leave installed rules alone, including on restart. Refuse observe startup during a pending settings or ruleset rollback.

### Outages and restarts

If the helper is unavailable or incompatible, the agent must retain findings, report degraded health and refuse new mutations. It must never take back the helper's privileges. Installed rules remain subject to normal expiry.

A lost reply leaves the outcome unknown to the caller. Query the original action ID. Never apply or charge it twice.

On restart the helper must recover policy, budgets, replay protection and active rollback deadlines. It must reconcile pending actions with the kernel before accepting new mutations. Admitted actions with uncertain outcomes stay visible and charged.

### What the helper cannot prove

A compromised main process could still send false evidence. The helper can bound the verbs, targets, budgets and durations. It cannot prove that an attack happened.

### Keeping the helper reviewable

The whole ledger makes the helper larger. That was accepted for stronger limits and a single transaction. Keep its dependencies and inputs narrow.

- The build must reject unreviewed additions to the helper's dependencies.
- The helper may parse only its own RPC, configuration, database and kernel replies. It must never parse site files, mail, logs or downloaded data.

The open work is listed on the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md).
