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
- Unprivileged workers parse downloaded address lists, threat feeds, central lists, rule updates and the replies of reputation and RDAP services. GeoIP databases are still parsed as root.
- By default, unprivileged workers compile YARA-X rules and run scans. Setting `signatures.yara_worker_enabled: false` runs YARA-X in the root daemon.
- The mail forward guard executes a fixed helper subcommand of the same binary.
- Root helpers save configuration, apply hardening fixes and manage their undo records. The standard systemd unit gives the daemon read-only access to `/etc/csm`.

## Decision

A minimal privileged helper owns the operations that require root:

- nftables and firewall changes
- process termination
- quarantine and other moves across account boundaries
- fanotify and BPF initialization, with the resulting descriptors passed back over the socket
- privileged filesystem and configuration writes

Everything else runs with reduced privileges. Reduced, not none: reading every account's files still needs `CAP_DAC_READ_SEARCH`. The unprivileged side keeps a small capability set and loses the ability to write, signal and reconfigure.

The helper is its own executable in the host package. It exposes a narrow Unix-socket RPC authenticated by peer credentials. Its verbs are fixed. Its arguments are validated against the same path, user, process and firewall scopes the actions enforce today.

## The inventory is complete

The inventory stage is complete. `internal/privops` lists every operation that needs privilege beyond reading CSM's own files. For each operation it records:

- what the operation writes
- the config key that stops it
- its risk tier
- what an operator loses by withholding the privilege

`csm privileges` prints the inventory, and the [capability matrix](../capability-matrix.md) ships it. Two gates in `internal/ci` compare it against the packaged systemd unit in both directions, so a writable-path grant that no operation claims fails the build.

That table is the action set the helper has to cover.

## Observe mode in the meantime

`mode: observe` is the interim posture for operators who will not grant a root daemon the ability to act. Detection and alerting run. Automatic remediation and integration deployment do not.

Observe mode reduces what the root process does, not what it could do. It is a stopgap, not a substitute.

## Staging

Each stage ships on its own, in this order:

1. The helper for firewall.
2. The helper for signals and quarantine.
3. The helper for privileged configuration and filesystem writes.
4. Descriptor passing for fanotify and BPF.
5. Dropping capabilities in the main process.

The ledger's dependency on the detector package is removed before stage 1.

Each family first needs its safety classification and [durable action contract](durable-action-lifecycle.md). It does not need every other family's migration to be complete.

## What the helper must enforce

Peer credentials authenticate the caller, not the requested operation. The helper enforces target and account scope, identity, permitted verbs and safety policy even if the main process is compromised.

The helper also keeps these limits:

- It exposes no arbitrary shell, command execution or unrestricted file-write RPC.
- Request sizes and execution time are bounded.
- Unknown verbs, malformed requests, stale identities and unauthorized peers are tested.

### Persisted intent and safety admission

Safety admission is the check that decides whether an automatic action may go ahead. The helper owns it completely. A record in a store writable by the main process is caller-controlled, and reading it back through RPC does not make it trusted approval.

The helper owns one root-only database that holds:

- The firewall state.
- The firewall action journal.
- The admission ledger, with its budgets, fair shares, priorities and pending blocks.

One transaction can therefore cover a decision, its charge and its intent. The main process sends evidence and requests, and reads results back. These rules apply:

- The helper is the only process that opens this database.
- Policy, budgets and replay protection survive a compromised caller and a helper restart.
- The helper reads its limits and protected addresses from the root-owned configuration, not from a request. The path that saves settings must not let a compromised main process raise them.
- The per-check admission policy is compiled into the helper. The helper does not import the detectors.
- Forged intent, replay and attempted budget reset are tested alongside valid requests.
- Socket ownership, protocol compatibility and unavailable-helper behavior are part of the first slice.
- Findings are retained when a mutation cannot safely proceed.
- When the helper is unavailable, installed blocks stay in the kernel and new requests are reported as failed. The main process never takes the privilege back.

### What the helper cannot prove

A compromised main process can still send false evidence. The helper limits the result to its permitted verbs, targets, budgets and durations. It does not prove that an attack happened.

### Keeping the helper reviewable

Owning the whole ledger makes the helper larger than a thin executor. This was chosen for stronger limits and a single transaction. In exchange:

- The helper's imports are a fixed, reviewed list, and a build gate fails when it grows.
- It parses only its own RPC, its configuration, its database and kernel replies. It never parses site files, mail, logs or downloaded data.

The open work is listed on the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md).
