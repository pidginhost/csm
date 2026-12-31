# Firewall state migration

CSM keeps firewall state in a separate bbolt database.

## Where the work stands

The engine and [firewall action journal](durable-action-lifecycle.md#the-firewall-journal) share `firewall/firewall.db`. The engine saves block intent before changing the kernel. The daemon's `csm.db` holds the admission ledger and any pending firewall settings rollback.

CSM keeps stamped copies in `firewall/state.json` and `firewall/lease.json` for older versions. At startup it checks each file separately. A file written by an older version takes precedence. Each change commits to the database and then replaces the copy. The replacement syncs its content, so a power loss leaves the previous copy or the new one, and the next start writes it again. An interrupted import must finish and verify the copies before the engine accepts changes. A pending confirmation window stays open through the switch.

If the database is damaged, CSM raises a Critical finding and recovers the saved lists from the copy. If the copy is also damaged or missing, CSM keeps the damaged files and starts with empty lists. In that case abuse reports stay paused until CSM restarts.

Backups and full exports capture both databases at the same instant. They check the lists and clock before closing pending actions in the archive. If a restore or import stops partway through, CSM finishes installing or undoing the replacement before opening the state. Baseline imports leave firewall rows alone.

Clock resets move saved rows and their checkpoint together. If the copies for older versions fall behind, CSM keeps the reset marker until the copies catch up. A failed automatic rollback check leaves CSM stopped with the kernel rules in place.

A database with just the journal or with a clock saved before the first list is valid. CSM refuses to change a newer database format.

## Target database

The daemon owns the root-only firewall database. The entire admission ledger will move there next. Only then will the [privileged helper](privilege-separation.md) take sole ownership of the live file. Desired configuration will stay in YAML.

## Engine interface

The engine uses a firewall state interface that hides bbolt transactions. The store preserves order and duplicates in the blocked, allowed, subnet and per-port lists. It checks the saved revision in the write transaction. Saving the clock leaves that revision unchanged.

The engine locks changes while capturing or restoring a ruleset and its saved rows. A change based on rows replaced by a rollback must start again. Admission stays on hold until CSM checks the restored rows against the ledger.

If storage cannot confirm a commit, read the lists or clock again before deciding whether to retry. The new value may already be visible.

- Keep original times and provenance. Do not recreate entries through add methods.
- A database open error fails the startup attempt and leaves running rules alone. A host without a firewall table still gets the base rules.
- Commit each logical change atomically. Update the cache only from committed state.
- Persist intent before kernel changes. A database transaction cannot include nftables. Follow the [durable action lifecycle](durable-action-lifecycle.md) for recovery.

## Cutover

Move the ledger once under the current owner or an exclusive offline lock. Resolve pending firewall confirmation windows before that move.

1. Stop writes and validate the entire source. Preserve budget balances, charges, pauses, the admission clock, the live-start marker, pending work and audit records.
2. Import the data and schema in one destination transaction. Verify the copy before switching.
3. Record the switch with a durable, root-owned marker independent of the destination file. After a crash, use the source before that switch and only the destination afterwards. Keep a rollback path to the version before the move.

Hand off ownership once, after both moves. Under the exclusive state lock, drain requests, close the daemon's handle and record the new owner before the helper opens the file.

If ownership is unclear or migrated state is missing or unreadable, stop mutations and report the failure. Never recreate the ledger or fall back to stale JSON.

## Maintenance and recovery

These rules must apply from the first cutover, even while the daemon owns both files.

- Online commands such as `csm firewall lookup` must ask the owner. A failed connection must never trigger direct file access.
- Offline database access requires the daemon and helper to be stopped. The root CLI must hold the exclusive state lock throughout backup, restore, import, compaction or clock reset. Neither service may start under that lock.
- Backup and store export must capture a consistent pair of snapshots and the cutover state or fail. For online exports, including scheduled ones, each owner must supply its own snapshot. Keep the helper's snapshot under root control.
- Full restore and import must validate both snapshots before replacing either. Recover a complete pair and matching cutover state after a crash. Convert older archives to the current layout or refuse them. An archive cannot transfer ownership back to the daemon.
- Refuse partial imports that separate firewall state, journal and ledger. Baseline imports leave firewall state alone. The [ledger age check](../cli.md#archives-with-an-older-admission-ledger) must cover every ledger replacement, including firewall-only imports after the move.
- Exclude pending configuration rollback from backups and exports. On restore, disarm any old rollback and keep charges and recovery evidence without replaying actions.
- Block incompatible downgrades, including automatic rollback, before the old build starts. A reverse migration must preserve all changes since cutover, including ledger history.

The open work is listed on the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md).
