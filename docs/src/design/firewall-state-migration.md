# Firewall state migration

CSM plans to move firewall state from `state.json` to a separate bbolt database.

## Where the work stands

The engine and `csm firewall lookup` still read `firewall/state.json`. The engine replaces it atomically and persists block intent before changing the kernel.

The [firewall action journal](durable-action-lifecycle.md#the-firewall-journal) already uses its own database, `firewall/firewall.db`. It can also store the saved lists and lease clock. The engine still writes those to files. The daemon's `csm.db` holds the admission ledger and any pending firewall settings rollback.

Backups and restores check the lists and clock in the database copy before closing pending actions. A database with just the journal or with a clock saved before the first list is valid. CSM refuses to change a newer database format.

## Target database

The saved rows will move into the journal's root-only database first, while the daemon still owns it. The entire admission ledger will move there next. Only then will the [privileged helper](privilege-separation.md) take sole ownership of the live file. Using a separate file from the start avoids migrating the state twice. Desired configuration will stay in YAML.

## Engine interface

The engine will use a firewall state interface that hides bbolt transactions. The store preserves order and duplicates in the blocked, allowed, subnet and per-port lists. It checks the saved revision in the write transaction. Saving the clock leaves that revision unchanged.

If storage cannot confirm a commit, read the lists or clock again before deciding whether to retry. The new value may already be visible.

The original subnet rows lacked expiry and used a different creation time. Loaders hid read and decode errors. The cutover must avoid both problems.

- Keep original times and provenance. Do not recreate entries through add methods.
- Reject failed or corrupt reads. Never publish an empty or partial ruleset on error.
- Commit each logical change atomically. Update the cache only from committed state.
- Persist intent before kernel changes. A database transaction cannot include nftables. Follow the [durable action lifecycle](durable-action-lifecycle.md) for recovery.

## Cutover

Each move must run once under the current owner or an exclusive offline lock. Resolve pending firewall confirmation windows first.

1. Stop writes and validate the entire source. Preserve budget balances, charges, pauses, the admission clock, the live-start marker, pending work and audit records.
2. Import the data and schema in one destination transaction. Verify the copy before switching.
3. Record the switch with a durable, root-owned marker independent of the destination file. After a crash, use the source before that switch and only the destination afterwards. Keep the original JSON for rollback.

Hand off ownership once, after both moves. Under the exclusive state lock, drain requests, close the daemon's handle and record the new owner before the helper opens the file.

If ownership is unclear or migrated state is missing or unreadable, stop mutations and report the failure. Never recreate the ledger or fall back to stale JSON.

## Maintenance and recovery

These rules must apply from the first cutover, even while the daemon owns both files.

- Online commands such as `csm firewall lookup` must ask the owner. A failed connection must never trigger direct file access.
- Offline database access requires the daemon and helper to be stopped. The root CLI must hold the exclusive state lock throughout backup, restore, import, compaction or clock reset. Neither service may start under that lock.
- Backup and store export must capture a consistent pair of snapshots and the cutover state or fail. For online exports, including scheduled ones, each owner must supply its own snapshot. Keep the helper's snapshot under root control.
- Full restore and import must validate both snapshots before replacing either. Recover a complete pair and matching cutover state after a crash. Convert older archives to the current layout or refuse them. An archive cannot transfer ownership back to the daemon.
- Refuse partial imports that separate firewall state, journal and ledger. Baseline imports must leave firewall state alone. The [ledger age check](../cli.md#archives-with-an-older-admission-ledger) must cover every ledger replacement, including firewall-only imports after the move.
- Exclude pending configuration rollback from backups and exports. On restore, disarm any old rollback and keep charges and recovery evidence without replaying actions.
- Block incompatible downgrades, including automatic rollback, before the old build starts. A reverse migration must preserve all changes since cutover, including ledger history.

The open work is listed on the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md).
