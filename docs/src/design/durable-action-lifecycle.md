# Durable action lifecycle

CSM saves the intent of a firewall change before it changes the host and records the outcome afterwards. After a crash an operator can look up the change and see what CSM could confirm.

## Three records

| Record | What it holds | Where |
|--------|---------------|-------|
| Admission ledger | Intent and outcome of every block, range and lift that admission executes | `csm.db` |
| Firewall journal | Intent and outcome of the changes listed below | `firewall/firewall.db` |
| Action log | Reports of actions and their outcomes for operators and SIEM | `/var/log/csm/actions.jsonl` |

The first two are durable intent. The action log is evidence. A log line alone cannot distinguish a refused request from a change applied just before a crash. `action_id` links a log line to its durable record. See [action log](../action-log.md).

The engine records the change where it is carried out. Operator and automatic requests share the same journal format. Refusals before the engine prepares a change can appear only in the logs.

## The firewall journal

The journal covers operator blocks, unblocks, ranges, allows, port allows and flushes. It also covers automatic blocks and lifts outside the ledger, block extensions, promotions to permanent blocks, ruleset changes and undo.

Three kinds of change have no record of their own:

| Change | Why |
|--------|-----|
| Expiry of a temporary block or allow | The end time is part of the original action. |
| Checks of saved rows at startup | They belong to the ledger's recovery and the clock checks. |
| Refresh of a downloaded address list | Every apply builds the list again. |

### Order of one change

The engine holds its lock through the following steps for a journaled row change.

1. Commit the intent to the journal.
2. Commit the new rows to the same database, then write the copy older versions read.
3. Send the kernel batch if needed. If it fails, try to restore the previous rows.
4. Commit the outcome.
5. Write the audit records, then mark them delivered.

A record holds the affected rows before and after the change, including any block displaced to make room. Port allows are saved immediately and reach the kernel on the next apply. A flush or ruleset change keeps only a summary, so it cannot be undone by ID.

An apply builds the ruleset from the saved rows. A confirmation window has its own rollback snapshot. When the engine is running it journals the kernel restore. The rollback handler then restores the window's saved rows and reports the rollback in the action log.

### After a restart

The saved rows always win. The journal explains what happened. It never replays a change.

CSM compares open changes with the saved rows before startup cleanup. It commits the results only after a successful apply. Expired rows can be missing on either side of the comparison.

| Saved rows | Outcome |
|------------|---------|
| Match only the state before the change | `failed` |
| Match only the state after the change | `applied`, even if the block has expired since |
| Match both, because there was nothing to change | `applied` |
| Match both only because rows have expired | `superseded` |
| Match neither | `superseded`: something else changed the rows |

An interrupted ruleset change becomes `superseded` when a later apply replaces it. If the ruleset cannot be applied, earlier records stay open.

### An unclear result while running

A lost kernel reply or an unconfirmed state restore can leave the outcome `unknown`. A missing outcome write leaves the intent open. Every ten minutes CSM compares the saved rows with the live rules. It also checks affected records before another change to the same target or a flush.

If the two views disagree, the record stays open. If the kernel still does not answer for an individual target, a change to that target waits. Other addresses can still change. A successful `csm firewall restart` installs the saved rows and lets CSM settle the earlier records.

### When intent cannot be saved

| Change | What happens |
|--------|--------------|
| Blocks and lifts in the ledger | They continue. The ledger holds their intent. |
| Automatic blocks outside the ledger | They are refused and the finding is kept. |
| Operator changes, startup and rollback | They continue. CSM warns that the change may lack recovery, undo or a log record. |
| Undo by journal ID | It requires the original record and a new intent that reserves it. |

The journal shares its file with the saved rows. A damaged file is kept aside and the rows come from their copy, without the history. A lock, permission or storage error leaves the file in place and fails the firewall's start attempt. The daemon keeps running and the kernel rules stay. See [when the saved lists cannot be read](../firewall.md#the-saved-lists-cannot-be-read).

### Audit delivery

A pending audit warning means the change is live. Count it as a success, keep any undo information and do not repeat it. Startup and rollback report journal faults without retrying the ruleset change.

CSM retries delivery of the current outcome. A lost acknowledgement can cause duplicate records. In the action log, use `action_id`, `action_version` and `action` together to identify repeats. An eviction and its replacement share an ID and version. A final outcome replaces an earlier `unknown` version.

The firewall audit file lists applied row changes. For timed address blocks and extensions it reports the timeout sent to the kernel when known. The action log keeps the requested duration and also reports failures and ruleset applies. The callers of lifts and rollbacks write their own action log records.

### Undo

[`csm action undo <id>`](../firewall.md#undoing-a-firewall-change) checks the saved rows, later decisions and the live rules it would replace. A range undo checks both installed range sets because it rebuilds their union. Restored rows keep their remaining lifetimes. An evicted block returns only if its address is still free and eligible. Address protection and deny limits still apply.

Each undo has its own record and can itself be undone. A stored command string never authorizes an undo.

### Retention and backups

Maintenance keeps the newest 1,000 closed, delivered records. With retention enabled, a positive [`retention.history_days`](../configuration.md) also limits their age. Open records, undelivered audits and the originals of open undos are kept until settled.

Backups and exports mark open records in their copy as `superseded` and clear pending audits. Restore and import do the same for older copies. A live export captures the saved rows at the journal snapshot. Damage stops the backup.

A full restore or import replaces the rows and the journal together. An archive without a firewall database brings its rows and no history. Partial imports leave both alone.

## What is still missing

Every operation that changes the host should follow the same rules for identity, admission, saved intent, recovery and audit. A test in `internal/privops` lists the operations that do not have a durable record yet. A new operation needs one from the start.

- The lifecycle must reuse `mode: observe`, `auto_response.dry_run`, the switch of each action, and the file-response budget and breaker. It must not add another policy switch or set of limits.
- If intent cannot be saved, a new automatic change is refused and its finding is kept.
- If the outcome cannot be saved, the intent stays open and is settled before another attempt.
- Host I/O stays outside database transactions, which cannot include a file or kernel change. The target's identity is checked again right before the change, also on recovery and undo.
- Some effects cannot be undone, such as stopping a process. Their records say so.
- After [privilege separation](privilege-separation.md), the helper alone decides whether a firewall change may go ahead. The [firewall state migration](firewall-state-migration.md) moves the ledger next to the rows and the journal first.

The open work is listed on the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md).
