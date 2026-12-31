# Durable action lifecycle

CSM should save what it is about to change on the host before it changes it, and save the outcome afterwards. After a crash it can then say what happened, and an operator can look the change up. Firewall changes work this way today. Other host changes do not yet.

## Three records

| Record | What it holds | Where |
|--------|---------------|-------|
| Admission ledger | Intent and outcome of every block, range and lift that admission executes | `csm.db` |
| Firewall journal | Intent and outcome of the other firewall changes | `firewall/firewall.db` |
| Action log | The outcome of each action, for operators and SIEM | `/var/log/csm/actions.jsonl` |

The first two are durable intent. The action log is evidence. A log line alone cannot distinguish a refused request from a change applied just before a crash. `action_id` links a log line to its durable record. See [action log](../action-log.md).

An operation is recorded where it is carried out, not where it is requested. A CLI call and an automatic call then produce the same record.

## The firewall journal

The journal covers operator blocks, unblocks, ranges, allows, port allows and flushes. It also covers automatic blocks outside the ledger, longer blocks for repeat offenders, ruleset changes and undo.

Three kinds of change have no record of their own:

| Change | Why |
|--------|-----|
| Expiry of a temporary block or allow | The end time is part of the original action. |
| Checks of saved rows at startup | They belong to the ledger's recovery and the clock checks. |
| Refresh of a downloaded address list | Every apply builds the list again. |

### Order of one change

The engine holds its lock through all five steps.

1. Commit the intent to the journal.
2. Write `state.json`.
3. Change the kernel. If the kernel refuses, put `state.json` back.
4. Commit the outcome.
5. Write the audit records, then mark them delivered.

A record holds the rows of the touched address or range before and after the change. A flush or ruleset change keeps only a summary, so it cannot be undone.

### After a restart

`state.json` always wins. The journal explains what happened. It never replays a change.

CSM compares each open record with the saved rows before cleanup touches them. It saves the outcome once the ruleset is applied, because that makes the kernel match the saved rows.

| Saved rows | Outcome |
|------------|---------|
| Match the state before the change | `failed`: nothing changed |
| Match the state after the change | `applied`, also if the block has expired since |
| Match both, because there was nothing to change | `applied` |
| Match both only because rows have expired | `superseded` |
| Match neither | `superseded`: something else changed the rows |

If the ruleset cannot be applied, records stay open until it can.

### An unclear result while running

If the kernel does not answer, the outcome is `unknown`. Other addresses are not held up. The next change to the same target, or a check every ten minutes, compares the saved rows with the live rules and settles the record. `csm firewall restart` settles all of them.

### When the journal cannot be written

| Change | What happens |
|--------|--------------|
| Blocks and lifts in the ledger | They continue. The ledger holds their intent. |
| Automatic blocks outside the ledger | They are refused and the finding is kept. |
| Operator changes and ruleset changes | They run, with a warning that recovery and undo are not available. |

A damaged journal is moved aside and a new one is started. A lock, permission or storage error leaves the file in place. Neither stops the daemon.

### Audit delivery

A change whose audit record is still pending is live. Its caller sees a success with a warning and must not repeat it. CSM sends the record again until it is delivered, with the same ID. Delivery is at least once, so consumers should ignore repeats.

### Undo

[`csm action undo <id>`](../firewall.md#undoing-a-firewall-change) puts back the rows from before one change, if the target still looks as that change left it. It is a change of its own, with its own record. Address protection and deny limits still apply. A stored command string never authorizes an undo.

### Retention and backups

The journal keeps the newest 1,000 closed records, for at most [`retention.history_days`](../configuration.md) when that is set. Open records and undelivered audits are kept until they are settled.

Backups and exports close open records in their copy, so a restore carries no pending work. The journal travels with `state.json`: whatever replaces one replaces the other.

## What is still missing

Every operation that changes the host should follow the same rules for identity, admission, saved intent, recovery and audit. A test in `internal/privops` lists the operations that do not have a durable record yet. A new operation needs one from the start.

- The lifecycle must reuse `mode: observe`, `auto_response.dry_run`, the switch of each action, and the file-response budget and breaker. It must not add another policy switch or set of limits.
- If intent cannot be saved, a new automatic change is refused and its finding is kept.
- If the outcome cannot be saved, the intent stays open and is settled before another attempt.
- Host I/O stays outside database transactions, which cannot include a file or kernel change. The target's identity is checked again right before the change, also on recovery and undo.
- Some effects cannot be undone, such as stopping a process. Their records say so.
- After [privilege separation](privilege-separation.md), the helper alone decides whether a firewall change may go ahead. The [firewall state migration](firewall-state-migration.md) moves the saved rows and the ledger next to the journal first.

The open work is listed on the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md).
