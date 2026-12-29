# Architecture direction

This note explains why the host agent stays autonomous, gives each database one owner and grows by slices instead of a rewrite.

## Each database has one owner

Today the daemon owns the main bbolt database, `csm.db`, while it runs. The admission ledger lives there. The firewall engine still reads and writes `firewall/state.json`.

After the [firewall state migration](firewall-state-migration.md) and handoff, the daemon will keep `csm.db`. The [privileged helper](privilege-separation.md) will own a separate root-only database for firewall state, the firewall action journal and the entire admission ledger.

Each live bbolt file must have one owner. The writer's lock blocks other bbolt clients even in read-only mode. Online clients must use scoped requests to the owner. [Offline maintenance](firewall-state-migration.md#maintenance-and-recovery) requires exclusive access.

## When a database replacement is justified

A local database replacement needs measured contention, query complexity or recovery requirements that the current design cannot meet. Both bbolt and SQLite WAL serialize writers, so a switch alone does not remove that constraint.

For how the lock behaves across separate processes, see the [bbolt transaction documentation](https://github.com/etcd-io/bbolt#transactions), [SQLite WAL concurrency](https://www.sqlite.org/wal.html#concurrency) and [bbolt read-only mode](https://github.com/etcd-io/bbolt#read-only-mode).

## Growing by slices

The starting points are the code that exists: the store, the action log, the privileged-operation inventory, scan jobs and the incident correlator. Add domain interfaces as each slice needs them. A package renaming campaign or a generic bucket/key API is not a prerequisite.

Operator configuration stays in YAML. The remaining authoritative operational state migrates by domain, with a rollback contract.

## Priorities and delivery order

The architectural priorities are privilege isolation, durable host actions and browser credential isolation. They complement the harm-based ordering of the [roadmap](https://github.com/pidginhost/csm/blob/main/ROADMAP.md). They never defer a protection failure or a precision and response defect.

Browser sessions and their HTTP/domain boundary are implemented. The remaining work is planned in this order.

1. Measure storage and prove recovery for firewall blocks and unblocks under the [durable action lifecycle](durable-action-lifecycle.md). Move firewall state, the journal and then the ledger into one database before handing it to the helper.
2. Expand [helper coverage](privilege-separation.md) and action recovery by response family. Extend the existing job model as each long operation moves behind a service. Drop main-process privileges only when the required reads, descriptors and mutations have verified replacements.
3. Improve correlation through the shared replay harness, then add cross-host correlation outside the agent. Signed outbound delivery of host health and finding summaries can start earlier. Console or panel availability must never gate local protection.

## Planned processes and executables

Today the daemon serves the Web UI and API when enabled. The planned split will keep one host package, one version, one operator configuration and the existing `csm` command.

| Role | Executable | Runs as |
| --- | --- | --- |
| CLI and agent | `csm` | Operator for the CLI, reduced privileges for the agent once the helper covers its root operations |
| Privileged helper | Its own executable | Root |
| Web UI and API | A separate executable after the helper, once dependencies allow | Unprivileged user |

All host roles must come from the same build. On a mismatch they must refuse the connection and report it. The Web UI service will run only when enabled. Protection and the CLI must work without it.

The optional [fleet console](fleet-console.md) will ship separately. The local build check will not apply to reports from other hosts.

## What stays out of the agent

The host will require no local broker, database server or orchestration platform. The console's database choice is independent of the agent.
