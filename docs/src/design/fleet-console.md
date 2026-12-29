# Fleet console

This note records the decisions for an optional console that shows several CSM hosts in one place. The console does not exist yet. Until it ships, each host has its own Web UI.

## Decision

The fleet console is an optional, self-hosted service. It does not require phpanel, and phpanel can consume the same host reports. A host that joins no console keeps every feature it has today.

- The console is a separate program in its own package. It shares this repository and the CSM version number and is never installed as part of the host package.
- The operator who installs the console runs it, backs it up and manages its users.
- The first version is read-only.
- One system owns fleet incidents in a deployment: the console or phpanel, not both.
- The central abuse database stays a separate service with a different purpose. The console may reuse its signing code, not its data.

## What a host sends

Hosts connect out to the console. The console needs no inbound port on a host and never opens a host database.

| Report | Content |
| --- | --- |
| Health | Version, capabilities, health, finding counts and the time of the report. |
| Finding summary | Check name, severity, first and last time, count, status, source IP, hosting account and domain. |

These never leave the host through this path: file content, file paths, message text, process details, mailbox names, quarantined files, credentials and unrestricted audit data.

A finding stream alone cannot show whether a host is quiet or down. Health is therefore a separate report, and the console tracks last contact apart from the last finding.

- A host reports health every minute. The console shows it as disconnected after five minutes without contact.
- A host queues finding summaries for up to seven days while the console is unreachable. The queue is bounded, and the console shows how many summaries were lost.
- The console accepts older agents and shows a field they do not send as unavailable.

## Identity and enrollment

- A console administrator creates a one-time enrollment code. The host generates its own key and registers the public half with that code.
- Every report is signed with the host's own key and carries a schema version and a nonce. One host cannot report as another.
- Renaming a host keeps its identity. Enrolling again under a known name does not give access to the earlier host's history.

## Retention

- Finding summaries are kept for 30 days. The operator can shorten this.
- Removing a host deletes its data.
- Users, permissions and enrollment need a daily backup. A restore may lose up to one day of summaries, and the console shows that gap.

The first design targets 500 hosts. The console's database is chosen after that load has been sized.

## Access

- Users have local accounts with two-factor login.
- An administrator manages users, host groups and enrollment.
- A viewer sees only the host groups assigned to them, in pages, search, counts and exports.
- There are no customer logins or separate customer tenants.

## What the console cannot do

The console changes nothing on a host. It holds no host administrator credential and has no command channel. It links to the host's own Web UI for remediation. Any later write action needs its own reviewed proposal.

Losing the console never affects detection, response or local administration.

## Order of work

1. Size the storage and walk through outages with synthetic data.
2. Build signed delivery of health and finding summaries.
3. Pilot the read-only view with a quiet host, a disconnected host and mixed versions.

Cross-host correlation follows the [fleet correlation contract](../fleet-correlation-contract.md) and waits for the correlation evidence harness. Delivery does not wait for it.
