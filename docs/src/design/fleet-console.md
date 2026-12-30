# Fleet console

The planned console will show health and finding summaries for multiple CSM hosts. Today each host can serve its own Web UI. The console and its reporting protocol have not shipped.

## Decision

The console will be an optional, self-hosted, read-only service. It will work without phpanel. Hosts must keep all local features even if they never enroll or lose contact.

- The console will share this repository and CSM's version number. It will ship in its own package. Installing the host package must never install the console.
- The operator will run the console, back it up and manage its users.
- The console may reuse signing code from the central abuse database. The two services must keep their data separate.
- The console will run as one process with a SQLite database. It will need no database server. Running more than one instance would need PostgreSQL and a new decision.

## Planned reports

Hosts will send signed reports over outbound connections. The console will need no inbound host port or access to a host database. Hosts may also send these reports to phpanel. Its [existing webhook](../fleet-correlation-contract.md) will remain a separate channel for full findings.

| Report | Content |
| --- | --- |
| Health | Version, capabilities, health status, finding counts and report time. |
| Finding summary | Check name, severity, first and last observation times, count, status, source IP, hosting account and domain. |

Report a source IP only when known. Never substitute an outbound destination. Exclude file contents and paths, messages, process details, mailbox names, quarantined files, credentials and unrestricted audit data.

A host will keep one summary per check, source IP, hosting account and domain, and update it while the finding repeats. The file path must never be part of that key or of the report. One check on temporary files could otherwise produce most of a host's summaries. A missing account or domain stays empty and must not be guessed.

A quiet host can be healthy. The console must track last contact separately from the last finding.

- Hosts will report health every minute. The console will show a host as disconnected after five minutes without contact. After a console start it must wait five minutes before showing any host as disconnected.
- The console will keep the latest health report of each host and a log of changes, not every report.
- During outages, hosts will queue summaries for up to seven days and at most 150,000 summaries, about 30 MB. The console must show how many summaries were lost.
- The console will accept older agents that support the reporting protocol and mark missing fields as unavailable.

## Identity and enrollment

- An administrator will issue a one-time enrollment code. The host will generate its own key and register the public half with that code.
- Enrollment and delivery must use authenticated, encrypted connections. The host must sign each report, including its schema version and nonce. The console must verify the enrolled key's signature. Replays must never inflate counts or refresh last contact.
- Renaming a host must preserve its identity. Reusing its hostname must not grant access to earlier history.

## Retention

- The console will retain finding summaries for 30 days. Retries and restores must not restart that period. Removing a host must delete its data and revoke its enrollment.
- Daily backups must cover users, permissions, enrollment and summaries. A restore may lose up to one day of summaries. The console must show the gap and honor deletions and revocations.
- Removed hosts, revoked keys and removed users must also go into a removal log outside the database. A restore must apply that log before the console accepts reports or logins.
- The console will store hourly severity totals for the overview. Counting the summaries on each page load is too slow.

## Size

The initial target is 500 hosts. A test with 42.75 million synthetic summaries, 500 hosts over 30 days, compared both databases on one disk:

| | SQLite | PostgreSQL |
| --- | --- | --- |
| Disk | 5.6 GB | 11 GB |
| Reports saved per second, about 17 needed | 714 to 900 | 2,600 to 3,200 |
| All hosts catching up after seven days offline | about 10 minutes | about 1 minute |
| Newest 100 summaries of a 20-host group | 0.13 s | 0.001 s |
| Daily backup | 5 GB in 13 s | 1.4 GB compressed in 91 s |

Some smaller SQLite runs saved only about 200 reports per second. The test did not update the hourly totals, so the pilot must measure that cost. A fleet made mostly of large shared hosting servers would need a new test.

## Access

- Users will have local accounts with two-factor login. Administrators will manage users, host groups and enrollment.
- Viewers must see only their assigned host groups in pages, searches, counts and exports. Apply that scope before aggregating incidents.
- The console will have no customer logins or customer tenants.

## Read-only scope

The console must hold no host administrator credentials and offer no command channel. For remediation it may link to the host's Web UI when enabled. Losing the console must never affect detection, response or local administration.

## Order of work

1. Size the storage and walk through outages with synthetic data. Done.
2. Build signed delivery of health and finding summaries.
3. Pilot the read-only view with a quiet host, a disconnected host and mixed versions.

Delivery can ship before console correlation, which must wait for the evidence harness. Only one system per deployment may own fleet incidents, either the console or phpanel.

When the console owns incidents, it will group matching source IPs across distinct enrolled hosts within the [correlation window](../fleet-correlation-contract.md#correlation-rule-phpanel-side). Use observation times so delayed delivery cannot create a false match. Summaries without a source IP will stay in the per-host view.
