# Fleet console

The planned console will show health and finding summaries for multiple CSM hosts. Today each host can serve its own Web UI. The console and its reporting protocol have not shipped.

## Decision

The console will be an optional, self-hosted, read-only service. It will work without phpanel. Hosts must keep all local features even if they never enroll or lose contact.

- The console will share this repository and CSM's version number. It will ship in its own package. Installing the host package must never install the console.
- The operator will run the console, back it up and manage its users.
- The console may reuse signing code from the central abuse database. The two services must keep their data separate.
- The console will run as one process with SQLite. No database server is needed. Revisit PostgreSQL if multiple instances become necessary.

## Planned reports

Hosts will send signed reports outbound to the console, phpanel or both. Neither needs an inbound host port or host database access. The [phpanel webhook](../fleet-correlation-contract.md) carries full findings separately.

| Report | Content |
| --- | --- |
| Health | Version, capabilities, health status, finding counts, cumulative queue losses and report time. |
| Finding summary | Check name, severity, first and last observation times, cumulative count, status, source IP, hosting account and domain. |

Each host keeps one summary per check, source IP, hosting account and domain. Repeats update it in place, even in the queue. The console uses this key per enrollment.

Hosts supply known source IPs, hosting accounts and domains. Leave unknown values empty. Never substitute an outbound destination for a source IP. Never include file paths in the key or report. Exclude file contents, messages, process details, mailbox names, quarantined files, credentials and unrestricted audit data.

Accept older agents that support this protocol. Show missing fields as unavailable.

## Contact and outages

- Hosts report health every minute, even during catch-up. Only receipt of a fresh, verified health report updates last contact. Track the last finding separately, because a quiet host can be healthy.
- Mark hosts disconnected after five minutes without contact. On every console start, mark prior health as stale and restart the five-minute wait for all hosts.
- Keep the latest health report per host. Log only changes in health, connectivity, version and capabilities.
- Each host queues up to 150,000 summaries (about 30 MB). Entries expire seven days after first entering the queue. Drop the oldest on overflow. Count expired and dropped summaries across restarts. Show the loss count and mark gaps on reconnect.

## Identity and enrollment

- The host generates a key and registers the public half with a one-time code from an administrator.
- Authenticate and encrypt enrollment and delivery. Hosts sign each report, including its schema version and nonce. Verify the signature with the enrolled key.
- Retries reuse the original nonce. Updates get a new nonce. Apply each report at most once per enrollment and nonce, even after key rotation or restore. Replays never refresh last contact. Older updates cannot overwrite newer ones.
- Acknowledge only committed reports. Keep any newer queued update.
- Renaming a host preserves its identity. Reusing its hostname never grants access to its history.

## Retention

- Expire summaries 30 days after the last observation. Delays, retries and restores never extend retention.
- Store hourly severity totals per host for the overview. Count each summary once by current severity and hour last observed. Adjust totals in the same transaction as inserts, updates, expiry and deletion.
- Removing a host revokes its enrollment and deletes all its data, including health history and totals.
- Back up users, permissions, enrollment, health history and summaries daily. A restore may lose up to one day of summaries. Show that gap.
- Keep a removal log outside the database. Record removed hosts and users, revoked keys and withdrawn permissions by stable ID. Save the entry before confirming the change. Keep a current copy of the log off-host.
- After a restore, verify and apply the current removal log and purge expired data. Block reports, logins and reads until all steps succeed.

## Size

The test modeled the initial target of 500 hosts over 30 days with 42.75 million synthetic summaries. Both databases ran in turn on the same disk. One health report and one summary batch per host per minute yield about 17 reports per second overall.

| Test | SQLite | PostgreSQL |
| --- | --- | --- |
| Disk | 5.6 GB | 11 GB |
| Reports saved durably per second | 714 to 900 | 2,600 to 3,200 |
| Batched catch-up after seven days offline, all hosts | about 10 minutes | about 1 minute |
| Newest 100 summaries of a 20-host group | 0.13 s | 0.001 s |
| Daily backup | 5 GB in 13 s | 1.4 GB compressed in 91 s |

Some smaller SQLite runs saved only about 200 reports per second. The write test excluded hourly totals. The pilot must measure their cost. Retest for a fleet made mostly of large shared hosting servers.

## Access

- Users will have local accounts with two-factor login. Administrators will manage users, host groups and enrollment.
- Limit pages, searches, counts and exports to the viewer's assigned host groups. Sum totals once per visible host. Apply the same scope before grouping incidents.
- The console will have no customer logins or customer tenants.

## Read-only scope

The console must hold no host administrator credentials and offer no command channel. For remediation it may link to the host's Web UI when enabled. Losing the console must never affect detection, response or local administration.

## Order of work

1. Size the storage and walk through outages with synthetic data. Done.
2. Build signed delivery of health and finding summaries.
3. Pilot the read-only view with quiet and disconnected hosts and mixed versions. Test restarts, queue overflow, duplicate and delayed reports, and restores.

Delivery can ship before console correlation, which must wait for the evidence harness. Only one system per deployment may own fleet incidents, either the console or phpanel.

When the console owns incidents, match source IPs across distinct enrolled hosts within the [correlation window](../fleet-correlation-contract.md#correlation-rule-phpanel-side). Use only recorded observation times. Never infer activity between the first and last observations. Summaries without a source IP stay in the per-host view.
