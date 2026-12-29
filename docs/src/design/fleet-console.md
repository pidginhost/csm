# Fleet console

The planned console will show health and finding summaries for multiple CSM hosts. Today each host can serve its own Web UI. The console and its reporting protocol have not shipped.

## Decision

The console will be an optional, self-hosted, read-only service. It will work without phpanel. Hosts must keep all local features even if they never enroll or lose contact.

- The console will share this repository and CSM's version number. It will ship in its own package. Installing the host package must never install the console.
- The operator will run the console, back it up and manage its users.
- The console may reuse signing code from the central abuse database. The two services must keep their data separate.

## Planned reports

Hosts will send signed reports over outbound connections. The console will need no inbound host port or access to a host database. Hosts may also send these reports to phpanel. Its [existing webhook](../fleet-correlation-contract.md) will remain a separate channel for full findings.

| Report | Content |
| --- | --- |
| Health | Version, capabilities, health status, finding counts and report time. |
| Finding summary | Check name, severity, first and last observation times, count, status, source IP, hosting account and domain. |

Report a source IP only when known. Never substitute an outbound destination. Exclude file contents and paths, messages, process details, mailbox names, quarantined files, credentials and unrestricted audit data.

A quiet host can be healthy. The console must track last contact separately from the last finding.

- Hosts will report health every minute. The console will show a host as disconnected after five minutes without contact.
- During outages, hosts will queue summaries for up to seven days. The queue must be bounded and the console must show how many summaries were lost.
- The console will accept older agents that support the reporting protocol and mark missing fields as unavailable.

## Identity and enrollment

- An administrator will issue a one-time enrollment code. The host will generate its own key and register the public half with that code.
- Enrollment and delivery must use authenticated, encrypted connections. The host must sign each report, including its schema version and nonce. The console must verify the enrolled key's signature. Replays must never inflate counts or refresh last contact.
- Renaming a host must preserve its identity. Reusing its hostname must not grant access to earlier history.

## Retention

- The console will retain finding summaries for 30 days. Retries and restores must not restart that period. Removing a host must delete its data and revoke its enrollment.
- Daily backups must cover users, permissions, enrollment and summaries. A restore may lose up to one day of summaries. The console must show the gap and honor deletions and revocations.

The initial target is 500 hosts. Database selection will follow load measurements.

## Access

- Users will have local accounts with two-factor login. Administrators will manage users, host groups and enrollment.
- Viewers must see only their assigned host groups in pages, searches, counts and exports. Apply that scope before aggregating incidents.
- The console will have no customer logins or customer tenants.

## Read-only scope

The console must hold no host administrator credentials and offer no command channel. For remediation it may link to the host's Web UI when enabled. Losing the console must never affect detection, response or local administration.

## Order of work

1. Size the storage and walk through outages with synthetic data.
2. Build signed delivery of health and finding summaries.
3. Pilot the read-only view with a quiet host, a disconnected host and mixed versions.

Delivery can ship before console correlation, which must wait for the evidence harness. Only one system per deployment may own fleet incidents, either the console or phpanel.

When the console owns incidents, it will group matching source IPs across distinct enrolled hosts within the [correlation window](../fleet-correlation-contract.md#correlation-rule-phpanel-side). Use observation times so delayed delivery cannot create a false match. Summaries without a source IP will stay in the per-host view.
