## Audit Log

CSM can ship its findings as JSON records to one or more SIEM-friendly sinks. There are two sink types: a JSONL file and RFC 5424 syslog. Both are opt-in via `csm.yaml`, and you can enable them together or independently.

The audit log carries source observations and notification findings. It includes sources that notification filtering or rate limits suppressed, so SIEM correlation can still identify the original observation. Records are deduplicated by observation identity within each batch, and against each destination's recent successful deliveries.

### Turning it on

1. Enable the [file sink](#file-sink-jsonl), the [syslog sink](#syslog-sink-rfc-5424), or both in `csm.yaml`.
2. Give the SIEM its history with [Backfill](#backfill).
3. Watch the sink health metrics in [Delivery failures and recovery](#delivery-failures-and-recovery).

Using Wazuh? Follow [Wazuh](#wazuh) for the collector settings and ready-made rules.

### File sink (JSONL)

```yaml
alerts:
  audit_log:
    file:
      enabled: true
      path: /var/log/csm/audit.jsonl    # default
```

Tail the file for an interactive view:

```bash
tail -F /var/log/csm/audit.jsonl | jq -c
```

Or hand it to a log shipper like Vector, Filebeat, or Fluentbit.

The default path is created with mode `0640` and the parent dir with `0750`.

#### Rotation

The packaged logrotate fragment rotates the file daily and keeps 14 compressed rotations. It uses `copytruncate` mode, so the daemon's open file descriptor stays valid across rotation and no SIGHUP is needed.

The 100 MB threshold permits early rotation when the host runs logrotate more often than daily. It does not cap growth between runs. The sink never drops records to stay under that size, because a detection flood would otherwise blind the audit trail until the next rotation.

On busy hosts, run logrotate more often than daily so the size trigger can take effect.

To keep the log longer, edit `/etc/logrotate.d/csm`. Upgrades and `csm rehash` keep an edited file and print a warning, because later changes to CSM's own version do not reach it. To take CSM's version again, delete the file and run `csm rehash`.

Installation and upgrades refresh the fragment, including upgrades through `csm rehash`.

If you move the audit log off the default path, add your own logrotate stanza for it. The packaged fragment names the default path only.

### Syslog sink (RFC 5424)

```yaml
alerts:
  audit_log:
    syslog:
      enabled: true
      network: udp                  # udp | tcp | unix | unixgram | tls
      address: 127.0.0.1:514        # host:port for udp/tcp/tls, path for unix*
      facility: local0              # default
      tls_ca: ""                    # optional PEM file for tls transport
```

The wire line is RFC 5424 with the JSON event embedded as the MSG body. Receivers that already understand the JSONL schema parse it the same way regardless of transport.

| Transport | Framing |
|-----------|---------|
| UDP and unix-datagram | One datagram per message. |
| TCP, TLS, and unix-stream | LF framing. |

An event too large for one datagram has its longest text shortened until it fits. The shortened field ends in `[truncated]`. The file sink and the stream transports keep the full text. If an event cannot fit at all, CSM drops only that event and logs its `finding_id`.

CSM severities map onto the standard syslog level set:

| CSM severity | Syslog level | Numeric |
|--------------|--------------|---------|
| CRITICAL     | crit         | 2       |
| HIGH         | err          | 3       |
| WARNING      | warning      | 4       |

Automated tests cover RFC 5424 output and UDP, TCP, TLS, Unix datagram, and Unix stream framing. Validate the chosen receiver configuration in a staging environment before production rollout.

### Wazuh

The examples read the [file sink](#file-sink-jsonl). They keep `finding_id` in every alert, so an alert leads back to the finding in CSM. The severities map like this:

| CSM severity | Wazuh 4.14 rule level | Wazuh 5.0 rule level |
|--------------|-----------------------|----------------------|
| CRITICAL | 14 | critical |
| HIGH | 10 | high |
| WARNING | 7 | medium |

The examples target Wazuh 4.14.12 and 5.0.0. Test with one line from the CSM file sink, preserving the original field order and spacing.

#### Collect the file

This step is the same for both versions. Add this to `/var/ossec/etc/ossec.conf` on the CSM host, then restart the Wazuh agent:

```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/csm/audit.jsonl</location>
  </localfile>
</ossec_config>
```

- Use the file sink, not the syslog sink. The JSON decoder does not read a record behind a syslog header.
- Wazuh skips a line longer than 64 KB, so a finding with very long details can be missing there. It is still in the CSM log.

#### Wazuh 4.14

The rules ship as [`csm-rules-4.14.xml`](examples/wazuh/csm-rules-4.14.xml). Wazuh's own JSON decoder reads the record, so no custom decoder is needed.

1. Copy the file to `/var/ossec/etc/rules/csm_rules.xml` on the manager. Its rule ids are 117200 to 117203. Change them if another custom rule uses them.
2. Paste a line from `audit.jsonl` into `/var/ossec/bin/wazuh-logtest`. It names the rule and its level.
3. Restart the manager with `systemctl restart wazuh-manager`.

Every key of the record is available under `data`, for example `data.finding_id`, `data.check` and `data.attack_techniques`. Wazuh 4.14 sets the MITRE ATT&CK fields of an alert from the rule and not from the event, so its MITRE ATT&CK dashboard does not count CSM findings. Filter on `data.attack_techniques` instead.

#### Wazuh 5.0

The integration, its decoder and three rules ship as [`csm-integration-5.0.json`](examples/wazuh/csm-integration-5.0.json). Wazuh 5.0 stores them in the indexer, so you load them through its API. You need `curl`, `jq`, the indexer's CA certificate, and a netrc file with an indexer administrator.

Run these steps in a dedicated Bash session. Replace the example indexer name. An error stops the session. Create the integration, decoder and rules in the draft space.

```bash
set -eo pipefail
wz() { curl -sS --fail-with-body --netrc-file ~/.wazuh-netrc --cacert root-ca.pem \
  -H 'Content-Type: application/json' -X "$1" "https://indexer.example.com:9200/_plugins/$2" -d @-; }

resource_id() { jq -er '.message | select(type == "string" and length > 0)'; }
f=csm-integration-5.0.json
integration=$(jq '{resource: .integration}' "$f" | wz POST _content_manager/integrations | resource_id)
decoder=$(jq --arg i "$integration" '{integration: $i, resource: .decoder}' "$f" | wz POST _content_manager/decoders | resource_id)
rules=()
for n in 0 1 2; do
  id=$(jq --arg i "$integration" --argjson n "$n" '{integration: $i, resource: .rules[$n]}' "$f" |
    wz POST _content_manager/rules | resource_id)
  rules+=("$id")
done
```

Continue only if all three rules were created. Every decoder in a space shares one root. If you have a root, keep it and check that it accepts CSM records. The CSM decoder attaches to it automatically.

Use this policy only for a new space dedicated to CSM. Its root accepts just CSM records. For multiple sources, follow the [Wazuh shared root setup](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html).

```bash
jq -n --arg d "$decoder" '{resource: {root_decoder: $d, enabled: true,
  index_unclassified_events: false, index_discarded_events: false,
  metadata: {title: "Custom policy", author: "admin", description: "Custom content", documentation: "", references: []}}}' |
  wz PUT _content_manager/policy/draft
```

Review every pending change in the draft space. Promotion includes changes from other integrations.

```bash
changes() { echo '{}' | wz GET "_content_manager/promote?space=$1" | jq --arg s "$1" '{space: $s, changes}'; }

draft=$(changes draft)
printf '%s\n' "$draft"
```

If the list is correct, promote it to the test space.

```bash
printf '%s\n' "$draft" | wz POST _content_manager/promote
```

Check a record with logtest. The answer must show `event.id` with the finding id and one matching rule:

```bash
tail -n 1 audit.jsonl | jq -R --arg i "$integration" '{integration: $i, space: "test", queue: 1,
  location: "/var/log/csm/audit.jsonl", event: .}' | wz POST _content_manager/logtest | jq .
```

Review the changes in the test space.

```bash
tested=$(changes test)
printf '%s\n' "$tested"
```

If the list is correct, promote it to the custom space. After promotion succeeds, create the detector.

```bash
printf '%s\n' "$tested" | wz POST _content_manager/promote

jq -n --args '{type: "detector", name: "csm", detector_type: "csm", enabled: true, triggers: [],
  schedule: {period: {interval: 1, unit: "MINUTES"}},
  inputs: [{detector_input: {description: "CSM audit log", indices: ["wazuh-events-v5-security"],
    custom_rules: ($ARGS.positional | map({id: .})), pre_packaged_rules: []}}]}' "${rules[@]}" | wz POST _security_analytics/detectors
```

Findings appear in `wazuh-findings-v5-security`. The decoder fills these fields:

| Wazuh field | Audit log key |
|-------------|---------------|
| `event.id` | `finding_id` |
| `event.action` | `check` |
| `event.start` | `ts` |
| `log.level` | `severity`, in lower case |
| `message` | `message` |
| `host.name` | `hostname` |
| `user.name` | `tenant_id` |
| `file.path` | `file_path` |
| `source.ip` | `source_ip` when it holds a single IPv4 or IPv6 address |
| `process.pid`, `process.executable` | `process.pid`, `process.exe` |
| `threat.technique.id`, `threat.technique.subtechnique.id` | `attack_techniques` |

The rules copy the technique identifiers into the finding. The whole record stays in `event.original`.

### Backfill

When you first turn on the audit log, the SIEM has no history. Use `csm export --since <when>` to dump prior findings in the same JSONL schema:

```bash
csm export --since 24h > recent.jsonl
csm export --since 2026-04-01T00:00:00Z > q2.jsonl
```

`<when>` is either an RFC 3339 timestamp or a duration relative to the current time (`24h`, `7d`).

The output is one JSON event per line on stdout, identical in shape to what the live sinks emit. You can pipe it straight into the same ingest pipeline.

The command requires a running daemon.

### Delivery failures and recovery

Each enabled destination retries independently after an open or write failure.

- The delay starts at one second and doubles up to one minute.
- A later dispatch retries a missing destination once its delay has elapsed. A quiet daemon waits until another finding arrives.
- Healthy destinations stay open during retries.
- Backoff resets after a successful delivery.
- Configuration changes take effect on the next dispatch.
- Reloading audit configuration waits for in-flight writes before replacing sinks.
- A full disk or a crash can leave part of a record in the file. CSM ends that line when it reopens the file, so only that record is unreadable.
- The firewall audit log, the Web UI audit log and the mail freeze log also start the next record on a new line after such a cut.

Failed deliveries are not replayed automatically. Use [Backfill](#backfill) to recover stored findings.

#### What to monitor

Failures and recovery are logged to journald. Two metrics on `/metrics` report sink health:

| Metric | Meaning |
|--------|---------|
| `csm_audit_sink_degraded{sink="jsonl"}` and `csm_audit_sink_degraded{sink="syslog"}` | One means a configured destination failed. Zero means it is healthy or disabled. |
| `csm_audit_events_dropped_total{sink}` | Counts events whose destination was unavailable or whose write failed. |

The degraded values are initialized when the audit pipeline first runs. Syslog health reflects local connection/write results, not an acknowledgment from the receiving SIEM.

### Schema

Every event, regardless of transport, has the same shape:

```json
{
  "v": 1,
  "ts": "2026-04-28T10:32:14.512938Z",
  "finding_id": "8e3f1c204c1d8b95",
  "severity": "CRITICAL",
  "check": "webshell_realtime",
  "message": "PHP execution primitive in uploads/",
  "details": "...",
  "file_path": "/home/customer/public_html/uploads/x.php",
  "hostname": "host.example.com",
  "attack_techniques": ["T1505.003"]
}
```

The `v` field is the schema version. CSM bumps it on incompatible changes and will not bump it for additive fields, so SIEM parsers can pin on `v: 1` and ignore unknown keys.

#### `finding_id`

`finding_id` is a stable 16-hex-char hash of the canonical fields (timestamp, check, severity, message, file path). Two emits of the same finding produce the same ID, so downstream dedup works across re-runs.

Distinct findings can share a legacy `finding_id` and still need separate records. The legacy `finding_id` remains an action correlation key. Collectors must not treat it alone as a unique-record key. Replay keeps the recorded ID so links to actions survive redaction and anonymization.

#### `ts`

The `ts` field records when CSM raised the finding. This includes findings from process monitoring, automatic actions, scanner health, and mail relay storage errors. It is independent of when a sink delivers the event.

A producer that builds a finding without a time gets the moment the daemon received it, so `ts` is never the zero time.

#### `context`

An optional `context` key carries background beside the details. An example is ModSecurity being switched off for the account a malware finding concerns.

`context` is not part of `finding_id` or receipt matching, so a change in it alone never produces a new record. Recognized credentials in context are redacted before alert and audit output, using the same policy as messages and details.

#### `attack_techniques`

This optional list gives the [MITRE ATT&CK](https://attack.mitre.org/) Enterprise techniques covered by the check. Look for `audit.fields.attack_techniques.v1` in `/api/v1/capabilities` to detect support.

- A check that covers two techniques lists both. A single finding may show only one. For example, package checks report both changes to binaries and added privileges.
- The key is missing when no technique fits. That covers posture, health and audit events, matches whose meaning depends on the signature rule, and findings that several techniques could explain.
- The identifiers follow ATT&CK Enterprise 20.2. A tool with an older catalog may not know the newest ones, such as `T1685`.
- Earlier rows lack the key. `csm export` applies the current mappings to older findings. Technique identifiers do not change `finding_id` or delivery receipts.

#### Incident inputs

These optional fields let a replay recover a finding's incident kind, correlation key and login targets. Older rows lack them. The log also holds repeat observations the daemon does not correlate again, so a replay can count more sightings than the host did.

| Key | Meaning |
|-----|---------|
| `source_ip` | The attacker address the finding names. |
| `cp_user` | The cPanel account a mail script ran as. |
| `spray_targets` | The accounts or mailboxes one source tried, for aggregate login findings. |
| `mail_login_failure` | `true` when an address finding was raised because the address failed mailbox logins. |
| `producer` | The reader that saw the finding's input, such as a log file or the journal. |

### Process context

Exec and outbound-connection findings on BPF-backed hosts carry an optional `process` object. It holds the PID, PPID, UID, user, cPanel account (when known), comm, exe, sanitized cmdline, and a parent chain. In the cmdline, `<redacted>` replaces recognized passwords, passphrases, tokens, authorization headers and URL credentials.

The field is omitted when no context is available, so existing parsers that ignore unknown keys see no schema change.

```json
{
  "severity": "HIGH",
  "check": "outbound_connection",
  "message": "Suspicious outbound connection",
  "process": {
    "pid": 4242,
    "ppid": 4200,
    "uid": 1001,
    "user": "alice",
    "account": "alice",
    "comm": "ncat",
    "exe": "/usr/bin/ncat",
    "cmdline": ["ncat", "203.0.113.10", "587"],
    "parent": {
      "pid": 4200,
      "ppid": 4100,
      "uid": 1001,
      "comm": "sh"
    }
  },
  "timestamp": "2026-05-07T12:34:56Z"
}
```

The parent chain may be truncated at depth 5. It may stop early if an intermediate parent has been evicted from the cache.

### What gets logged

CSM logs the source observations and notification findings that reach the audit dispatcher, deduplicated by observation identity within each batch. It logs them before three filters apply:

- The per-account rate limiter, so audit signal is not lost when email and webhook are throttled.
- The "blocked IP suppression" filter, so SIEM correlation sees events that operators were spared.
- The per-sink disabled-checks list. The audit log is not subject to email's `disabled_checks`.

Audit-log volume is therefore generally higher than the email or webhook stream. Plan SIEM retention accordingly.

### What does not get logged

#### Internal state changes

The audit log is not a replacement for `csm.history` (the bbolt history bucket). Only findings that pass through the audit dispatcher are emitted.

Internal state changes, such as daemon startup, reload events and config changes, live in journald via `csm.service` and are not mirrored here.

#### Secrets

Before a record is written, CSM replaces these values in the record's message, details, context and submitted login targets with `[REDACTED]`:

- recognized password fields,
- API tokens,
- command-line secrets, including database, FTP and numbered password options and passphrases,
- cPanel session identifiers.

CSM masks repeated and quoted values, including the displayed form of NUL-separated arguments. If a password value looks like another credential option, CSM masks both possible values.

Two limits apply:

- Records written by earlier versions are not rewritten, so an existing log keeps whatever it already holds.
- The active-finding snapshot and the pending queues are not redacted. They are process-local state that the daemon itself reads back and compares.

The exact scope is in [Redaction scope](#redaction-scope).

### Details

The sections below are reference material for collector authors and for edge cases.

#### Replays and receipts

CSM keeps a receipt for each observation a destination accepted. It uses the receipts to suppress replays for each sink separately.

- The daemon audits source observations even when they repeat an earlier finding or are filtered from operator notifications.
- Distinct observations keep their own identities. Recent replays of the same observation are suppressed per sink.
- Receipts are kept in bounded memory and survive temporary sink failures.
- A destination that missed a record can receive its replay without duplicating a healthy destination's record.
- A replay marks its receipt as recently used. When the receipt memory is full, CSM drops the receipts that have gone unused longest first.
- Receipt matching includes original details, scanner identity, source address or subnet, account, login targets, failed-login status and reader.
- Process enrichment alone does not create a new observation.
- Restarting or reconfiguring sinks clears receipts. Observations that are not in the receipt cache can be emitted again.

Auditing a repeated or filtered observation does not change which notifications CSM suppresses, or what other consumers of findings receive. Audit delivery still depends on the configured sink and on scan findings reaching the dispatcher.

#### Finding identity in the action log

Firewall actions caused by a finding carry the same `finding_id` in the [action log](action-log.md), including failed and refused attempts.

- The identity is captured before reason text is shortened.
- It survives queued retries, challenge timeouts, central-intelligence decisions, and 30-day repeat-offender blocks.
- Subnet and incident escalation link the latest known contributing finding.
- Database session blocks link the original database finding, not a synthetic IP candidate.
- Older stored evidence without an identity remains unlinked, and so do manual or maintenance operations. CSM does not reconstruct an identity from display text.

#### Times filled in by alert dispatch

Alert dispatch fills missing times on its own copy of the findings.

| Case | Result |
|------|--------|
| An unstamped input is reused for a later occurrence | It gets a fresh time and finding id. |
| A finding with an existing time is replayed | Its time and id are preserved. |

#### Redaction scope

Session redaction covers cPanel, WHM, Webmail, the shared server daemon, DAV and security purge log lines.

- It keeps the account name beside a session identifier.
- It leaves unrelated lines of a multiline finding alone.
- It leaves already redacted text unchanged when it runs again.

The same redaction runs on email digests and on new finding history in both the bbolt and the legacy JSONL backend. It therefore also covers the history the Web UI serves and exports as CSV.

Attack event messages are redacted before truncation, so a truncated line cannot hide a credential behind a cut service tag. Attack events store no finding details.

Account and IP attribution is read from the original finding, and finding IDs are computed from it too, so audit records still correlate with remediation records. Submitted login targets receive the same credential redaction as finding text.
