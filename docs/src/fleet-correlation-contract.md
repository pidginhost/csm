# Fleet Correlation Contract (v1)

The CSM agent correlates findings only on its own host. This contract describes how phpanel can group findings from several hosts using the existing optional webhook. It requires no new inbound port on a host.

The planned standalone [fleet console](design/fleet-console.md) will work without phpanel. It will use signed health reports and finding summaries, separate from the webhook below. Once cross-host correlation is available, a deployment using both must choose one owner for fleet incidents.

## What CSM already provides

With the webhook enabled and `alerts.webhook.type: phpanel`, CSM queues deduplicated findings for delivery as individual HMAC-signed POSTs.

Operator notification filters and rate limits do not remove findings from this stream. Each request carries a full finding.

```
POST <alerts.webhook.url>
Content-Type: application/json
X-CSM-Signature: sha256=<hex>      (HMAC-SHA256 over the raw body)
X-CSM-Hostname: <hostname>

{
  "hostname":  "host-7.example",
  "timestamp": "2026-05-29T10:00:00Z",
  "finding": {
    "check":     "ssh_bruteforce",
    "severity":  2,
    "source_ip": "203.0.113.10",
    "message":   "...",
    "timestamp": "2026-05-29T10:00:00Z",
    "tenant_id": "...",   // when known
    "domain":    "...",   // when known
    ...
  }
}
```

### Delivery and answers

CSM delivers queued findings in order. The [durable queue](api.md#phpanelspool) can drop the oldest records when full.

| Answer | What CSM does |
|---|---|
| 2xx | Treats the finding as acknowledged. |
| HTTP 400, 413 or 422 | Treats the record itself as refused: moves it to a bounded local archive, counts it as lost and sends the next finding. |
| Redirect | Does not follow it. A redirect does not acknowledge a finding. |
| Any other failure | Retries with backoff. Later findings wait behind it. |

Use 400, 413 or 422 only for a problem with that one record.

After a long run of refusals with nothing accepted, CSM stops archiving refusals and retries instead. The hold survives config reloads and daemon restarts. It ends after an accepted delivery.

### Fields to correlate on

These fields belong to the phpanel webhook. The planned console will identify hosts by enrollment and will receive no `cidrs` field.

- `hostname` identifies the reporting sensor.
- Use `finding.source_ip` when it identifies a remote source. Some outbound checks put a destination there.
- For `mail_subnet_spray` and `smtp_subnet_spray`, use `source_ip` when present (older findings). Otherwise use the single subnet in `finding.cidrs`.
- Other checks' `cidrs`, including `http_asn_crawl`, are response targets and must not become an attacker key.
- Severity is the CSM numeric enum (`0` warning, `1` high, `2` critical).

## Correlation rule (phpanel side)

1. Verify `X-CSM-Signature` (HMAC-SHA256 over the raw body) with the shared secret before trusting any field. Use the signed hostname. Reject unsigned or mismatched messages.
2. Group findings by attacker address within a sliding window of observation times. Matching CSM's 15-minute incident merge window is recommended.
3. When the same attacker address appears in findings from two or more distinct `hostname` values inside the window, open one fleet incident keyed on that address rather than per-host incidents.
4. Attach each contributing `(hostname, finding)` to the fleet incident's timeline, so an operator sees the spread across the fleet.

Use only the attacker address as the cross-host key. Account, mailbox and domain identifiers are host-local and collide across tenants, so do not use them as the cross-host key.

## Severity and de-duplication

- A fleet incident's severity is the max of its contributing findings.
- Findings carrying no attacker address (host-integrity events, config drift) are not fleet-correlated. They stay per-host.
- The same `(hostname, attacker address, check)` arriving repeatedly is the normal heartbeat of an ongoing attack. Collapse on the attacker address and count contributions rather than opening a new incident per message.

## Out of scope (v1)

- Peer-to-peer ingest between CSM hosts.
- Storing fleet incidents on host agents.
- Coordinating blocks across hosts. The webhook grants no control over a host. Any phpanel action needs separate authorization on that host. The planned console will be read-only.
