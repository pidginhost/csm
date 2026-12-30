# Abuse Report Contract (v1)

When `reputation.report.enabled: true`, CSM queues a minimized report for each eligible confirmed-abuse finding, one copy per usable target. This page defines the request a collector receives and the answers CSM understands.

Use it to build a private collector. The central abuse database implements the same contract and accepts `ed25519` targets only. Node setup is in [Threat Intelligence](threat-intel.md#abuse-reporting).

## What CSM reports

CSM reports a finding only when all of these hold:

- Its check maps to a class listed in `reputation.report.classes`. The mapping is in [Threat Intelligence](threat-intel.md#reported-findings).
- It has at least the severity listed there for its check.
- It names a source address that parses as an IP address.
- Its finding timestamp is not zero.
- The address comes from a source local accounts cannot write. See [Sources CSM does not report from](#sources-csm-does-not-report-from).
- That address passes CSM's protection checks. See [Addresses CSM does not report](#addresses-csm-does-not-report).
- For `spam`, the address does not belong to a shared mail service.
- For `web_attack`, the address comes from a complete, dated ModSecurity record and has no [customer standing](auto-response.md#customer-standing).

### Sources CSM does not report from

Other servers act on a report, so CSM never reports an address a local account or the sender could have chosen:

- Mail account compromises and mail, SMTP and FTP brute-force findings read from a syslog file. Any local account can write a line there. The same findings from the systemd journal or from the service's own log, such as Exim's, are eligible. This is the rule that keeps these findings from [blocking an address](detection-realtime.md#file-lines-alert-but-never-block).
- Findings from HAProxy's log while HAProxy may replace the client address it logs.
- Web findings whose client address the web server may have replaced, unless CSM verified it. See [Web addresses](#web-addresses).
- PHP relay findings. Their address comes from a mail header a local account can forge.

CSM therefore sends no `php_relay` reports at present. The class name stays valid in `reputation.report.classes`: CSM starts normally and logs that the class is not reported.

### Web addresses

A web server can log a client address from a request header. CSM verifies that address in the background before reporting it or using it to confirm an entry on the [central list](threat-intel.md#acting-on-the-central-list). The address must qualify under both the original and the current settings.

For nginx, CSM accepts a replacement address when the [nginx settings prove who supplied it](auto-response.md#verifying-an-address-with-the-web-peer-log), as for blocking.

When verification requires the [web peer log](detection-realtime.md#web-peer-log-and-forged-client-addresses), CSM uses the following rules.

| The peer log shows | Reported |
|---|---|
| The address connected itself | Yes |
| A remote proxy from `web_server.trusted_proxies` or `challenge.trusted_proxies` forwarded that request | Yes |
| Only a CDN edge you have not listed as a trusted proxy forwarded it | No |
| Any other peer sent the address | No |
| Nothing, or there is no peer log | No |

An Apache or LiteSpeed server that replaces client addresses and has no peer log therefore sends no reports from web attacks. The daemon logs the first report it withholds for lack of verification after startup. Reports from other services continue.

### Addresses CSM does not report

The protection checks exclude an address in any of these groups:

- Private, loopback, link-local, multicast, carrier-grade NAT, documentation, benchmarking and selected special-purpose ranges.
- Literal IPs and CIDRs in `infra_ips` and `firewall.infra_ips`.
- Cloudflare edges.
- Built-in or operator-configured crawler IP ranges.
- The firewall allow list, including address ranges, temporary entries and port-specific entries. While the firewall is off, the saved list still applies.
- The threat whitelist, permanent or temporary, and `reputation.whitelist`.
- The trusted proxies in `web_server.trusted_proxies` and `challenge.trusted_proxies`.
- The host's own interface addresses.
- The current addresses of infrastructure hostnames, while the CSM firewall runs.

CSM reads the allow list, whitelists and trusted proxies when it queues each report, and again just before it sends one, so a change applies without a restart. It discards a queued report whose address is protected by then. It refreshes the host's addresses every few minutes.

CSM queues no new reports if it cannot read the firewall allow list, could not load the threat whitelist at startup or has never read the host's addresses. A missing list on a new host counts as empty. Reports already queued stay queued until the lists can be read.

CSM checks customer standing when it receives a web attack finding, before it queues the report and before each delivery attempt. It discards reports for addresses that have gained standing. After a restart, only web attack reports wait for CSM to read logins recorded during downtime.

If customer history is unreadable at startup, CSM queues no new web attack reports and keeps pending ones until a restart reads the history. If the class is off, CSM discards its reports as it processes the queue. Other classes can continue.

Before sending a queued spam report, CSM checks the shared mail service list again. It discards that report if the list is unavailable or out of date, the sender is listed or spam reporting is off. Other reports can continue.

If the saved threat whitelist is damaged, CSM still uses readable addresses locally. A misplaced copy cannot change the expiry of a valid entry. Reporting resumes after a restart loads the full list.

These checks do not consult rDNS crawler results. Teredo clients are not excluded solely for using Teredo. For NAT64 and 6to4 sources, the range, `infra_ips`, Cloudflare and crawler checks also apply to the embedded IPv4 address.

## Request

```
POST <target url>
Content-Type: application/json
X-CSM-Node: <node_id>
X-CSM-Key: <key_id>
X-CSM-Timestamp: <unix seconds, UTC>
X-CSM-Nonce: <32 lowercase hex characters>
X-CSM-Signature: ed25519=<hex> | sha256=<hex>
Authorization: Bearer <token>          (hmac targets whose token_env variable is set)
```

These rules apply to every request:

- CSM posts to the configured URL as written and appends no path.
- Remote URLs must use HTTPS. Plain HTTP is accepted only for loopback hosts.
- CSM does not follow redirects. A 3xx answer is a failed delivery and is retried.
- Each request times out after 15 seconds.

## Body

```json
{"ip":"203.0.113.10","class":"bruteforce","count":1,"first_seen":"2023-11-14T22:13:20Z","last_seen":"2023-11-14T22:13:20Z"}
```

| Field | Value |
|---|---|
| `ip` | The source address in canonical text form. IPv6 is compressed and lowercase. An IPv4-mapped IPv6 address is sent as dotted IPv4. |
| `class` | `bruteforce`, `php_relay`, `credential_stuffing`, `bad_asn_egress`, `spam` or `web_attack`. CSM sends no `php_relay` reports at present; earlier releases did. |
| `count` | Observations in this report. Version 1 always sends 1. |
| `first_seen`, `last_seen` | RFC 3339 UTC time of the finding, or of its newest log line when that is older. It may carry fractional seconds. Version 1 sends the same value in both. |

The body carries no hostnames, account names, domains, mailboxes, paths or process data.

The signature covers the SHA-256 of the body. Verify against the raw bytes received, not a re-encoded copy.

## Signature

CSM signs a message built from six fields followed by the timestamp. Each field is written as a 4-byte big-endian length, then its bytes:

| Order | Field | Value |
|---|---|---|
| 1 | Node | `X-CSM-Node` value |
| 2 | Key | `X-CSM-Key` value |
| 3 | Method | `POST` |
| 4 | Path | Decoded path of the configured URL, or `/` when it has none. The query string is not included. |
| 5 | Body hash | SHA-256 of the raw body, 32 raw bytes |
| 6 | Nonce | `X-CSM-Nonce` value |

The `X-CSM-Timestamp` value follows as an 8-byte big-endian signed integer.

The path is the one in CSM's configuration. A collector behind a proxy that rewrites the path must verify against the original path.

### Algorithms

The transport selects the algorithm:

| Transport | Signature | Header |
|---|---|---|
| `ed25519` | An Ed25519 signature (RFC 8032, not prehashed) with the node's private key. | `X-CSM-Signature: ed25519=<128 hex characters>` |
| `hmac` | HMAC-SHA256 keyed with the `key_env` value exactly as set, not hex-decoded. | `X-CSM-Signature: sha256=<64 hex characters>` |

For `ed25519`, `key_env` must hold the 64-byte private key encoded as 128 hex characters, not a 32-byte seed. The collector verifies the signature with the public key it registered for that node and key ID.

This differs from the per-finding webhook, whose HMAC covers only the body.

## Collector checks

A collector must:

1. Find the key for `X-CSM-Node` and `X-CSM-Key`.
2. Rebuild the signed message from the raw body and headers, then verify the signature. Compare HMAC values in constant time.
3. Reject a timestamp outside a window you choose, for example five minutes either side of your clock.
4. Remember each node and nonce pair for that window and reject a repeat.

Answer these failures with 401 or 403, never 422. CSM keeps retrying queued reports, so approval or clock repair can restore delivery. Queue overflow can still discard reports during the outage; see [Delivery](#delivery).

## Test vector

This is a signature test using a documentation address. CSM's reporting gate excludes that address from real reports.

Inputs:

- `X-CSM-Node: node-1`
- `X-CSM-Key: key-1`
- Target URL `https://abuse.example.net/report`, so the path is `/report`
- The body shown in [Body](#body), without a trailing newline
- `X-CSM-Nonce: 0123456789abcdef0123456789abcdef`
- `X-CSM-Timestamp: 1700000000`
- HMAC secret `example-secret`

Body SHA-256:

```
56f3e2c77c1456d41f210109cd069f5795c66ea3d825af3ac5f1d0bc1a008d2c
```

Signed message, hex:

```
000000066e6f64652d31000000056b65792d3100000004504f5354000000072f7265706f7274
0000002056f3e2c77c1456d41f210109cd069f5795c66ea3d825af3ac5f1d0bc1a008d2c
000000203031323334353637383961626364656630313233343536373839616263646566
000000006553f100
```

Header:

```
X-CSM-Signature: sha256=ae5e149cc7789d78c65b30d8d52a372a6d3bb999a84355d88d42f9c1874666e8
```

An `ed25519` target signs the same message bytes.

## Responses

CSM ignores the response body.

| Answer | What CSM does |
|---|---|
| 2xx | Delivered. The report leaves the queue. |
| 409 | Treated as delivered. Use it only for a report already stored. |
| 422 | Dropped and counted as lost, never resent. Use it only for a body you will never accept. |
| 429 | Retried after a positive `Retry-After`, in seconds or as an HTTP date, capped at one hour. A missing, invalid, zero or past value uses one minute. Later reports for the target wait too. |
| 429 with `X-CSM-Retry-Scope: address` | Only reports of this address to this target wait, for a positive `Retry-After` of up to 24 hours. Each address has its own retry time, which survives a restart. Without a usable `Retry-After`, CSM treats it as an ordinary 429. |
| Any other status, timeout or network error | Retried after one minute. |

Repeated 429 answers can increase short waits. [Threat Intelligence](threat-intel.md#abuse-reporting) describes how waits grow while a collector keeps throttling.

## Delivery

### Queue

Reports first enter a bounded memory queue, then CSM writes them to disk. Memory overflow, failed persistence or a crash before persistence can lose reports. Normal shutdown drains accepted memory work to disk.

CSM discards queued PHP relay reports without sending them. It also discards reports queued under older address verification rules. Other persisted reports survive restarts and are sent to each target in queue order. When a target fails, its later reports wait for the next pass, unless it refused only [one address](#responses). Other targets can continue receiving theirs.

### Capacity

`reputation.report.spool_max` is one shared capacity across all targets. Each report uses one entry per target. When the queue is full, CSM drops the oldest entries across the whole queue, including entries for other targets.

### Target names

Target names identify queued destinations. Use unique, stable names: the last usable target with a duplicate name wins.

CSM discards a target's queued entries on the next delivery pass in each of these cases:

- You remove the target.
- You rename the target.
- A key error makes the target unusable at startup.

### Retries and duplicates

A retry sends the same body with a new nonce, timestamp and signature. The same report can therefore arrive more than once, for example when an answer is lost. Deduplicate on node and body hash, and answer 409 for a body already stored.

## Signed scored-set downloads

When `reputation.central.auth_target` names an `ed25519` target, CSM signs each scored-set download with that target's node key:

```
GET <set_url>[?since=<version>]
X-CSM-Node: <node_id>
X-CSM-Key: <key_id>
X-CSM-Timestamp: <unix seconds, UTC>
X-CSM-Nonce: <32 lowercase hex characters>
X-CSM-Signature: ed25519=<128 hex characters>
```

The signed message is built as in [Signature](#signature), with these differences:

- The method is `GET`.
- The path is the decoded path of the download URL. The query string is not signed.
- The body hash is the SHA-256 of an empty body.

Each request has a fresh nonce. CSM sends no body, no bearer token, no credentials from the URL and no other `X-CSM-` headers, and it does not follow redirects. A full download carries no `since`; a later one carries exactly one.

| Answer | What CSM does |
|---|---|
| 200 | Verifies the signed snapshot or diff, then uses it. |
| 304 | Keeps its current list. |
| 401 | Keeps its last verified list, logs that the node was refused, and tries again at the next refresh. |
| Any other status, timeout or network error | Keeps its last verified list and tries again at the next refresh. |

## Sample collector (Go)

This HMAC signature-verification skeleton is not a complete collector. `secretFor` returns the shared secret for a node and key ID, or nil when unknown. The body limit rejects oversized requests rather than verifying a truncated prefix.

Before using it, implement these at the marked point:

- The timestamp and replay checks above.
- Body validation.
- Duplicate detection.
- Durable storage.

Return 2xx only after storing the report. If a bearer token is configured, also verify it.

```go
// signedMessage rebuilds the bytes CSM signed for this request.
func signedMessage(r *http.Request, body []byte) ([]byte, error) {
	ts, err := strconv.ParseInt(r.Header.Get("X-CSM-Timestamp"), 10, 64)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	var msg []byte
	for _, f := range [][]byte{
		[]byte(r.Header.Get("X-CSM-Node")),
		[]byte(r.Header.Get("X-CSM-Key")),
		[]byte(r.Method),
		[]byte(r.URL.Path), // the path CSM was configured with
		sum[:],
		[]byte(r.Header.Get("X-CSM-Nonce")),
	} {
		msg = binary.BigEndian.AppendUint32(msg, uint32(len(f)))
		msg = append(msg, f...)
	}
	return binary.BigEndian.AppendUint64(msg, uint64(ts)), nil
}

func handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	secret := secretFor(r.Header.Get("X-CSM-Node"), r.Header.Get("X-CSM-Key"))
	msg, err := signedMessage(r, body)
	scheme, sigHex, _ := strings.Cut(r.Header.Get("X-CSM-Signature"), "=")
	sig, hexErr := hex.DecodeString(sigHex)
	if secret == nil || err != nil || hexErr != nil || scheme != "sha256" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(msg)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Check the timestamp window and the nonce here, then decode and
	// store the report. Answer 409 for a body this node already sent.
	w.WriteHeader(http.StatusNoContent)
}
```

For an `ed25519` target, check for the `ed25519` scheme and replace the HMAC step with `ed25519.Verify(publicKey, msg, sig)`.
