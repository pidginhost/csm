# Crawl Detector Calibration

The distributed crawl detector judges each site and URL pattern over a window of minutes. It removes the heaviest clients, then asks whether the remaining traffic is both far above the pattern's usual rate and spread over enough distinct clients. Every one of those settings, and the memory bounds behind them, must come from what real hosts served, not from guesses.

Two tools turn copies of a host's access logs into that evidence without retaining raw visitor identities:

- `scripts/domlog-stream` converts log copies into an anonymized bundle.
- `scripts/crawl-calibrate` replays bundles through exact models of the detector and writes a report.

Pseudonymous recordings are still private.

## Status: synthetic data only

**The tools are for synthetic data only.** This revision validates bundles and certified coverage, holds every experiment to operator limits, replays it through chronological sessions and judges the report against private acceptance assertions. Those gates have run on synthetic data only.

Until those contracts pass their tests and independent review, do not:

- convert private recordings,
- delete preserved recordings on the strength of these outputs,
- use reports to choose detector settings.

Real-data collection and conversion then require separate operator approval.

## Converting logs

`scripts/domlog-stream` converts local copies of domlogs into an anonymized record stream. The following example is for synthetic fixtures only, from a clean committed checkout. Use absolute local log-copy paths in the inventory:

```bash
# RECORDING_DIR is a mode-0700 synthetic scratch directory outside the checkout.
# Set WINDOW_MINUTES from the synthetic grid; do not reuse a real recording salt.
go build -o "$RECORDING_DIR/domlog-stream" ./scripts/domlog-stream
"$RECORDING_DIR/domlog-stream" convert \
    --limits "$RECORDING_DIR/limits.json" \
    --salt-file "$RECORDING_DIR/synthetic-salt" \
    --inventory "$RECORDING_DIR/inventory.json" --labels "$RECORDING_DIR/labels.json" \
    --bot-evidence "$RECORDING_DIR/bots.json" \
    --out "$RECORDING_DIR/host-a.records.jsonl.gz" \
    --volume-out "$RECORDING_DIR/host-a.volume.jsonl.gz" \
    --manifest "$RECORDING_DIR/host-a.manifest.json"
```

Each main pipeline also publishes a signed static Linux amd64 build, `domlog-stream-linux-amd64`, next to the `csm` binary in the package registry. On a host that accepts only CI builds, check its signature with `csm verify-release` before running it.

One conversion writes a bundle: a record stream, a volume stream and a manifest. The inputs are described below: the [inventory](#the-inventory), optional [bot evidence](#bot-evidence) and optional [labels](#labels). Every conversion is held to [conversion limits](#conversion-limits).

Every line goes through the detector's own record parser and request identity rules, with the same canonicalization. Deployed log escaping and proxy semantics still need qualification before real recordings can be trusted.

### What a record keeps

A record keeps:

- the logged time and order,
- the status,
- whether the request is dynamic or an expensive query,
- the Referer class: none, malformed, cross-site or same-site,
- a claimed bot identity with its verified-bot proof class,
- an infrastructure flag,
- the operator's label.

No path, query value, address, user agent or Referer is written.

### What becomes a pseudonym

These become salted pseudonyms that keep equality and the site/pattern hierarchy:

- sites,
- accounts,
- client bindings (the full IPv4 address or the IPv6 /64),
- episode names,
- URL patterns.

Two distinct names that would share a pseudonym stop the conversion instead of being merged.

Sites and accounts use the same pseudonyms as [recorded finding streams](finding-streams.md) under the same salt, so the two can be joined.

### The volume stream

A volume stream counts lines and bytes per site and minute, including lines without a usable target or client.

### Conversion limits

Every conversion needs `--limits FILE`: the same [limits file](#the-limits-file) a replay reads, so one file serves both tools. Every field is still required. The converter applies these:

| Field | Caps in a conversion |
|-------|----------------------|
| `max_input_bytes` | Each file read: an existing salt, the inventory, labels, bot evidence, the identity registry and each log copy, in bytes after decompression. |
| `max_total_input_bytes` | All of those files together. |
| `max_sites` | Sites in the inventory. |
| `max_coverage_minutes` | Minutes of the inventory period. |
| `max_rows` | Record plus volume rows written. |
| `max_site_records` | Records of one site. |
| `max_entries` | Array elements in the inventory, labels and bot evidence, registry names, log identities, distinct pseudonyms and untimed-loss ranges. |

The converter counts nested array elements, including aliases, log paths and label prefixes. Each log counts once for its file identity and once more for its content digest if nonempty. The registry counts both existing and newly added names. Issuing the same pseudonym again costs no extra entry.

The converter checks the site and period caps before opening logs. It counts log bytes after checking for gzip and before buffering lines. A limits refusal reports `input exceeds its limits`, publishes nothing and leaves the identity registry unchanged. The bundle does not record the limits file.

## The inventory

The inventory names the recording period, each site's verified identity and its log copies:

```json
{
  "period": {"from": "2026-09-20T00:00:00Z", "to": "2026-09-27T00:00:00Z"},
  "sites": [
    {"name": "example.com", "account": "acct1",
     "aliases": ["example.com", "www.example.com"],
     "logs": ["/srv/crawl-recording/raw/example.com",
              "/srv/crawl-recording/raw/example.com-ssl_log.gz"]}
  ],
  "trusted_proxies": ["198.51.100.9"],
  "infrastructure": ["192.0.2.200"]
}
```

| Part | Rule |
|------|------|
| Period | Bounded by whole UTC minutes, `from` inclusive and `to` exclusive. It must have ended. |
| Site names and aliases | Lowercase DNS names without a terminal dot, at most 253 bytes each. |
| Hosts | One host belongs to one site. An alias listed twice or naming another site is refused. |
| Log paths | Use absolute paths. The tool also accepts a relative path, but resolves it against the directory it runs in, which ties the inventory to that directory. |

### File form

The limits, inventory, labels and bot evidence files must be regular files, not symlinks, devices or FIFOs. They must be in their exact JSON form: every member spelled exactly and given once, no null values and nothing after the document.

### Aliases and Referers

Aliases decide which Referers count as same-site. A `www` host counts only when it is listed.

### Clients behind a trusted proxy

Behind a trusted proxy the client is the rightmost forwarded address only when the qualified proxy appends the original client there.

| Line | Counted as |
|------|------------|
| A proxied line without a usable forwarded address | Attribution loss. |
| A proxied line whose rightmost address is another trusted proxy (an unqualified second hop) | Attribution loss. |
| A line whose peer is not a plain address | An invalid client. |

None of these gets a client binding.

## Bot evidence

Verified-bot identity comes only from the host's own verified-bot list. The optional bot evidence file is an export of that list for the recording period. It holds the list's source revision and configuration digest, then published ranges and reverse-DNS verdicts. Each range or verdict is for one identity and valid from `from` (inclusive) to `to` (exclusive):

```json
{
  "format_version": 1,
  "d2_revision": "<40 or 64 hex digits>",
  "config_sha256": "<64 hex digits>",
  "proofs": [
    {"bot": "googlebot", "kind": "range", "prefix": "203.0.113.0/24",
     "from": "2026-09-20T00:00:00Z", "to": "2026-09-27T00:00:00Z"},
    {"bot": "googlebot", "kind": "dns", "addr": "192.0.2.60", "verdict": "positive",
     "from": "2026-09-20T00:00:00Z", "to": "2026-09-21T00:00:00Z"}
  ]
}
```

The `proofs` list is required. Use `[]` for an explicitly empty export.

### How a claimed identity is classed

The converter looks nothing up. It classes a claimed identity from the evidence file alone:

| Evidence | Proof class |
|----------|-------------|
| A range of that same identity held the client at the logged time | `range` |
| Otherwise, a verdict for that exact address | `dns` or `negative` |
| A user agent alone, another bot's range, an expired proof or contradictory verdicts | The claim stays unverified. |

The manifest records the evidence digest and its list revision. Bundle validation refuses a proof without that reference or a client binding.

### Bots verified by user agent only

A bot the host verifies only through operator-configured user-agent substrings (`reputation.verified_bots`) has no claimed identity here. Its requests are ordinary traffic in the bundle, and bot-label qualification must account for them separately.

## Labels

Labels are what the calibration measures detection delay and false positives against.

The optional labels file marks time ranges of a site as `attack` or `overload` (each with an episode name) or `healthy`. A rule can optionally apply only to a first path segment or a parameter-name prefix.

- Each rule requires nonzero RFC 3339 `from` (inclusive) and `to` (exclusive) timestamps.
- Matching preserves fractional seconds even though stream timestamps use whole Unix seconds.
- Prefixes match canonical query names, with ASCII letters lowercased and non-ASCII case preserved.
- The first matching rule wins, and anything else stays unlabeled.

## Handling real data

These rules are for later qualified real-data use. This prototype does not authorize it.

### Copying the logs

Nothing runs on the monitored host. The work follows this order:

1. After explicit collection approval, the operator copies the logs read-only into a private local directory (mode 0700).
2. Run the tool.
3. Review coverage against those copies and independently recorded handler/logging liveness.
4. Let the operator delete the approved copies.

Take each copy no earlier than the end of the recording period plus the lateness bound, so requests that complete after the last minute are already written. When a copy was taken earlier, exclude the minutes it cannot vouch for as `partial_minute`.

Streams, labels, inventories and reports stay outside the repository.

### The salt

The salt is created on first use with mode 0600 and must stay private. Reuse the finding-stream salt so the streams join.

### The identity registry

The identity registry records every site, account and episode pseudonym the salt has issued, as keyed digests. It refuses a later bundle whose different name would take one. It is locked while a conversion runs.

Keep one identity registry per salt, in the salt's directory. The tool derives its filename as `registry-<salt SHA-256>.json`, using the full lowercase hex digest of the salt bytes.

Optional `--registry FILE` must name that same file. Another filename or directory is refused, even with `--new-registry`. Directory symlink aliases are accepted.

| Situation | What to do |
|-----------|------------|
| The run creates the salt | Nothing. The run starts the registry. |
| The salt exists but never had a registry, such as the finding-stream salt | Pass `--new-registry` on the first conversion only. It is refused once a registry exists. |
| The registry is missing and you pass no flag | The run stops. It does not start an empty registry that would forget issued pseudonyms. |
| An earlier tool wrote a custom registry filename | Stop conversions. Move that registry and its lock to the derived names before reusing the salt. |

Do not start an empty registry to replace existing history.

Back up the salt, registry and persistent `.lock` file together, and restore them together. Never remove or replace the lock during conversion.

[Identity registry rules](#identity-registry-rules) has the remaining rules.

### What the converter refuses

- The tool refuses to run from an unknown or modified build.
- It refuses input past its [conversion limits](#conversion-limits).
- It refuses to replace an existing output.
- It publishes nothing unless every log was read.
- A second path or hard link to a copy already read is refused.
- A copy whose decompressed content repeats another is refused.

Each log copy must be a regular file that stays unchanged while it is read. Reads stop at its initial size. Size, modification time and change time must still match afterward, so restoring the modification time cannot hide a rewrite.

Snapshot checks support Linux and macOS. Other platforms refuse conversion.

### The manifest

The manifest is published last. It records:

- the digests of every input (as read and decompressed) and output,
- the tool revision,
- the period,
- per site, the observed extent and the bytes read.

Every line read is either a record or exactly one of:

- oversized,
- refused by the parser,
- invalid time,
- time in the future,
- time outside the period,
- a final line without a newline, which is incomplete and never a request.

Records without a usable target or client are counted too. Record bytes are in the volume stream, and every other byte is counted as unplaced.

For lines without a usable time, the manifest keeps the logged times of the timed lines around them. That bounds where the lost requests belong.

### Identity digests in the manifest

The manifest also lists every site, account and episode pseudonym of the bundle with the full keyed digest it is a prefix of. Bundles replayed together must agree on every digest. Bundles converted against a forked or restored registry therefore cannot merge two names unnoticed.

### Observed extent is not coverage

The first and last timed lines describe an observed extent, not proof of complete minutes. The manifest keeps them apart from coverage. Only a coverage proof certifies minutes. An idle log alone cannot certify zero traffic.

## Replaying an experiment

`scripts/crawl-calibrate` replays an experiment through exact models of the detector. Build it from a clean committed checkout as well:

```bash
go build -o "$RECORDING_DIR/crawl-calibrate" ./scripts/crawl-calibrate
"$RECORDING_DIR/crawl-calibrate" --experiment "$RECORDING_DIR/experiment.json" \
    --limits "$RECORDING_DIR/limits.json" --out "$RECORDING_DIR/experiment.report.json"
```

### The experiment file

The experiment file lists the bundles in chronological order, the parameter sets to replay and the truth of every scored episode. Paths are relative to the experiment file's directory unless absolute. The experiment must be a regular file in its exact JSON form, at most 1 MiB.

```json
{
  "format_version": 1,
  "identity_version": 1,
  "window": 10,
  "runs": [
    {"params": {"w": 10, "r": 3, "f": 5, "k": 20, "d": 50, "c": 80,
                "baseline": {"alpha": 0.02, "min_obs": 1, "min_age": 10080, "floor_per_min": 1}},
     "sketch": {"m": 64, "h": 128, "seed": 7}}
  ],
  "fixtures": [],
  "bundles": [
    {"manifest": "week1.manifest.json", "records": "week1.records.jsonl.gz",
     "volume": "week1.volume.jsonl.gz", "coverage": "week1.coverage.json",
     "role": "training",
     "states": [{"from": 29840820, "to": 29850899, "state": "normal"}]},
    {"manifest": "day8.manifest.json", "records": "day8.records.jsonl.gz",
     "volume": "day8.volume.jsonl.gz", "coverage": "day8.coverage.json",
     "role": "scoring", "score": [{"from": 29850900, "to": 29852339}],
     "states": [{"from": 29850900, "to": 29852339, "state": "normal"},
                {"site": "dom-0a1b2c.example", "key": {"level": 2, "key": "k-0123456789abcdef"},
                 "from": 29851500, "to": 29851560, "state": "protected"}]}
  ],
  "truth": [
    {"episode": "e-0123456789abcdef", "label": "attack", "site": "dom-0a1b2c.example",
     "keys": [{"level": 1, "key": "k-1111111111111111", "parent": "k-0123456789abcdef"}]}
  ]
}
```

`alpha` is the weight of each new minute in the baseline. Keep it small: with a large one the baseline follows a slow ramp and hides it.

Without parameter sets the report holds only volume, silence and shape diagnostics. State declarations and truth definitions are validated even without runs.

Each run may also declare `"detail": {"s": 4, "k1": 16, "k2": 8}`: S detailed sites with K1 L1 and K2 L2 keys each. The limits hold it to the site and key caps.

A later bundle may declare lifecycle steps that run before it is replayed:

```json
"restore_before": true,
"evict_before": [{"site": "dom-0a1b2c.example",
                  "key": {"level": 1, "key": "k-1111111111111111", "parent": "k-0123456789abcdef"}}]
```

Each step is optional and applies to every run, including a sketch run's exact partner. If requested, each session restores its own snapshot under the same configuration before dropping the detail of any listed keys. Both steps need parameter sets and are refused on the first bundle. Targets must be unique and name a site pseudonym. A session that refuses the restore or an eviction is a grid error. Examples include a site key, a key the session does not hold or a key with an active finding. Scorers and key reports carry on across the boundary. The steps exercise the restored and evicted cohorts on synthetic data. No external snapshot can be supplied.

### The limits file

Every replay needs a limits file. It caps what one experiment may read, hold and compute. Like the experiment, it must be a regular file in its exact JSON form, at most 64 KiB. Every field is required and must be a positive integer:

```json
{"max_input_bytes": 67108864, "max_total_input_bytes": 268435456,
 "max_rows": 1000000, "max_site_records": 1000000, "max_sites": 16, "max_keys": 256,
 "max_coverage_minutes": 100000, "max_fixture_rows": 1000000, "max_runs": 4,
 "max_report_events": 1000, "max_state_bytes": 1073741824,
 "max_entries": 16000000, "max_work_units": 68719476736}
```

| Field | Caps |
|-------|------|
| `max_input_bytes` | One decompressed bundle file, synthetic log or profile. |
| `max_total_input_bytes` | All decompressed bundle files and synthetic logs across all runs. |
| `max_rows` | Record plus volume rows of one bundle. |
| `max_site_records` | Records of one site in one bundle. |
| `max_sites` | Distinct sites across all bundles. |
| `max_keys` | Distinct site keys one session holds, including site keys and evicted ones. |
| `max_coverage_minutes` | Minutes of one bundle period, and the diagnostic window. |
| `max_fixture_rows` | Rows one fixture generates. |
| `max_runs` | Parameter sets. |
| `max_report_events` | Finding events in the report, across all runs and both sessions of a sketch run. |
| `max_state_bytes` | Packed state reserved for all sessions at once. |
| `max_entries` | Metadata entries held at once. |
| `max_work_units` | Work across all bundles, runs, fixtures, measurements and acceptance checks. |

Rows and bytes alone do not bound the work. Quiet minutes, keys and runs multiply it, so each has its own cap.

The report records the SHA-256 of the limits file.

#### How state and work are counted

Each run reserves `max_keys` keys in each of its sessions. A key holds its hour-of-week profile and its window totals. With a sketch it also holds the footprint estimate, and the run keeps an independent exact session. One fixture replay at a time adds its four keys.

Work units estimate replay operations. Each row costs its bucketing and, at each of its keys, entering and leaving a window and W residual scans. Each covered minute of each key costs W expectations and, with a sketch, the composition of W summaries. Sketch updates include scanning counters and moving hashes. The estimate also covers metadata, diagnostics, episode comparisons and report samples.

The tool reserves fixture work, including client generation, before reading any bundle. It checks the largest fixture against the entry budget then checks each fixture again alongside retained bundle data before generating it.

The entry budget covers the experiment, truth tables, identities, sites, keys, diagnostic samples, state declarations, episode minutes, volume rows, usable spans, finding details and the samples key reports keep. Temporary reservations cover metadata copies, validator maps, record copies, pending comparisons and report calculations. The tool reserves space for window histograms before training and scoring. Window entries stay charged across bundles until they expire or are evicted.

Restores reserve space for the snapshot and rebuilt windows, and work for checking state declarations and sketch summaries. Volume reports count both lines and bytes for host, pooled site and individual site distributions. Each site's summary occupies a report entry even when it has no usable minutes.

#### When an experiment is refused

The limits are checked before anything they bound is read or allocated:

1. An unreadable or malformed limits file is refused before the experiment is read.
2. Before opening any bundle, the tool checks the parameter sets, fixtures, scoring spans and learning states. A parameter outside its domain is a grid error. Exceeding a cap or overflowing a calculation is a limits refusal.
3. The tool checks each manifest's period, sites, rows and site records before opening the proof. It checks proof times before opening either stream.
4. The tool checks actual bytes and rows independently of declared totals. A byte limit takes precedence over a decoding error caused by the interrupted read.
5. An evaluation with a non-finite result leaves an active finding uncertain. It cannot start or clear a finding, train a baseline or count as a judged minute. Calibration stops without a report.

A limits refusal writes no report. Its message is fixed: `experiment exceeds its limits`.

### Rules for bundles

Bundles in one experiment must:

- share one salt and identity contract,
- follow one another in time without overlap,
- agree on every identity digest.

A digest disagreement means their identity registries forked or one was restored from an older copy. The experiment is refused.

Each bundle is read once. It is refused in any of these cases:

- Its manifest is not exactly what domlog-stream wrote.
- A site is not a unique pseudonym.
- Any row, digest or total disagrees with the manifest.

### The coverage proof

Replaying needs a coverage proof for every bundle. The operator builds it from evidence independent of the logs:

- the collection record,
- handler and logging liveness,
- a measured bound on how long after its logged time a request can be written.

The proof names the manifest by digest. For every site, certified spans and reasoned exclusions (`partial_minute`, `collection_gap`, `liveness_unknown`, `topology_change`) must together cover every minute of the recording period exactly once. It cites evidence only by digest:

```json
{
  "format_version": 1,
  "manifest_sha256": "<SHA-256 of the manifest file>",
  "lateness_seconds": <measured completion-delay bound>,
  "evidence": [
    {"kind": "collection", "sha256": "<digest>"},
    {"kind": "logging_liveness", "sha256": "<digest>"},
    {"kind": "lateness", "sha256": "<digest>"},
    {"kind": "pre_application", "sha256": "<digest>"}
  ],
  "sites": [
    {"site": "dom-0a1b2c.example",
     "spans": [{"from": 29840821, "to": 29840838}],
     "excluded": [{"from": 29840820, "to": 29840820, "reason": "partial_minute"},
                  {"from": 29840839, "to": 29840839, "reason": "partial_minute"}],
     "rejects": [{"from": 29840827, "to": 29840827, "category": "no_target",
                  "lines": 1, "evidence": "<digest of the pre_application entry>"}]}
  ]
}
```

| Case | Result |
|------|--------|
| A bundle has no proof | It contributes diagnostics over each site's observed extent only. The report says its coverage is unqualified. |
| A site has no independently certified minutes | It remains in the bundle. Use an empty certified-span list and reasoned exclusions covering its whole period. It contributes no replay windows, while other qualified sites remain usable. |

### Which minutes a replay uses

A replay uses only certified minutes without unknown loss. Only covered records contribute to windows, baselines and detections.

The replay removes:

- a minute with a targetless or unattributed record,
- every minute a line without a usable time may belong to. Those are the minutes between the timed lines around it, widened by the lateness bound.

A `rejects` entry keeps those minutes only when independent evidence shows that exactly that many targetless or oversized lines were refused before the application ran. The HTTP status alone is not such evidence.

Removed minutes break windows like any unknown minute and never train a baseline.

### Lateness and log order

These bounds assume each copy lists requests in the order they completed. The manifest records, per copy, how far any logged time trails an earlier one. That disorder is a lower bound on completion delay, so a proof whose lateness bound is smaller is refused.

The declared disorder must also cover inversions between the timed neighbors of lost lines, including neighbors outside the recording period.

## How a replay runs

Each parameter set replays one session through all bundles in order. Every minute is judged against the history learned before it and only then learned, so held-out minutes never inform earlier ones.

Windows run on across adjacent bundles. A gap between bundles restarts every window.

The rules below speak of keys. A key is what the detector judges: a URL pattern, at a level such as L1 or L2, or the site as a whole.

### When a minute trains a baseline

A minute trains a baseline only when all of these hold:

- Its state is declared `normal`.
- No finding is active on the key.
- Either a complete window judged its traffic, or the minute was observed silent.

An idle key learns its silent minutes later, when it becomes active again. It learns the covered minutes declared `normal` in which it had no traffic, once only. Unknown minutes never become zeros.

A minute with no declared state is unknown and never trains.

Minutes declared `protected`, `degraded` or `recovery_hold` do not train a baseline either. That holds whether the protection was applied or only decided.

### Which state declaration applies

The most specific declaration applies, in this order:

1. The key's own declaration.
2. The declaration of its nearest ancestor. An L2 key's declaration covers its L1 keys, and the site key's covers every key.
3. The declaration made for the site.

### While a finding is active

When a finding starts, the key's hour-of-week profile and its trust are pinned until a complete window clears it. A coverage gap leaves the finding active but uncertain, and it never counts as a new finding.

## Findings and episodes

A High transition is the only finding event. Only transitions in a `scoring` bundle's scoring spans are reported. Findings still active from training appear as active when scoring began.

An episode is detected by the first transition that meets all of these:

- It happens in a scored minute.
- It is at a key the episode's truth entry names.
- Its window holds the episode's requests.

Ancestor findings that were already active are listed, never credited.

Every labeled episode in a scoring bundle needs a truth entry for its site. A window's majority label is only a suggested class for review.

### Undetected episodes

| Undetected episode | Reported as |
|--------------------|-------------|
| It began outside the scoring spans | `not_scored`, not a qualified detector miss. |
| None of its counted requests was replayed in a scored minute | `not_scored`, not a qualified detector miss. |
| Its later requests were replayed and scored | A miss. |

Relevant anomalous windows keep their margins even when an already active finding prevents a new detection.

[Episode onset](#episode-onset) explains where an episode starts.

## The report

### Provenance

The report records its provenance:

- the experiment, limits and calibrator digests,
- the salt fingerprint,
- per bundle, its role and scoring spans, manifest and proof digests, converter revision, period and bot evidence.

### Diagnostics

Per bundle and site the report records certified and covered minutes, excluded minutes by reason, every line count and unplaced bytes. Excluded minutes are counted, not listed. `usable` lists the minutes a replay may use: the certified spans left after unknown loss, none without a proof. `unknown_minutes` is the rest of the bundle period, so the period and the usable spans give the unknown intervals. The report-wide `unplaced_bytes` sums the per-site values.

`volume` counts lines and bytes per minute over usable minutes only. A usable minute without a logged line counts as zero, at the start, middle or end of a span alike:

- host samples: one per minute any site may use, summing the sites that may use it,
- site samples: one per site and usable minute.

`site_volumes` gives each site's own distribution over its usable minutes. Lines logged in other minutes are left out, and a bundle without a proof adds no samples.

`observed_volume` keeps the unqualified diagnostic: host lines and bytes per minute over the observed extent within the recording periods, and site samples only for site-minutes with lines. Gaps between bundles contribute no zero-traffic samples.

The report also holds:

- in-file timestamp disorder across all validated records, including excluded minutes,
- how many patterns and clients are active per window.

Diagnostic windows continue across adjacent bundles and restart at coverage gaps. Key churn counts each site key only once across the experiment and combines samples in the same UTC hour.

The silence diagnostic joins adjacent spans but stops at an unknown gap. A silent run alone does not certify zero traffic.

### Results for each parameter set

For every parameter set the report lists:

- each scored transition with its margins, scope, window labels, suggested class and credited episodes,
- per site and UTC day: the scored and judged minutes, requests by label, transitions and credited transitions,
- each truth episode's outcome, detection delay, margins and scope match,
- key and client peaks over scored minutes.

Key reports list every key the deciding session holds at the end, by site and key, including keys never judged in a scored minute:

- `slots`: all 168 UTC hour-of-week slots of the final baseline. Each gives its observations, its last learned minute and that minute's age at the site's last replayed minute, its mean in requests per minute, and whether a window judged then would trust it. Trust needs a key old enough, enough observations and a positive mean. An idle key's slots include the silent normal minutes it would learn when its traffic returns.
- cohorts: `trained` when any slot is trusted, else `cold`. `evicted` marks detail that was evicted and came back. `restored` marks a baseline kept from a restored snapshot and neither invalidated nor evicted since. A key can be evicted or restored and also cold or trained.
- `judged`: the key's complete, scored and finite windows.
- `rate`: window requests per minute.
- `ramp`: the rise of that rate from the previous minute, in requests per minute, when both minutes were judged. A fall counts as zero. No sample spans a gap or precedes the first judged window.
- `top_k_share`: the share of bound window requests the K largest bindings hold, over windows with bound requests. Requests without a binding are left out.
- `peak_window` and `peak_frequencies`: the earliest minute of the largest window total, and its requests per binding, one sample per binding.

Each distribution gives its sample count and nearest-rank p50, p99 and max. The samples use exact window counts, even when a sketch decides. Cohort flags and slots describe the final baselines; the samples cover all scored evidence, including windows judged before a restore or eviction.

With a sketch, the report also lists an independent exact session's outcomes, lost or extra decisions and lost findings. Beside them it shows how far the bounds fall below the exact values of the same window. These sketch comparisons use only scored minutes. Both sessions still learn from training and other unscored minutes.

Fixtures add synthetic attacks from clients that send one, three or twenty requests each, with optional padding and churn. Each fixture is replayed on its own, without the history learned from the bundles. Its truth is its own attack L1 key, so a finding at an ancestor key never detects it.

## Measuring full-bounds cost

`--full-bounds DIR` adds a synthetic measurement of every run at its full declared detail. `--profile DIR` also writes CPU, heap and allocation profiles of each measurement:

```bash
"$RECORDING_DIR/crawl-calibrate" --experiment "$RECORDING_DIR/experiment.json" \
    --limits "$RECORDING_DIR/limits.json" --out "$RECORDING_DIR/experiment.report.json" \
    --full-bounds "$RECORDING_DIR/bounds" --profile "$RECORDING_DIR/profiles"
```

With `--full-bounds`, every run needs a sketch, `detail` and `full_bounds`. Durations are in nanoseconds:

```json
"detail": {"s": 1, "k1": 2, "k2": 1},
"full_bounds": {"inventory": 2, "minutes": 20, "retired": 1, "retention_minutes": 10080,
                "per_key": 300, "seed": 9,
                "read_budget": {"per_file_bytes": 4096, "per_tick_bytes": 6144,
                                "per_file": 60000000000, "per_tick": 120000000000}}
```

Both flags need nonempty directory names. Without `--full-bounds`, either a run with `full_bounds` or the `--profile` flag is a grid error.

### What the measurement replays

The measurement builds `inventory` synthetic sites. The first `s` are detailed, each with `k1` L1 keys spread evenly over `k2` L2 keys. One session with the run's parameters and sketch replays three phases:

1. A prelude on the first site. It cycles `retired` temporary L1 keys, one minute each, and evicts each one. It then evicts one live L1 key, which the history brings back. This models a retention cut: older history is left out. The tool checks that only the site key and its parent remain, with one more retired ID than `retired`.
2. `retention_minutes` of normal history, starting on an hour. Each site has one client. Each minute it sends one request per L1 key, or one queryless request on a site without detail. A key learns nothing until its first complete window. After it, the history must teach every hour-of-week slot at least `min_obs` times. `retention_minutes` must also reach `min_age`.
3. `minutes` measured minutes. Each L1 key, and each site without detail, gets `per_key` requests from fresh clients. Every key must raise a finding in the first high minute and keep that pin throughout measurement. A later finding would include high traffic in the training history.

At the end every live key must hold W full minute summaries, all 168 slots, an active finding and its full pin. The checkpoint must hold `retired` retired IDs and the one reintroduced key. If the load cannot fill that state, the measurement fails.

`minutes` must be at least W. `per_key` must exceed the sketch's M and H, so every summary fills. `k2` must not exceed `k1`, so every L2 key has a leaf.

### What is measured

The tool writes the session to `run-<index>/full-bounds.snapshot` in the measurement directory. It reads the file back from disk and checks the state it holds. It then restores it, which must invalidate nothing, and checks that the restored session serializes to the same bytes. The report's `full_bounds` holds one sample per run:

| Field | Meaning |
|-------|---------|
| `wall_seconds`, `cpu_seconds` | Wall time and combined process user and system CPU over the whole measurement. |
| `max_minute_seconds` | The longest replay of one measured minute. |
| `max_lag_seconds` | The largest completion lag. Each measured minute is released one minute after the previous one. Its lag is the backlog left at its release plus its own replay time. This is not log lateness. |
| `checkpoint_write_seconds`, `restore_seconds` | Writing, syncing and closing the checkpoint; restoring it. |
| `peak_rss_bytes` | The process high-water resident set. |
| `peak_heap_bytes`, `total_alloc_bytes` | The largest sampled live heap of the process, and the bytes allocated during the measurement. |
| `checkpoint_bytes`, `write_bytes`, `read_bytes` | The checkpoint's size, and the bytes written to and read from disk. |
| `ticks`, `peak_keys`, `peak_records`, `peak_work` | Site minutes replayed, and the most live keys, records and work units in one measured minute. |
| `pinned_keys`, `retired_keys`, `restored_keys`, `reintroduced_keys`, `full_key_minutes`, `populated_slots` | The state the checkpoint held. |

Every field must be positive and finite, or the measurement fails. Work counts each record's key updates plus the summary entries each evaluation visits. `resources` gives p50, p99 and max over the measured minutes of minute seconds, lag seconds, records and work.

Heap samples are taken at setup, after the history, after every measured minute, with the checkpoint in memory and with both sessions resident. Each sample covers the whole process, including every run's replay sessions, which stay live while measurements run. Peak RSS covers everything the process did before, including earlier runs. For comparable numbers, measure one candidate per process. `--profile` changes the sample: CPU profiling inflates `cpu_seconds` and `wall_seconds`, and the heap and allocation profiles cover the whole process. Profiled and unprofiled samples are not comparable.

### The read exercise

After the measurement, the tool writes one synthetic log of 10000 bytes per inventory site into the run directory, each site in its own account. It drains them through a budgeted model of a log follower:

- Each tick serves one site per account per round and gives each file at most one turn.
- A turn stops at the file's byte or time cap; a tick stops at its own.
- A stall ends a file's turn without blocking the others. Partial reads still count.
- A replacement or decrease in file size resets the offset, even when the file is still longer than the offset.
- The account and site cursors carry over to the next tick.

`read_ticks` lists each tick's bytes and time by site pseudonym, its total and its elapsed time, in nanoseconds. Every tick must make progress, no file may rotate, and every log must be read once, in order, to its end. A read that returns after its deadline fails the measurement. These ticks are scheduler evidence on synthetic files, not follower evidence from a host. They are kept apart from checkpoint I/O.

### Directories and limits

Create both directories before running the tool. They must belong to you, allow you to write and enter, and deny writes by others. Use paths without symlinks for both directories and the report. Choose a separate report name in an existing directory. Nothing a run would create may exist yet: `run-<index>` in the measurement directory, and `cpu-<index>.pprof`, `heap-<index>.pprof` and `allocs-<index>.pprof` in the profile directory. The index is the run's zero-based position. The tool checks all of this before reading any bundle. It creates run directories at mode 0700 and every file at mode 0600, never over an existing path. An empty profile fails the measurement. Each profile must fit `max_input_bytes` and the remaining work allowance.

The limits hold every measurement before anything runs:

- Its sites count against `max_sites` and the site pseudonym space.
- Its live keys plus retired IDs count against `max_keys`.
- Its prelude, history and measured minutes count against `max_coverage_minutes`.
- One site's measured minute counts against `max_site_records`, the whole inventory's against `max_rows`.
- Its two sessions and two checkpoint copies count against `max_state_bytes`, on top of the runs' own reservation.
- Three session copies, raw minute samples, sorting space and read results count against `max_entries`.
- Its replay, checkpoint and restore count against `max_work_units`.

Before opening any bundle, the tool reserves the synthetic logs for all runs against the same input allowance as the bundles. It charges work for each byte written and read and each inventory scan. It reserves the minimum ticks and site turns implied by the byte caps, then checks any extra work and report entries before each tick.

A measurement that fails writes no report. What it already wrote stays; remove it before measuring again. Without a process resource source on the system, the message is `resource measurement is unavailable on this system`. Any other measurement failure says `resource measurement failed or is incomplete`. Examples are a load that cannot fill the state, a read past its deadline, a read exercise that stalls, an empty profile, or a restore that does not match.

## Acceptance assertions

`--assertions FILE` judges the report against a private assertions file, frozen with the experiment before any held-out run:

```bash
"$RECORDING_DIR/crawl-calibrate" --experiment "$RECORDING_DIR/experiment.json" \
    --limits "$RECORDING_DIR/limits.json" --out "$RECORDING_DIR/experiment.report.json" \
    --assertions "$RECORDING_DIR/assertions.json"
```

### The assertions file

Like the experiment, the assertions file must be a regular file in its exact JSON form, at most 1 MiB:

```json
{"format_version": 1,
 "workload_revision": "<SHA-256 of the experiment file>",
 "assertions": [
   {"name": "attack-detected", "metric": "episode_detected", "run": 0,
    "site": "dom-0a1b2c.example", "episode": "e-0123456789abcdef",
    "statistic": "value", "op": ">=", "limit": 1, "min_samples": 1,
    "allowed_error": 0, "units": "bool"},
   {"name": "coverage", "metric": "certified_coverage", "run": 0,
    "statistic": "value", "op": ">=", "limit": 1, "min_samples": 1,
    "allowed_error": 0, "units": "bool"}
 ]}
```

`workload_revision` is the lowercase SHA-256 hex of the experiment file's exact bytes, as `sha256sum` prints it.

| Member | Rule |
|--------|------|
| `name` | Required, nonempty and unique in the file. |
| `metric` | Required, one of the metrics below. |
| `run` | Required, a zero-based index into `runs`. `certified_coverage` uses 0. |
| `site`, `key`, `cohort`, `slot`, `episode`, `fixture` | Optional selectors, only where the metric takes them. `cohort` is `cold`, `trained`, `evicted` or `restored`; `slot` is 0 to 167. |
| `budget` | Required by `headroom_` metrics and refused on the others. Finite and positive. |
| `statistic` | `value`, `min`, `p50`, `p99` or `max`, as the metric allows. |
| `op` | `<=` or `>=`. |
| `limit` | Required and finite. |
| `min_samples` | Required, at least 1. |
| `allowed_error` | Required, finite and at least 0. |
| `units` | Required, the metric's units. |

A required member must be present even when its value is zero. Only selectors and `budget` may be omitted. Selectors cannot be empty. Slot zero is valid. The tool refuses unknown members, duplicates, nulls, trailing data and an empty list. It refuses unsupported selectors, names, units and statistics. Limits and tolerances must stay finite when added or subtracted. A nonzero limit or tolerance that rounds to zero is invalid. The tool checks the file before opening any bundle. A refusal, including an empty `--assertions` name, writes no report and prints `assertions are invalid`.

### Metrics

| Metric | Scope and selectors | Sample | Units |
|--------|---------------------|--------|-------|
| `episode_detected` | Each scored episode, by `site` and `episode`. | 1 when detected, 0 when missed. An absent or unscored episode adds none. | `bool` |
| `detection_delay_seconds` | The same. | The delay of a detected episode. | `s` |
| `detection_margin` | The same. | The lesser of A1 and A2 at detection. | `ratio` |
| `fixture_detected`, `fixture_delay_seconds`, `fixture_margin` | Each fixture, by `fixture`. | As for episodes. | `bool`, `s`, `ratio` |
| `fixture_sketch_exceeded`, `fixture_sketch_lost_decisions`, `fixture_sketch_lost_findings` | Each fixture, by `fixture`. | The fixture's own sketch comparison. | `count` |
| `sketch_exceeded`, `sketch_lost_decisions`, `sketch_lost_findings` | The run. | The run's sketch comparison. | `count` |
| `high_events_per_day` | Each site, by `site`. | For each UTC day with scored minutes, 1440 times its uncredited transitions over its scored minutes. | `events/day` |
| `trained_slots` | Each key report, by `site`, `key` and `cohort`. | The trusted slots. | `slots` |
| `top_k_share`, `eligible_rate`, `ramp_rate`, `per_binding_frequency` | The same. | The key's stored `top_k_share`, `rate`, `ramp` or `peak_frequencies`. | `ratio`, `requests/min`, `requests/min`, `requests` |
| `slot_observations`, `slot_age_minutes` | Each slot of each key report, by `site`, `key`, `cohort` and `slot`. | The slot's observations, or its age once observed. | `observations`, `min` |
| `certified_coverage` | The report, as run 0 even without runs. | 1 when every bundle has a proof. | `bool` |
| `full_bounds_<field>` | The run. | That field of the run's `full_bounds`. | `s`, `bytes` or `count` |
| `headroom_<field>` | The run. | `budget` divided by that field. | `ratio` |

`<field>` is any `full_bounds` field. Fields ending in `_seconds` are in `s`, those ending in `_bytes` in `bytes`, the rest in `count`.

`high_events_per_day` is an uncredited High rate pending review: it counts transitions no truth entry credits, which a review may still find correct. Each check records its metric's numerator and denominator.

### How checks are judged

- An omitted `site`, `key`, `episode`, `slot` or `fixture` selects every matching item. Each item is judged alone and named in its scope. An omitted `cohort` takes every key once.
- A scope reads `site=<site>`, then `/key=<level>:<parent>:<key>`, then `/slot=<n>` or `/episode=<id>`. Fixtures read `fixture=<name>` and run figures `run=<index>`.
- A run index past `runs`, or selectors that match nothing, fail as `missing_scope`. So does a slot missing from a key report. A present slot with zero observations is a sample.
- A matched scope without samples fails as `zero_samples`. This includes a site with no scored minutes in a daily rate check. Fewer samples than `min_samples` fail as `too_few_samples`. The report keeps the observed statistic but skips the comparison.
- Use a separate `episode_detected` or `fixture_detected` check for each required outcome. Delay and margin have no samples for a miss.
- `min` and `max` use the raw samples, `p50` and `p99` their nearest rank. `value` needs a metric with one sample per scope. Stored distributions allow only `p50`, `p99` and `max` and count their stored N, never a percentile of percentiles.
- A comparison includes its limit. `allowed_error` widens it only in the permissive direction and never turns missing evidence into a pass. `sketch_exceeded` and `fixture_sketch_exceeded` require zero tolerance. Any bound above the exact value fails these checks regardless of the limit.
- Integer metrics, including per-binding request counts, refuse samples and limits outside the exact range from -2^53 to 2^53. The limit must stay in range with its tolerance.
- An episode whose status and detected flag disagree fails. So does a trusted slot without enough observations, a positive mean or a learned minute.
- `full_bounds_` and `headroom_` need a complete valid sample, or fail as `missing_resources`. A headroom ratio that overflows or rounds to zero fails. Each headroom check keeps its budget and the measured value. It belongs to the run and its key reports, never to one key.
- Coverage that is not certified fails `certified_coverage` as `unsupported_coverage`.

| Reason | Meaning |
|--------|---------|
| `workload_mismatch` | The assertions name another experiment. |
| `missing_scope` | The run, a selector or a slot matched nothing. |
| `zero_samples` | A matched scope holds no sample. |
| `too_few_samples` | It holds fewer than `min_samples`. |
| `missing_resources` | The run has no complete measurement. |
| `unsupported_coverage` | The report rests on uncertified coverage. |
| `failed` | The comparison failed, or the evidence contradicts itself. |

### The acceptance report

With `--assertions`, the report gains `acceptance`: the assertions file's SHA-256, the workload revision, `passed`, every check and every failure. A check keeps its assertion, scope, numerator, denominator, observed statistic, sample count, outcome and reason, and the measured value of a headroom. Checks follow the file's assertion order, then their scope as a string. Without `--assertions` the report has no `acceptance` member.

A well-formed `workload_revision` that is not the experiment's digest still writes the report. It holds one `workload_mismatch` failure with scope `workload` and no checks.

### Exit status

| Exit | When |
|------|------|
| 0 | The report is written and every check passed, or no assertions were given. |
| 1 | A refusal, with its fixed message and no report. An unreadable or invalid assertions file prints `assertions are invalid`. Or the report is written, a check failed, and the message is `acceptance failed`. |

A write failure wins: its message is `report cannot be written or already exists`. An existing report is never overwritten.

### Acceptance limits

Acceptance shares `max_entries` and `max_work_units` with replay. The assertions occupy one entry each during replay. Before expanding them, the tool reserves space alongside the report and charges work for visiting, judging and sorting the results. A workload mismatch reserves one failure and skips expansion.

Each assertion counts its own scope and the report items it can scan. These include episodes, fixtures, sites and site days, or key reports with their stored slots and all 168 slot positions. Each item reserves three entries for a check, a failure and a sample. Exceeding either cap ends the run without a report.

### Freezing assertions

Write the assertions once the experiment is final and before any held-out run. The workload revision binds them to the experiment's bytes, and the report records the SHA-256 of the assertions file. A change to either file after that shows in the report. Keep the experiment, limits and assertions digests with the report in the private ledger.

## What a replay does not prove

A replay is a hypothesis about the detector, not a record of what the host did. Logs hold completed requests, not offered load, backend harm or queued work. The parser is only as good as the server's log escaping.

- Episode delays are offline event-time delays. They exclude request completion, log flush, lateness watermark and tick delay, so they are not correct-finding deadlines on their own.
- The packed footprint estimate is not measured memory or disk usage.
- Neither a model delay nor logged timestamp disorder measures request completion or log-flush delay. Disorder is only a lower bound on it.
- The tools model High findings only. Absence of Critical or actions here is not an end-to-end safety test.

## Qualification

Qualification must use:

- explicit complete-minute coverage,
- independently verified zero-traffic minutes,
- separate training and scoring intervals,
- held-out healthy, attack and legitimate-overload cohorts.

Warm seasonal profiles require history and observations for every enabled seasonal slot. A cold-start replay is a separate experiment.

Review every transition per site, key and day. Majority labels are a summary, not the definition of a correct finding or permission to ignore mixed traffic.

After qualification, chosen values and their evidence go to a private calibration ledger. Full-bound resource measurements and a private ledger approval are required before production implementation. The production components must repeat these measurements with their own allocations and I/O.

### Qualification gates

Two build-tagged tests guard qualification. Neither runs in the default test suite. Each fails rather than skips when its input is missing.

`TestQualifiedPaddingEnvelope` in `internal/crawlreplay` replays the padding envelope named by `CRAWL_ENVELOPE_FILE`. The envelope is a private JSON file with frozen limits, parameters, sketch seeds, the attack rate, the padding of each load up to the qualified maximum, the minimum margin and the detection deadline. The test replays every q, padding mode, arrival order and load, exact and with each sketch. It requires detection by the attack L1 key within the deadline and the minimum margin at detection and in every anomalous window. It also requires complete windows, no lost decisions and no sketch bound above the exact value. The envelope file is private and is never committed.

```bash
CRAWL_ENVELOPE_FILE="$RECORDING_DIR/envelope.json" \
    go test -tags qualification -count=1 -run '^TestQualifiedPaddingEnvelope$' ./internal/crawlreplay
```

`TestExperimentBinaries` in `scripts/crawl-calibrate` runs both commands built from one clean revision. `CRAWL_VERIFY_DIR` holds the binaries and `CRAWL_VERIFY_SHA` names the revision. The converter turns the synthetic round-trip logs into a fresh bundle under a new salt. The calibrator replays it twice with a full-bounds measurement and profiles: once with assertions that pass, once with an impossible one. The test checks both exit statuses and both reports, their file modes, revisions and digests. Its evidence stays under `CRAWL_VERIFY_DIR`.

```bash
export CRAWL_VERIFY_DIR="$(mktemp -d)" CRAWL_VERIFY_SHA="$(git rev-parse HEAD)"
go build -buildvcs=true -o "$CRAWL_VERIFY_DIR/" ./scripts/domlog-stream ./scripts/crawl-calibrate
go test -tags qualification -count=1 -run '^TestExperimentBinaries$' ./scripts/crawl-calibrate
```

## Details

This section is reference material: exact rules for episode onset, session snapshots, cleanup failures and the identity registry.

### Episode onset

Episode onset remains the first labeled request across the experiment that the detector counts, even when its minute is excluded. Infrastructure and static requests inside a labeled range never move it.

If a later segment introduces the first counted request, findings active at onset are captured again at that request's minute.

An episode with no counted request keeps its first request as onset and is never scored.

### Session snapshots

The session snapshot API preserves findings across restores.

| Change | Effect on a restored session |
|--------|------------------------------|
| The identity contract | Drops old key declarations and non-finding keys. Requires a complete new window. |
| Baseline semantics | Resets history and learning watermarks and re-pins active findings without changing their start minute. Requires a complete new window. |
| The window, sketch mode, size, seed or hash version | Requires a complete new window. |
| Thresholds or shuffle | Keeps compatible evidence and pinned history. |

A snapshot made immediately after invalidation can be restored again with the same result.

### Cleanup failures

A cleanup failure returns a fixed error. If the filesystem refuses removal, private temporary or output files can remain. Retain them for operator-approved cleanup. Do not retry at those paths or consume them as accepted outputs.

### Identity registry rules

The identity registry reserves site, account and episode pseudonyms across all bundles under the same salt.

Key and binding pseudonyms are 64 bits and are checked within each bundle only. Registering every client and pattern would grow the registry with all traffic ever converted.

The registry and its lock must be private regular files. Inconsistent digest prefixes are refused.

Registry replacement is synced to its directory before bundle publication. Keep the registry and its lock file together.

A failed publication may leave conservative identity reservations. Keep those reservations on retry instead of rolling the registry back.
