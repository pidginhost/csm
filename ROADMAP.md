# CSM Engineering Roadmap

Open engineering work and release acceptance checks, ordered so a contributor
can pick the top item and start. Completed work is removed from this file;
commits and `CHANGELOG.md` are the archive. End-user documentation lives in
`docs/`; design rationale lives in the book's design notes, starting with
[architecture direction](docs/src/design/architecture-direction.md).

## How this list is ordered

CSM runs as root on live web servers and takes automatic action on them.
Items are ordered by harm to a protected server, not by effort:

1. **Protection that fails silently.** Stops working while everything still
   reports healthy.
2. **Precision and response safety.** Findings drive automatic quarantine and
   blocking; real compromises have hidden under false-positive floods.
3. **Root attack surface, supply chain and release integrity.** CSM runs as
   root and parses attacker-controlled input.
4. **Correlation.** Many weak signals into few strong ones.
5. **Known coverage gaps.** Missed detections, mitigated by overlapping layers.
6. **Operability and validation.** A server stays protected while it waits.
7. **Performance budgets and debt.**

A tier with no open item has no heading below.

## Conventions

- Each item has a Problem, a testable Acceptance, Depends on when there is
  one, and a Size: S is days, M is one to two weeks, L is longer and staged.
- A fixed production false positive gets a regression test before the fix; a
  correlation or response bug found in production gets a replay fixture.
- Every new selecting table ships with a completeness guard; new checks and
  incident sets need a decision in the
  [incident policy contract](docs/src/incidents.md#kinds).
- Prove and improve existing detectors before adding new ones.
- Items are named, not numbered. `ROADMAP item N` in old commits is frozen;
  resolve it through `git log`, not this file.

## Release readiness gates

These gates run in the internal CI pipeline, which requires signed
multi-architecture builds, fixture privacy, the pinned clean corpus, the
production-tag and real-kernel jobs, release preflight and cloud integration
on fresh servers, including the licensed cPanel test server (see
[cPanel release tests](docs/src/cpanel-release-tests.md) and
[cPanel release test coverage](#cpanel-release-test-coverage)). Two gates are
open:

- [ ] Detection-quality evidence per release, as defined under
  [detection quality metrics](#detection-quality-metrics-per-release).
- [ ] Kernel tests on the deployed kernel line. The real-kernel job runs on
  a newer kernel than the EL8 and CloudLinux 8 kernel (4.18). Open until the
  same job passes on every tag on a runner booted with that kernel, and a
  failure there blocks the tag like the existing job.

Until then kernel capabilities are probed at runtime and reported by
`csm doctor`; a new kernel dependency needs a runtime probe and a doctor
check either way.

## Priority 1 -- protection that fails silently

### An account can switch PHP Shield off unseen

**Problem:** PHP Shield loads through `auto_prepend_file` in a PHP ini file.
A per-directory setting in `.htaccess` or `.user.ini` that replaces it
raises `php_shield_override` and shows in the Web UI and `csm doctor`. CSM
switches the setting off only with `auto_response.clean_htaccess` on, which
is off by default. Until that response runs, or with the option off, the
account's PHP runs without the Shield.

**Acceptance:** where the PHP handler allows it, the prepend value is pinned
so an account cannot replace it at all.

**Size:** S.

## Priority 2 -- detection precision and response safety

None of these should be closed by raising a threshold or excluding a path.

### Range and long blocks outside admission

**Problem:** admission executes scan, challenge-timeout, incident, incident
spray and central blocks that fit within `block_expiry`. It previews the
rest, which the older per-path code still applies: an incident's 7-day and
30-day rungs, central day blocks where `block_expiry` is shorter than a day,
and mail login spray blocks of any length. Admission also derives netblock,
ASN crawl and mail subnet ranges, checks them for collateral, can replace
their member blocks and limits how much of the ceiling one range's single
blocks spend. No range entry executes yet: each is previewed and the older
code applies the range. Status lists every preview flip and previewed range
entry, and each moves to execution in its own change that cites a passing
live comparison run. The older repeat-offender rule still lengthens blocks
to 30 days beside admission's own, each counting its own window, and the
older path still applies a block admission could not answer.

**Acceptance:** every automatic IP block, single address or range, is
admitted, executed and recorded by the ledger, with the ceiling, fair shares
and refusals applied; each preview flip and range entry moves to execution
on a passing live comparison run; a range entry passes the collateral checks before it
replaces its member blocks; one repeat-offender rule remains and no older
path still writes a block.

**Size:** L.

### WAF block scoring needs recorded-stream evidence

**Problem:** mapping the emitted ModSecurity block names into the attack
database is a scoring change whose branch has never run on real data, and
realtime denies, summaries and escalation findings can describe the same
traffic. The names stay out of scoring until decided.

**Acceptance:** a replay of recorded block streams, with the confidence and
operator-exclusion checks preserved, reports the overlap with existing
attack evidence and the score change per mapping, and the decision cites it.

**Size:** M.

### Auto-response safety model

Design: [auto-response safety model](docs/src/design/auto-response-safety-model.md).

**Problem:** file responses share persistent budgets, failure pauses and
identity revalidation, and the risk tier table in `internal/privops` has a
completeness test. Every automatic IP block passes through the admission
ledger. With `auto_response.dry_run` false and the firewall enabled outside
observe mode it applies the paths it executes within its ceiling and the
temporary set, and the older code applies the rest (see
[range and long blocks outside admission](#range-and-long-blocks-outside-admission));
in dry run it forecasts occupancy, priority eviction, equal-priority
rotation and per-scope shares. Mailbox suspensions have a per-account hourly
cap. Other response families have no shared limits or failure pause, not
every action has a rollback and identity proof, and the reputation escalation
loop has no feedback-lifecycle guard.

**Acceptance:** every reversible tier 2 to 4 action has a rollback test; a
broken detector cannot exceed its breaker; PID reuse, symlink swap, CageFS
bind-mount ambiguity and a file replaced after detection are each refused by
test; withheld Critical responses stay visible under overload.

**Depends on:** [durable action lifecycle](#durable-action-lifecycle).
**Size:** L.

### Durable action lifecycle

Design: [durable action lifecycle](docs/src/design/durable-action-lifecycle.md).

**Problem:** `internal/actionlog` records only some of the privops
inventory's tier 2 to 4 operations; the rest leave only a daemon log line,
and a JSONL outcome cannot tell a refused request from a
mutation applied just before a crash. The durable firewall action service
exists behind engine injection. The admission ledger records each automatic
IP response's intent before execution, settles attempts left by a crash and
holds blocks from unresolved attempts out of the kernel at startup. Its
block executor (per-member batch checks, kernel readback, proof of an
existing block) runs those blocks on hosts outside dry run. No daemon path
attaches the firewall action service yet, so `csm firewall actions` and its
`resolve` command report it inactive. Production activation, reader cutover,
migration and restore remain open.

**Acceptance:** every tier 2 to 4 operation maps to the lifecycle from every
entry point and the coverage test proves it; faults injected around intent
commit, mutation, outcome commit and audit delivery recover through
reconciliation, refusal and safe undo; `csm action show <id>` covers every
tier 2 to 4 operation, not only admission IP blocks, and typed undo runs from
the CLI.

**Size:** L.

### Firewall state migration to bbolt

Design: [firewall state migration](docs/src/design/firewall-state-migration.md).

**Problem:** the lossless storage contract is implemented and tested without
runtime callers, but the engine still keeps its authoritative state in
`state.json`; cutover, migration, restore, downgrade and recovery are open.
The contract predates the unverified mark on block rows and the firewall
clock checkpoint in `lease.json`, so the cutover must carry both.

**Acceptance:** every engine state field round-trips with original
timestamps, including unverified marks; corrupt rows, read failures,
concurrent requests, crashes around commit, downgrade and backup restore
are tested; an unreadable store keeps the `state.json` set-aside behaviour;
migration resets no response budget or failure pause and never moves the
firewall clock backward.

**Depends on:** the firewall slice of the item above. **Size:** M.

### Taint laundering through value encoders

**Problem:** Joomla writes `return var_export($strings, true);` into its
language cache, and `internal/phptaint` has no notion of a laundering
function. Decision needed: which encoders (`var_export`, `json_encode`,
`serialize`, integer casts) neutralise a code-execution sink without hiding
an `eval` of a decoded round-trip.

**Acceptance:** the Joomla language cache stops reporting; a laundered value
later decoded and executed still reports; the WordPress corpus stays at zero.

**Size:** M.

### Local-path provenance through object properties

**Problem:** OpenCart 4's template engine includes a template whose path is
held in object properties set from method parameters, in a method that also
calls `extract()`, so each install reports a low-confidence `include` source.
A local path held in a plain variable is not the cause: measured on
WordPress, OpenCart 3 and 4, Joomla and Drupal, no finding depends on one.
`is_file()` does not prove a path local, because remote wrappers support it.

**Acceptance:** the OpenCart 4 template engine stops reporting; a path built
from request input, from a parameter the analysis cannot resolve, or from a
property written from either still reports.

**Size:** M.

### Content rules versus archive containers

**Problem:** multi-string rules match across libraries bundled in one PHAR;
`network_socks_proxy` fired on a vendored developer tool inside a supported
CMS. Compressed archives such as `.zip` and `.jar` are skipped, but `.phar`
files are still scanned as flat blobs. YAML rules can bound the distance
between two matches with `regex_pairs`, but only archive-loader rules use it.
Decision needed: bounded windows for the rule class, or scanning PHAR members
separately.

**Acceptance:** the vendored tool stops matching, a real single-file proxy
still matches, and the fix applies to the rule class.

**Size:** M.

### Clean corpus growth and per-detector false-positive tracking

**Problem:** the corpus pins WordPress, WooCommerce and Elementor only.
Joomla, Drupal, OpenCart, PrestaShop and Magento are `pending` in the
manifest; PrestaShop and Magento also lack an archive inventory and licence
evidence. The corpus then needs real-world content (common plugins, page
builders, premium themes, admin tools) under a consent and scrubbing procedure. See
[the corpus gate](docs/src/clean-corpus.md).

**Acceptance:** the corpus runs on every release candidate and reports false
positives per detector and release; an unacceptable detector is reworked or
disabled, never allowlisted; defaults are recalibrated from the numbers.

**Depends on:** the three items above. **Size:** L.

### Detection quality metrics per release

**Problem:** tag pipelines require the attack-corpus replay and the clean
corpus gate and keep their per-sample and per-rule reports as CI artifacts.
Nothing is published with the release, compared with the previous tag or
measured per site and day, and no threshold refuses a tag.

**Acceptance:** every tag records sites and samples tested, detection rate,
false positives per site and day, actions exercised and rolled back,
detector regressions against the previous tag and the performance impact
under [resource budgets](#resource-and-performance-budgets); a tag is refused
past defined thresholds. The report is published with every release: the
self-test catch rate and known gaps, attack-corpus detection per detector and
clean-corpus false positives per detector. Private attack samples appear only
as counts, never as names, paths or hashes.

**Depends on:** the clean corpus report. **Size:** M.

## Priority 3 -- root attack surface, supply chain and release integrity

### Privilege separation

Design: [privilege separation](docs/src/design/privilege-separation.md).

**Problem:** the daemon runs as root under [service
confinement](docs/src/service-confinement.md). YARA-X, PHP taint analysis,
zip listings and mail attachments are already parsed in unprivileged workers;
a bug anywhere else in the daemon is still a root compromise. The inventory
stage is done. Remaining stages, each shippable alone: the helper for
firewall, then signals and quarantine, then privileged writes, then
descriptor passing for fanotify and BPF, then dropping capabilities in the
main process. Privileged writes have started: the daemon can no longer write
its configuration directory, and configuration saves, hardening fixes and
their undo records go through fixed-purpose root helpers.

**Acceptance:** the main process holds no capability it does not use; an RPC
request cannot escape its path, user, process or firewall scope, including
through symlinks, bind mounts and PID reuse; forged intent, replay, budget
reset and unauthorized peers are refused; the root code is readable in one
sitting.

**Depends on:** [durable action lifecycle](#durable-action-lifecycle).
**Size:** L.

### Unprivileged Web UI and API process

**Problem:** the HTTPS listener (TLS, login, sessions, request parsing, the
event stream and the MCP endpoint) runs inside the root daemon. With
`challenge.enabled` on, so does the challenge page server; these two are
the parts of CSM reachable from the network. A bug in either reads any file
the daemon can read and reaches every action directly. The helper limits
what the main process can do; it does not take the listener out of it.

**Acceptance:** the listener runs as its own service with a dynamic user,
no capabilities and no read access to account homes or CSM state; it holds
only its TLS key and credential verifiers; every read and action goes to
the main process over an authenticated local socket that re-checks scope,
CSRF and safety admission; a compromised listener can do no more than a
valid admin session, under the helper's budgets.

**Depends on:** [Web UI module split](#web-ui-module-split).
**Size:** L.

### Remote content parsed outside the root process

**Problem:** threat-intelligence and reputation replies, verified-bot and
Cloudflare range lists, central list pulls, GeoIP databases and rule
downloads are fetched and parsed in the root process, so a hostile or hijacked upstream reaches root parsers. YARA-X,
PHP and archive parsing already run in unprivileged workers.

**Acceptance:** every remote response body is parsed in a worker with no
capabilities, no writable paths and no access to CSM state, which returns
validated records; signatures are still verified before anything is applied;
a malformed or oversized reply is refused with the previous data kept.

**Size:** M.

### WebAuthn for browser administrators

**Problem:** a browser login takes an admin token plus an optional TOTP code,
which a phishing page can relay. Security keys and passkeys bind the login to
the origin, but browsers refuse WebAuthn on IP addresses and self-signed
certificates, which is the default install.

**Acceptance:** on a host with a real hostname and certificate, root can
register a security key or passkey for an admin credential next to its TOTP
enrollment, through the same CLI and with the same session revocation; a
registered credential needs the key at browser login; hosts without a usable
origin keep TOTP; the key material never leaves the host. See
[two-factor login](docs/src/webui.md#two-factor-login).

**Size:** M.

### Web UI module split

**Problem:** HTTP handlers mix request handling with the logic that
quarantines, blocks and rewrites configuration; the session boundary is
extracted, the other domains still need narrow services shared with CLI and
automatic callers.

**Acceptance:** per slice, interface tests exist, read-only authorization and
CSRF checks survive, and no path bypasses service-level safety checks;
finally, no handler performs a host mutation directly.

**Size:** L.

### Parser and input hardening

**Problem:** many parsers carry fuzz targets, and YARA-X scanning, PHP
parsing, mail extraction and phishing-kit archive listing run in unprivileged
workers, but no inventory maps every parser of external input (archives,
logs, configuration, CMS state, PHP, JavaScript, mail, challenge and control
protocols) to a fuzz target.

**Acceptance:** that inventory has a completeness test; decompression ratio,
recursion, nesting, size and parser time each have a limit and a test that
exceeds it; symlink chains and CageFS mount edge cases are tested;
race-detector stress runs cover concurrent paths.

**Size:** L.

### Published test results per release

**Problem:** test and gate results stay in internal CI; a release page shows
coverage and nothing about which suites ran, on which kernels, or what was
waived.

**Acceptance:** every tag publishes a test summary as a release asset and one
line on the release page: per suite and gate, pass or fail, test counts,
kernels and platforms covered, and any waiver with its reason. It is
generated from job reports, never written by hand, and the fixture privacy
scan blocks the release if it carries a hostname, address or account name.

**Size:** S.

### External security review

**Problem:** nobody outside the project has reviewed the root attack surface
(web UI and API, sessions, privileged filesystem operations, quarantine,
nftables, process termination, installer verification, archives, IPC, BPF
and fanotify).

**Acceptance:** a report covering that surface is published with remediation
status after the first privilege separation stage lands; a focused review
repeats after each major architecture change.

**Depends on:** [privilege separation](#privilege-separation), first stage.
**Size:** M.

## Priority 4 -- correlation

The incident correlator in `internal/incident` is extended, not replaced;
the findings-level `CorrelateFindings` in `internal/checks` is the weak
layer. Every item after the harness depends on it.

### Correlation evidence harness

**Problem:** correlation has no gate over real recordings: recorded host
finding streams in, expected incidents out, and clean streams that must form
nothing. The [attack replay corpus](docs/src/attack-corpus.md) already
replays each sample's findings through the incident correlator in the audit
log format, which a recorded stream replays in too.

**Acceptance:** real incidents from past reviews replay to their known
incident, clean streams form nothing, the run reports correlation
false-positive and false-negative rates, and every production correlation
bug becomes a fixture before its fix.

**Size:** M.

### Cross-account correlation counts only Critical findings

**Problem:** attribution loss is visible in `csm doctor` (see
[incidents](docs/src/incidents.md#cross-account-correlation-of-findings)).
The cross-account aggregates count only Critical findings, so a
corroborating High finding on another account never combines. Replay
through `scripts/correlation-calibrate` showed the account count was not
the lever; bounding by first-observation time was.

**Acceptance:** widening beyond Critical cites a calibration run, and clean
recordings still form nothing.

**Size:** S.

### Observation, finding, incident and action identity

**Problem:** action records join findings and incidents by id, and a finding
keeps its first observation apart from its report time. Firewall audit rows
and raw observations (log lines, file events) carry no id, so a replay
cannot join an event to the finding it produced, or a firewall change to the
action behind it.

**Acceptance:** observations join findings, incidents and actions through
stable identifiers in the attack corpus replay format; event time, first
observation and later reports are distinct so rescans cannot manufacture
corroboration; retention and redaction rules are recorded.

**Size:** M.

### Corroboration grading

**Problem:** a Warning corroborated by an independent signal on the same
account, file or address should escalate; an uncorroborated Warning in a
noisy family should demote.

**Acceptance:** replayed real incidents rise above their noise, replayed
clean streams form nothing, and demotion never hides a Critical.

**Size:** M.

### Sequence correlation

**Problem:** a dropper, then a new administrator, then an outbound connection
is one story; CSM emits three unrelated findings.

**Acceptance:** an ordered sequence yields one incident carrying its steps;
the same findings out of order or far apart do not.

**Size:** M.

### Join findings on file identity

**Problem:** realtime, YARA and the taint engines each flag the same file
separately, so one file can fill several rows on the Findings page. Taint runs
only in the scheduled deep scan and realtime findings never enter the stored
findings list, so no existing join point holds both.

**Decision:** fold same-file rows in the Findings view. This covers the
scheduled layers and leaves alerts, automatic response and dismissals working
per layer. A persistent file-evidence index that also joins realtime hits waits
until operators need realtime and scheduled evidence joined for a response
decision.

**Acceptance:** one file tripping three scheduled layers shows as one row with
three pieces of evidence and the strongest severity, and Dismiss, Fix and
Re-check still act on each layer's finding.

**Size:** M.

### Spray correlation ingesting HTTP signals

**Problem:** the credential-spray signal set covers mail and PAM logins
only. HTTP login and abuse checks, including those fed from the haproxy log,
stay per source, and the spray target key has no request-target dimension.

**Acceptance:** the HTTP checks join the spray set with a request-target
identity dimension, and recorded traffic shows a distributed low-rate
campaign correlating without raising per-source false positives.

**Size:** M.

### Cross-server fleet ingest

**Problem:** the direction is authenticated outbound ingest and panel-side
correlation over the existing webhook and export contracts, with no peer
mesh or inbound endpoint. The
[fleet correlation contract](docs/src/fleet-correlation-contract.md) defines
ordered delivery, counted loss of refused records and the panel-side rule.
The webhook has no per-host identity: the hostname is self-reported and
nothing requires a separate secret per host. It has no schema version,
replay protection or key rotation.

**Acceptance:** each host signs with its own key; the payload carries a
schema version and a nonce the panel checks, so a replayed or redelivered
finding counts once; keys rotate without losing findings; a compromised host
cannot submit as another; a rejecting panel never stops local protection.

**Size:** L.

## Priority 5 -- known coverage gaps

### Three obfuscation shapes are missed by both rule sets

**Problem:** neither rule set fires on `assert` with a fragmented name on
request input, on `base64_decode` assembled from fragments into `eval`, or
on a `chr()`-built callable invoked on request input, including a callable
decoded from a digit string three digits per character; the self-test bundle
records the first three as gaps and has no sample of the digit-string one, and identifier reconstruction rules produce
false-positive floods, so this is detector work with a corpus result.

**Acceptance:** each shape is detected by at least one engine with no new
clean-corpus finding, and the recorded gap in `internal/selftest` is cleared
in the same commit.

**Size:** M.

### Scheduled scans do not consult package checksums

**Problem:** the realtime path skips files whose hash matches the official
wordpress.org release; the scheduled scans and the re-check never ask, so a
stock file with an odd-looking loader is reported on every deep scan.

**Acceptance:** the deep scan and the re-check use the realtime checksum
cache with the same fail-closed rules; a stock file stops reporting; a
modified copy still does.

**Size:** M.

### Account and CMS scans on hosts without cPanel

**Problem:** `account_roots` reaches real-time document-root rules, scheduled
YARA sweeps, web-root performance checks and remediation. Other account and
CMS scans use platform account homes but still depend on `public_html`,
addon-directory patterns or cPanel metadata. Plesk account homes are detected,
yet site coverage remains uneven; custom roots under `/var/www` can be missed.
See [deep check platform support](docs/src/detection-deep.md#platform-support).

**Acceptance:** every account and CMS scan finds sites through one resolver
that honours `account_roots` and the detected panel layout; the same planted
samples produce the same findings under a cPanel layout, `/var/www` and
Plesk vhosts; `csm doctor` reports a host where no site roots are known.

**Size:** L.

### CMS discovery deeper than one directory below a document root

**Problem:** WordPress discovery merges the panel's document-root map with
account-home patterns, so undeclared nested installs can be missed, and the
other adapters in `cmsDiscover` do not use the panel map. See
[platform support](docs/src/detection-deep.md#platform-support).

**Acceptance:** depth and cost budget are decided per CMS; nested mapped and
unmapped installs, custom roots, symlinks, cancellation and incomplete
traversal are tested; each adapter's limits are documented.

**Size:** M.

### Email AV on Postfix hosts

**Problem:** Email AV scans attachments only on the Exim spool. On a Postfix
host ClamAV runs through rspamd's antivirus module, which CSM does not watch:
infected mail is rejected without a finding or Email page statistics, a
stopped clamd or stale signatures raise no alert, and CSM's YARA-X rules and
archive unpacking never see the mail. The scanner interface, either a socket
that speaks the clamd protocol rspamd already uses or an rspamd Lua plugin,
and the fail mode need a short design before work starts.

**Acceptance:** on a Postfix host with rspamd, a message rejected as infected
raises the same finding as Email AV on Exim and counts on the Email page; an
unreachable clamd and signatures past the configured age each raise a finding
that clears once fixed; CSM's YARA-X rules scan every attachment through a
scanner rspamd calls, a match rejects the message, and a scanner timeout or
outage follows the configured fail mode within rspamd's own timeout; an
integration test against real Postfix and rspamd rejects an EICAR attachment
and a YARA test sample end to end.

**Size:** M.

### SMTP logins have no crack detector

**Problem:** a successful IMAP or POP3 login after repeated failures counts as
a crack and revokes login standing on the mailbox; an SMTP login after the
same failures does neither. Decision needed: whether an SMTP crack gets the
same weight.

**Acceptance:** the decision cites a baseline from real SMTP authentication
logs; if adopted, an SMTP crack revokes standing on every spelling of the
mailbox and reaches the same response as an IMAP crack, and a stale client
retrying an old password does not.

**Size:** M.

### PHP Shield content checks stop at WordPress

**Problem:** the Shield's webshell check runs only for a script requested
directly under `wp-content`, and reads only the start of the file. Anywhere
else the Shield blocks by path alone: a command parameter is logged, not
blocked. A webshell in another CMS, in a custom application or past the read
limit runs unless another layer catches it.

**Acceptance:** the check covers a directly requested script in every site
layout CSM resolves, including `account_roots`, and reads the whole file
inside a stated cost budget; planted samples in each CMS that CSM scans are
blocked; the clean corpus and the stock admin tools of those CMSs produce no
block; the per-request cost is measured and published.

**Size:** M.

### PHP Shield installs only on cPanel, CloudLinux and LiteSpeed PHP

**Problem:** `csm enable --php-shield` writes its ini file only into the
EasyApache, CloudLinux alt-php and LiteSpeed PHP directories. On a Debian,
Ubuntu or RHEL host with distribution PHP it prints a manual step that the
operator must repeat for every PHP version.

**Acceptance:** install, upgrade and uninstall cover distribution PHP-FPM and
Apache PHP on the supported distributions; a PHP version installed later
gets the Shield without operator action; `csm doctor` names PHP versions that
run without it; an integration test on a Debian-family and a RHEL-family
server requests a script in a blocked path and gets the Shield's denial.

**Size:** M.

### PHP Shield cannot see what a script does once it runs

**Problem:** PHP Shield is PHP code that runs once, before the requested
script. It does not see code loaded by `include`, code decoded and evaluated
at run time, or what a script does after it starts: commands, file writes
and outbound connections. Imunify360's Proactive Defense is a PHP extension
that sees these, can stop a script mid-run and names the script that let the
attack in. This is the largest gap in the
[comparison](docs/src/comparison.md#where-the-others-are-stronger).

**Acceptance:** staged.

1. A design note picks the run-time hook: a PHP extension that sees every
   compiled file, every evaluated string and the calls to process, file-write
   and network functions; kernel-side enforcement built on the existing BPF
   telemetry; or both. It fixes the supported PHP versions and handlers, the
   per-request overhead budget and the fail mode.
2. Included files and evaluated strings are checked with the same rules as
   the entry script, in every site layout.
3. Rules cover behaviour: a web request that starts a shell, writes PHP into
   a web root or opens an unexpected outbound connection. A match stops the
   script, per account, and follows observe mode.
4. A finding names the entry script, the include chain and the request, so
   the operator sees which script let the attack in.
5. The self-test bundle gains an included payload, a decode-then-evaluate
   loader and a stock plugin file with an injected include. All three are
   stopped, the clean corpus produces no block, and the measured overhead is
   inside the budget on every supported PHP version.

**Depends on:**
[an account can switch PHP Shield off unseen](#an-account-can-switch-php-shield-off-unseen).

**Size:** L.

### CSM ModSecurity rules load only on cPanel

**Problem:** CSM writes its own ModSecurity rules into cPanel's ModSecurity
user configuration and nowhere else. On other Apache, Nginx and LiteSpeed
hosts CSM reads ModSecurity events and blocks on them, but its virtual
patches and WordPress rules are not loaded, and the Web UI rule page needs
three settings filled in by hand. The rule regression test runs against
Apache ModSecurity v2 only; Nginx uses v3.

**Acceptance:** on Debian-family and RHEL-family hosts with Apache or Nginx
and ModSecurity, CSM installs its rules through one managed include, leaves
operator and OWASP CRS files unchanged, reloads the web server and restores
the previous state when the configuration test fails; no CSM rule ID matches
an ID that OWASP CRS uses in its setup file; the regression test passes
against ModSecurity v2 and v3; uninstall removes only what CSM added; the
Web UI rule page works without manual settings; `csm doctor` reports a host
where ModSecurity runs without the CSM rules.

**Size:** M.

## Priority 6 -- operability and validation

### Job model for every long-running operation

**Problem:** scans run as persisted jobs. Web UI bulk fixes and bulk
quarantine deletes run inside one privileged request, `csm store export`
holds a control-socket call open, and `csm db-clean`, `update-rules`,
`update-geoip` and `virtual-patch` run in the CLI process. None returns a
job id, reports progress or survives a restart or disconnect.

**Acceptance:** every operation over a few seconds returns a job id and
reports through the scan endpoints; cancellation is supported where safe and
refused where not; job state survives restart; per-class concurrency limits
apply; restarting a job never repeats a completed mutation.

**Size:** L.

### cPanel release test coverage

**Problem:** the cPanel release test installs a pinned release, upgrades it
to the candidate, runs the package-mode installer and the real-system suite.
It does not reinstall, roll a package back, run a WordPress workload or replay
the attack corpus on the cPanel host, and the licence allows one account, so
multi-account and additional-partition layouts are tested by hand only.

**Acceptance:** the cPanel test reinstalls after a purge and finds the web
server and mail stack still working, downgrades to the baseline and back,
detects a planted sample in a generated WordPress site on the test account,
and replays the attack corpus through realtime analysis on the host; the
evidence records which layouts were covered.

**Size:** M.

### Validate CageFS mount points

**Problem:** `csm doctor` checks the PHP Shield event directory mount only.
A mount-point entry whose source is missing is normal: a stock CloudLinux 8
cPanel host lists entries for software it does not run, and `cagefsctl`
prints nothing about them. The `cagefsctl` errors this item was opened for
have not been reproduced.

**Acceptance:** a reproduced `cagefsctl` error caused by a mount-point entry
is reported by doctor with the entry named; a missing source alone is not.

**Size:** S.

### Package removal leaves mail integrations applied

**Problem:** `csm uninstall` reverts the forward guard and antispam
integration and restores replaced mail files, but removing the RPM or Debian
package does not. The rspamd files, Exim hooks and forward guard stay applied
after the binary their workers run is gone, and the replaced originals stay
under CSM's state directory.

**Acceptance:** a full package removal reverts each applied mail integration
through the same path as `csm uninstall` before the binary is removed; a
revert that fails stops the removal with the reason shown; upgrades leave the
integrations alone; tested with the RPM on Exim with rspamd and the Debian
package on Postfix.

**Size:** M.

### Fleet validation evidence

**Problem:** defaults are tuned from a handful of servers read by hand; the
panel already receives every finding, so the cheapest evidence is which
findings became confirmed incidents or were dismissed, per detector and
platform.

**Acceptance:** evidence travels over the fleet ingest contract; consent,
minimization and redaction are defined before any optional metric; detector
noise per platform feeds the clean corpus calibration.

**Depends on:** [cross-server fleet ingest](#cross-server-fleet-ingest).
**Size:** M.

## Priority 7 -- performance budgets and debt

### Resource and performance budgets

**Problem:** overload has been found by operators (out-of-memory restarts, a
copy-on-write regression) rather than by tests; benchmarks exist but no
budget is written down.

**Acceptance:** written CPU, memory, I/O and event-latency budgets for a
reference server; benchmarks for large account and file counts, mail volume
and event rates run per release into the detection-quality report; every
queue has a stated cap; a named degraded mode builds on
[queue health](docs/src/api.md#protection-queue-health).

**Size:** L.

### Storage measurements and domain contracts

**Problem:** `internal/store.DB` hides its bbolt handle. Write wait,
transaction and read time and commit failures are measured only for the
firewall snapshot contract, which has no runtime callers yet, and the
metrics page does not list them. Database size is exported; compaction cost
and per-bucket size are not. No domain has conformance tests. Consumer-owned
interfaces start with firewall state and actions, and HTTP output, network
calls, scans and host commands stay outside transactions.

**Acceptance:** every store domain exposes write wait, transaction and read
duration and commit failures with bounded labels; compaction cost and
per-bucket size are exposed; the metrics page lists them all;
contention, slow readers and failed writes show in repeatable workloads;
conformance tests cover each migrated path.

**Size:** M.

### Configuration defaults from one source

**Problem:** a default is written in the packaged `csm.yaml.default`, in the
built-in defaults and in the parser that tells an omitted key from an
explicit zero; a parity test pins every difference with a reason, but each
new key is still written three times.

**Acceptance:** built-in defaults and omitted-key handling derive from one
table; an omitted key, an explicit zero and an explicit empty list each keep
their current meaning, proven per key; the parity test covers only the
packaged-policy differences.

**Size:** M.
