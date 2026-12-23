# CSM Engineering Roadmap

Open engineering work, one line per item. The problem, acceptance criteria
and progress of each item are tracked in the project's internal GitLab.
Completed work is removed from this file; commits and `CHANGELOG.md` are the
archive. End-user documentation lives in `docs/`; design rationale lives in
the book's design notes, starting with
[architecture direction](docs/src/design/architecture-direction.md).

To work on an item or suggest one, open a GitHub issue first; see
[CONTRIBUTING](CONTRIBUTING.md). Report vulnerabilities as described in
[SECURITY](SECURITY.md).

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

## Conventions

- A fixed production false positive gets a regression test before the fix; a
  correlation or response bug found in production gets a replay fixture.
- Every new selecting table ships with a completeness guard; new checks and
  incident sets need a decision in the
  [incident policy contract](docs/src/incidents.md#kinds).
- Prove and improve existing detectors before adding new ones.
- No precision item is closed by raising a threshold or excluding a path.
- Items are named, not numbered. `ROADMAP item N` in old commits is frozen;
  resolve it through `git log`, not this file.

## Release readiness gates

Two gates are open:

- Detection-quality evidence for every release.
- Kernel tests on the deployed kernel line, 4.18 on EL8 and CloudLinux 8.
  Until then kernel capabilities are probed at runtime and reported by
  `csm doctor`.

## Priority 1 -- protection that fails silently

- An account can override PHP Shield where PHP runs as an Apache module

## Priority 2 -- detection precision and response safety

- Range and long blocks outside admission
- WAF block scoring needs recorded-stream evidence
- Auto-response safety model
- Durable action lifecycle
- Firewall state migration to bbolt
- Taint laundering through value encoders
- Local-path provenance through object properties
- Content rules versus archive containers
- Clean corpus growth and per-detector false-positive tracking
- Detection quality metrics per release

## Priority 3 -- root attack surface, supply chain and release integrity

- Privilege separation
- Unprivileged Web UI and API process
- Remote content parsed outside the root process
- WebAuthn for browser administrators
- Web UI module split
- Parser and input hardening
- Published test results per release
- External security review

## Priority 4 -- correlation

- Correlation evidence harness
- Coordinated attacks count only Critical findings
- Observation, finding, incident and action identity
- Corroboration grading
- Sequence correlation
- Join findings on file identity
- Spray correlation ingesting HTTP signals
- Cross-server fleet ingest

## Priority 5 -- known coverage gaps

- Three obfuscation shapes are missed by both rule sets
- Scheduled scans do not consult package checksums
- Account and CMS scans on hosts without cPanel
- CMS discovery deeper than one directory below a document root
- Email AV on Postfix hosts
- SMTP logins have no crack detector
- PHP Shield content checks stop at WordPress
- PHP Shield installs only on cPanel, CloudLinux and LiteSpeed PHP
- PHP Shield cannot see what a script does once it runs
- CSM ModSecurity rules load only on cPanel
- Load balancer and container host blind spots

## Priority 6 -- operability and validation

- Job model for every long-running operation
- cPanel release test coverage
- Package removal leaves mail integrations applied
- Fleet validation evidence

## Priority 7 -- performance budgets and debt

- Resource and performance budgets
- Storage measurements and domain contracts
- Configuration defaults from one source
