# Self-test

`csm selftest` scans a bundle of samples whose verdicts are known and reports what the installed rules and the built-in PHP analysis catch. It reads no account data and writes nothing, so it is safe to run on a production host. Run it to see what they detect before you point the scanner at real sites.

```bash
csm selftest
csm selftest --json
```

## Exit status

The exit status is 0 when every sample matched what the bundle records, for each available engine. It is 1 when anything needs attention. These fail the run:

- A rule load that is incomplete or empty.
- A missed detection, a false positive or a detected sample marked as a known gap.
- A scan error.
- An invalid sample.
- An empty bundle.

A build without YARA-X can pass its realtime checks. It then reports explicitly that YARA coverage was not tested.

## Which rules it measures

The command uses the configured rules directory and the disabled-rule list, for both rule engines. Disabling a detection can turn a sample into `MISSED`. The built-in PHP analysis has no rules, so the list does not change its results.

A missing or unreadable configuration fails the command. CSM does not fall back to the full packaged ruleset, because the host may not run it. Pass `--config` and `--config-dir` when the daemon uses custom paths.

## Reading the output

| Verdict | Meaning |
|---|---|
| `detected` | An adversarial sample the engine caught. |
| `clean` | A benign control the engine left alone. |
| `known gap` | An adversarial sample this engine does not catch, recorded in the bundle. |
| `MISSED` | An adversarial sample that should have been caught and was not. A regression. |
| `FALSE POSITIVE` | A benign control the engine fired on. |
| `GAP CLOSED` | The engine detects a sample recorded as a known gap. Update the bundle after confirming the match. |
| `ERROR` | The sample could not be decoded or scanned. The error is printed below it. |

The summary counts missed samples, false positives, closed gaps and errors separately. A skipped engine has no sample results. The JSON output gives the reason in its `skipped` field.

If the configuration disables every rule in a rule engine, the command still measures that engine's samples. It reports zero loaded rules and the misses that follow, and exits with failure. Missing or malformed rule files are still load errors.

## Engines

The command reports two rule sets and one built-in analysis separately:

- `realtime` is the set of YAML rules the real-time watchers use.
- `php` is the built-in PHP content analysis that scheduled scans use. It resolves function names that a script hides.
- `yara` is the set of YARA-X rules that scheduled and email scanning use.

The `yara` engine is present only in builds compiled with YARA-X. A build without it reports `SKIPPED` with a reason. A compiled engine whose rules cannot load fails the command.

## What the bundle contains

The bundle holds adversarial samples and benign controls in one list. The controls decide whether a rule set is usable: a scanner that flags an ordinary WordPress plugin is worse than one that misses a shell.

Samples are stored base64-encoded and decoded only in memory. Endpoint antivirus deletes files that look like web shells, so a decoded copy on disk would make the bundle disappear from the machine it is meant to test.

Three samples need a note:

- The split-assert sample represents legacy PHP string assertions, not PHP 8 behavior.
- The chr-built and digit-built samples construct a callable command-execution function. The test suite checks that it is callable without running their payload.

## Known gaps are recorded, not hidden

A known gap is an adversarial sample one engine does not catch, written down in the bundle as a measurement for that engine. The test suite fails when a gap opens and also when one closes. It also fails when no engine catches a sample. A change that starts catching a recorded gap breaks the build until the bundle is updated. So no gap can quietly become permanent, and no improvement goes unnoticed.

A gap is a gap **in that engine**, so read the other engines' results for the same sample. This bundle does not measure CSM's other layers:

- PHP taint analysis.
- The behavioral checks.
- PHP Shield.
- The correlation that turns findings into incidents.

A sample listed as a known gap in every engine you run may still be caught in production by one of these layers.

## Details

This section is reference material for developers who change the rules or the bundle.

The regular CI test job runs the realtime and PHP gates. The required `test:production` job runs `scripts/production-tests.sh portable`. That script includes all packages with the `yara,journal,bpf` tags and the pinned YARA-X library, so it runs the YARA bundle gate too. Tagged builds and lint alone do not execute that test.

To measure the bundle locally, install PHP CLI for the fixture validity check, then run:

```bash
go test -count=1 ./internal/selftest
go test -count=1 -tags yara ./internal/selftest
```

The second command requires the pinned YARA-X library. The untagged command does not measure YARA detection.
