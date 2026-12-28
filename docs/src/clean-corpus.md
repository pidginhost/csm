# Clean application corpus

The clean application corpus is a pinned set of public vendor archives: WordPress, WooCommerce and Elementor. The required `test:clean-corpus` job downloads them and runs the detection engines over them. It is a regression gate for false positives on clean vendor code. Package publication and GitHub releases explicitly depend on the job.

No downloaded PHP or JavaScript is executed.

## Running the gate locally

Run the same gate locally with `jq`, the Go toolchain from `go.mod` and the matching YARA-X C library installed:

```bash
bash scripts/clean-corpus-test.sh
```

The script compares the installed C library version with both the Go binding pin and the production builder pin. It then runs seven gates: YARA, YAML signatures, PHP taint, JavaScript taint, PHP content analysis, the library releases and the automatic response to YARA matches.

Ordinary unit tests can run without the downloaded corpus. The required job sets `CSM_CORPUS_REQUIRED=1`, so a missing corpus is fatal there. The script requires a pass from each selected test and a fresh report from each engine.

## What the corpus contains

The initial corpus contains 10,178 files:

| Application | Version | License |
|-------------|---------|---------|
| WordPress | 6.8.2 | GPL-2.0-or-later |
| WooCommerce | 9.9.5 | GPL-3.0-or-later |
| Elementor | 3.29.2 | GPL-3.0-only |

The archives retain their license notices, including notices for bundled components. These are fixed test versions, not installation recommendations. Source URLs and license file locations are in the manifest.

## What the gate requires

| Engine | Requirement |
|--------|-------------|
| YARA | Zero findings. |
| PHP taint | Zero findings, and at least 100 completed analyses. |
| JavaScript taint | Zero findings, and at least 100 completed analyses. |
| PHP content analysis | Zero findings, and at least 100 analyzed PHP files. |
| YAML signatures | Hits stay inside the reviewed false-positive budgets in `internal/signatures/corpus_fp_gate_test.go`. New rules default to zero. |

The pinned corpus currently produces 10 YAML hits across five rules, all within those existing budgets. This is a regression gate, not a claim that every engine has zero false positives.

A second YAML check fails if any regex would be skipped on a corpus file it matches.

The gate also compiles deliberately overbroad YARA and YAML rules and verifies that their clean-file matches are rejected.

Both taint gates also need their corpus inventory checks to pass. [How many files each engine reads](#how-many-files-each-engine-reads) has the coverage numbers.

## Automatic response to YARA matches

[Some YARA matches](signatures.md#yara-matches-that-act-on-a-file) act on a file without review. This gate is their dry run. It applies the production bar to every file of the applications above and of the library releases below, and requires that no file would be moved or cleaned.

Each file is judged twice: whole, as scans read it, and by the first 32 KiB, as real-time detection reads code. A file that would be acted on fails the gate, which names the rule and the file.

## Library releases

`scripts/clean-corpus/libraries.json` pins 16 more releases: template engines, SDKs, plugins and applications that load and run their own files. They show how often PHP taint analysis cannot tell whether a fetched path is local. YARA checks the unresolved flows.

The gate checks that every release is present and reads the exact file count pinned for each one, 29,226 files in total. For oversized files it reads one byte past the analysis limit. It requires all of the following.

- Exactly 10 known files have unresolved flows. No other file may have a flow.
- Exactly 13 known files have unfinished analyses, each with its expected reason.
- Every release has at least one completed analysis.

It also runs the [reporting decision](detection-deep.md#unresolved-sources) for unresolved flows. None of the 10 files matches a high or critical shipped rule, so none may be reported. Without YARA exactly those 10 must be reported as Warnings.

Two sets of small test files go with it. Downloaders with an address the analyzer can read must grade High without YARA. Downloaders with an address it cannot read record which of them the shipped rules catch.

Library manifests use `library_version` instead of the CMS manifest field `version`. They cannot declare `cms` or `pending` and give no evidence of CMS coverage.

## Results the job keeps

`corpus-results/` is retained for one year, including on failures:

- `manifest.json` identifies the authenticated archives and licenses.
- `inventory.json` lists every extracted CMS file, its size and SHA-256.
- `engines.txt` records the commit, toolchain, YARA-X and parser versions.
- `phptaint-libraries.json` lists the counts, unresolved files, matching rules and unfinished files per library release, and `libraries.json` identifies those archives.
- `yara-response.json` counts the clean files each shipped YARA rule would act on.
- Engine JSON reports include counts, per-rule hits including zeroes, thresholds, and taint status counts.
- `tests.jsonl` records execution.

## Updating the corpus

1. Download a versioned archive from its official source.
2. Review its license and file inventory.
3. Commit the new manifest pin with the measurements.
4. Investigate new matches and narrow detectors using content semantics.

Do not add scan-path exclusions or raise budgets to pass a run.

## The manifest

`scripts/clean-corpus/manifest.json` lists the archives. For each one it pins the version, the official HTTPS source, the SHA-256, the license file and the exact regular-file count.

Every source names the CMS it belongs to in a `cms` field. The manifest also lists each supported CMS that has no pinned source yet under `pending`, with the roadmap item that blocks it. The manifest, not this page, is the record of which CMS has a false-positive gate.

The manifest is version 2. The validator refuses:

- an older manifest version,
- a source without a CMS,
- a supported CMS that is neither sourced nor pending,
- a supported CMS that is both sourced and pending.

A database scanner for a new CMS therefore cannot ship without a corpus decision.

A pending entry only records that the corpus has no pinned source for that CMS yet. No scanner, admission rule, hit budget or result filter reads it, and files from that CMS are treated exactly as before on a server. When a source for a pending CMS lands, remove its pending entry in the same change.

## Details

This section is reference material for the download, the cache and the coverage numbers.

### Download and verification

Each archive is verified before it is extracted into a new private directory. The job stops on any of these:

- a failed download,
- a missing license,
- an empty or incomplete inventory,
- an unsafe archive entry,
- a read failure.

### The archive cache

Archives are cached under their checksum, so editing metadata or adding a source downloads only the new pins. A corrupt cache entry is replaced with a verified download. Unverified downloads never enter the reusable cache.

`CSM_CORPUS_ARCHIVE_CACHE` selects the cache directory. The tool reserves `.csm-corpus-v1` for CMS releases and `.csm-libraries-v1` for libraries. Each has its own checksum-named archives, temporary downloads and lock. Do not put other files in these subdirectories.

Cleanup only touches generated archive and temporary names in the selected subdirectory. It never touches ZIPs elsewhere in the configured directory, and never symlink targets. A symlinked managed directory is refused.

Concurrent preparations that share a cache and mode fail with a busy error. Retry after the active run finishes.

Before fetching, the tool prunes interrupted downloads and managed archives whose pin is gone from the manifest. It does so even if preparation later fails. GitLab saves verified downloads and cleanup on failed jobs too, so retries retain progress without accumulating retired pins.

### Cache entries from older versions

Valid flat cache entries from older versions of the tool are verified and copied into the managed cache without downloading. Their originals are left untouched, because names alone cannot establish ownership. You may remove those old inputs once no older tool uses them.

### Offline manifest tests

Ordinary unit tests validate the manifest offline, including with `go test -trimpath`. Invalid metadata is rejected before cache, extraction or report files are created or changed.

Command tests check the full archived manifest and every inventory record. These checks do not replace the detector gate.

### How many files each engine reads

The signature engines apply the production default 16 MiB bound and archive admission policy. 10,157 inputs reach each signature engine.

PHP taint reads 10,171 inputs within its source limit, including 181 that complete analysis.

PHP content analysis reads every file that contains a PHP opening tag.

JavaScript admission receives all 10,178 files and completes analysis on 281. Seven are oversized and twelve need more work or deeper calls than the limits allow. These JavaScript gaps, and parse errors, have explicit ceilings in the required gate. Canceled and panic outcomes have a zero ceiling.

Neither oversized nor unparsed inputs count as proof of successful analysis.

### PHP parser limit on an unmatched closing brace

A separate scan of public archives found the same PHP parser limit in nine files. None contains PHP code. Their bytes can still look like a PHP opening tag followed by a closing brace.

The PHP 8 lexer in `github.com/VKCOM/php-parser` v0.8.2 can read an empty stack before its first allocation. CSM reports a `panic` coverage gap for that file. The report contains no findings or source text. The required PHP gate still rejects every such gap.

`TestPublicCorpusPHPBraceLimit` uses two synthetic inputs. The table maps each archive member to its test case. The test also checks a balanced pair of braces and a syntax error after that pair.

| Archive member | Bytes | Test case |
|---|---:|---|
| `mediawiki-1.43.0/extensions/Scribunto/includes/Engines/LuaStandalone/binaries/lua5_1_5_Win32_bin/lua5.1.exe` | 409600 | `binary` |
| `mediawiki-1.43.0/extensions/Scribunto/includes/Engines/LuaStandalone/binaries/lua5_1_5_linux_32_generic/lua` | 171697 | `binary` |
| `ewww-image-optimizer/binaries/cwebp-linux` | 1731088 | `binary` |
| `ewww-image-optimizer/binaries/gifsicle-linux` | 1246576 | `binary` |
| `ewww-image-optimizer/binaries/gifsicle-mac` | 187552 | `binary` |
| `php-src-php-8.3.15/Zend/zend_language_scanner.l` | 77189 | `source` |
| `php-src-php-8.3.15/ext/readline/readline_cli.c` | 19650 | `source` |
| `php-src-php-8.3.15/ext/soap/soap.c` | 138903 | `source` |
| `php-src-php-8.3.15/main/main.c` | 79636 | `source` |
