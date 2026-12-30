# Vulnerability Advisories

CSM compares installed WordPress plugins, `composer.lock` and `package-lock.json` with published security advisories. The daemon downloads them each day as one signed file. You can add your own file on top.

## The downloaded feed

The project builds the feed daily from these sources:

| Source | Covers | Licence |
|--------|--------|---------|
| [GitHub Advisory Database](https://github.com/github/advisory-database), reviewed entries | npm, Composer | CC-BY-4.0 |
| [FriendsOfPHP security advisories](https://github.com/FriendsOfPHP/security-advisories) | Composer | Unlicense |
| [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) | WordPress plugins | Wordfence terms, with the notices of Defiant and MITRE |

Every feed file names its sources with their licences and copyright notices.

By default, CSM downloads from the project mirror and verifies the file with the built-in [advisory feed key](release-signing.md#advisory-feed). An omitted or empty `advisories.signing_key` selects this key only for the project URL. Hosts download the feed without contacting the sources above.

The first download starts 1 to 11 minutes after the daemon starts, then once a day. A failed download is tried again after an hour. CSM keeps the feed it has when:

- the mirror cannot be reached
- the signature does not match the key
- the file is damaged or too large
- the file is older than the installed one. CSM also raises `signature_update_rollback`.

A process without root, network or access to accounts reads the file after its signature is checked. CSM validates each returned record and checks the result against the digest in the signed download. Each check reads one complete version even during an update.

Settings are under `advisories` in the [configuration](configuration.md). A host without outbound access can set `advisories.enabled: false`. It then uses the plugin list built into CSM and your own file. `csm doctor` warns when the feed is missing, damaged or older than `advisories.max_age`.

For a custom mirror, set `advisories.url` and the signer's hex Ed25519 public key in `advisories.signing_key`. If you mirror the project's signed files unchanged, use the [project feed key](release-signing.md#advisory-feed). Without a key, CSM starts but skips downloads from that mirror.

Set the key in `csm.yaml` or a drop-in before enabling a custom mirror in Settings. To restore the project feed and its key, clear both overrides. [Run `csm rehash`](configuration.md#restart-path-unsafe-fields) after manual edits, before saving in Settings or restarting CSM. Mirror changes take effect at restart.

Beside the version directories, the mirror needs a file named `latest` that holds the newest version. Each version needs `advisories.json.gz` and `advisories.json.gz.sig`. Generate the feed with `scripts/advisory-feed` and sign the resulting file without recompressing it. Format 2 stores the SHA-256 digest of the installed records in the gzip extra field. Version names are the UTC build time, such as `20261225T040000Z`.

## Findings

| Check | Reports | Severity | Alert email |
|-------|---------|----------|-------------|
| `vulnerable_plugins` | One active plugin with a critical advisory, or a plugin on the built-in list | Critical, or High from the built-in list | Yes |
| `plugin_advisories` | Other plugins with an advisory, one finding per site | High when one is rated high or critical, otherwise Warning | No |
| `dependency_advisories` | Packages with an advisory, one finding per lockfile | High when one is rated critical, otherwise Warning | No |
| `supply_chain_vuln` | A package that matches your own file, one finding per advisory | From the file | Yes |

CSM checks npm aliases under the resolved package name. A lockfile lists what may be installed. It does not prove that a site runs the package.

`detection.vulnerable_plugin_allow` silences one plugin version in both plugin checks.

A version that is a branch, such as `dev-master`, or a link matches no advisory.

## Your own file

```
<state_path>/advisories/supply-chain.json
```

`state_path` is the daemon's configured state directory. CSM reads the file on each scan, so a change needs no restart. When your file and the feed hold the same advisory for a package, CSM reports only yours.

## Format

The file is OSV-subset JSON:

```json
{
  "advisories": [
    {
      "ecosystem": "npm",
      "package": "lodash",
      "ranges": [{ "introduced": "0", "fixed": "4.17.21" }],
      "id": "CVE-2021-23337",
      "severity": "high",
      "summary": "Command injection via template."
    },
    {
      "ecosystem": "composer",
      "package": "vendor/package",
      "ranges": [{ "introduced": "2.0.0", "fixed": "2.4.1" }],
      "id": "CVE-2024-xxxxx",
      "severity": "critical",
      "summary": "..."
    }
  ]
}
```

CSM flags a dependency version when it falls inside any range: `version >= introduced AND (fixed == "" OR version < fixed)`. `introduced: "0"` means "from the first release".

CSM compares versions number by number. For Composer and plugin advisories, pre-releases come before their release (`dev`, `alpha`, `beta`, `rc`) and patch levels such as `-p2` come after it. npm uses SemVer ordering, so `-p2` precedes the release and `-beta` precedes `-beta.0`. A leading `v` and build data (`+build`) are ignored.

`ecosystem` takes one of these values:

| `ecosystem` | Package name |
|-------------|--------------|
| `composer` | Packagist `vendor/name`. |
| `npm` | Package name as it appears under `node_modules/`. |
| `wordpress-plugin` | The plugin's directory name. |

`severity` sets the severity of a `supply_chain_vuln` finding:

| `severity` | Finding |
|------------|---------|
| `critical` | Critical |
| `high` | High |
| Anything else (`medium`/`low`/empty) | Warning |

## Scope (current)

CSM reports "File is too large to check" when a lockfile exceeds the account file limit.

CSM checks up to 100 distinct, readable versions per package with advisories in each lockfile. A leading `v` and build metadata do not count as separate versions. If a package exceeds this limit, CSM warns about the lockfile and keeps its earlier findings until a complete check. Other packages are still checked.

When a report is too long, CSM lists the highest rated packages first and shows how many lines it omitted.

- Parsed: `composer.lock`, `package-lock.json` (npm lockfile v1, v2, v3).
- Not yet parsed: `requirements.txt` / `Pipfile.lock` (Python), `Gemfile.lock` (Ruby).
