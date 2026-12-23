# Custom account roots

`account_roots` tells CSM where account content lives. It accepts absolute, normalized directory paths or glob patterns.

On hosts without a panel, WordPress performance findings for a configured root name the account that owns the site, or the site directory when no account owns it.

On hosts without a panel, scheduled scans also find the sites that Apache and Nginx serve; see [Sites served by Apache and Nginx](detection-deep.md#sites-served-by-apache-and-nginx). Those sites need no entry here to be scanned.

You can also act on files in those sites by hand; see [Sites without an entry](#sites-without-an-entry). The WP-Cron fix still needs an entry here.

On these hosts, CSM ignores leftover cPanel domain maps. A partial scan keeps earlier WordPress findings for sites it could not finish. Transient findings include the installation directory to distinguish sites with the same database name.

A custom content tree needs a systemd write grant before the daemon can quarantine, clean, or restore files there. This page shows how to add the grant and how to check it.

## Apache user directories

On hosts without a panel, scheduled scans find user directories from the literal names in `UserDir` directives. A bare `UserDir enabled` does not specify a directory. Real-time monitoring covers these sites. The WP-Cron fix still needs the content directories in `account_roots`. Other file actions there need a write grant. Check the directory names in the main server and each virtual host before choosing a glob.

A virtual host without a `UserDir` directive inherits the main server's user lists. A virtual host with its own directive uses its own lists. Apache compares those names without regard to case. If an alias depends on the request, list the actual content directories.

## Sites without an entry

On hosts without a panel, you can act on a file in a site that CSM found in the Apache or Nginx configuration, without listing the site in `account_roots`.

| Action | In a found site |
|--------|-----------------|
| Fix and Bulk fix on the Findings page | Works for a finding CSM has stored |
| Re-check of a finding | Works. If CSM cannot be sure of the site, the finding stays and counts as not checked |
| `csm clean` | Works. It runs in your shell, so it needs no write grant |
| Emptying an `error_log`, turning off `display_errors` | Works from the Performance page |
| WP-Cron fix | Not offered; see [The WP-Cron fix](performance.md#the-wp-cron-fix) |
| Restore from quarantine | Works when the quarantine record names the site and the site has not changed |
| Scan of an account, with or without `--quarantine` | Covers the sites the account owns; see [Account scans of found sites](#account-scans-of-found-sites) |
| `csm virtual-patch` | Does not work there. List the site in `account_roots` |

Records of older items and of PHP files cleaned with `csm clean` do not name the site. To restore one of those, first list the site in `account_roots`.

In sites known only from the web server settings, CSM checks for hard links before and after changing permissions or emptying an error log. If the file already has another name, CSM refuses the fix. If CSM detects a new link or a permission change during the fix, it reports what changed.

CSM adds no automatic action because it found a site. Automatic `.htaccess` cleaning, permission fixes and WP-Cron fixes still leave files there alone.

### Account scans of found sites

On hosts without a panel, `csm scan <user>` covers the account's home and the sites it owns. The account needs no home directory. The scan reads `account_roots` entries the same way. `csm scan <user> --full --quarantine` also quarantines files in these sites. It needs the write grant below.

In a site, the scan looks for web shells, malicious PHP and phishing pages. A full scan adds the YARA rules. The other checks of an account scan read only the home: `.htaccess` files, WordPress core files, databases, plugins, file permissions and new files in uploads. No findings from them does not mean a site outside the home is clean.

- A site inside another account's home or site belongs to its own owner. The scan of a site stops there. The scan of a home still reads all of it, so `--all` can report such a file for both accounts.
- A site without an owner is part of an account scan only when it lies in that account's home or site.
- When a document root in a home is a link, YARA does not follow it. The scan then counts as incomplete, even if the link leads to a site that was scanned.
- For a site that only a conditional section such as `<IfModule>` names, the scan reports findings but changes nothing. List the site in `account_roots` to act there. This does not apply below a home.
- When several accounts share a user ID, CSM cannot tell which one owns the site, so it has no owner.
- `csm scan --all --full` scans every account and then every site without an owner. The report lists the findings of the latter under `(unknown)`. No scan quarantines them. Check each file, then use `csm clean`, or Fix once a scheduled scan lists it on the Findings page.
- If a site directory changes during the scan, CSM keeps the findings and says so. They can name files that are gone or replaced, and quarantine leaves the site alone. The scan counts as incomplete.
- If CSM cannot resolve every site, the report has a `site_discovery_gap` finding. Run `csm doctor` for the reasons.

Scans that CSM starts by itself, after a malicious process keeps coming back, stay in the home directory.

### Write grant for a found site

`csm systemd-roots` prints grants for `account_roots` only. For a found site, add the grant by hand. Name the site directory, or a directory above it, that root owns and tenants cannot write to:

```ini
# /etc/systemd/system/csm.service.d/60-found-sites.conf
[Service]
ReadWritePaths=-/var/www/shop
```

The `-` lets the service start when the directory is missing. Then run `systemctl daemon-reload` and restart `csm.service`. Doctor does not check this grant.

### When CSM refuses

CSM looks up the site again for each action. This includes fixes on the Performance page. If the site directory or its owner has changed since the scan, check the site and scan it again before retrying.

To scan the sites of one account again and quarantine what the scan finds, use `csm scan <user> --full --quarantine`.

The Findings page shows only what scheduled scans and real-time monitoring report. To get a new finding there, wait for the next scheduled deep scan or start one with `csm run-deep`. The command also sends alerts.

- The deep scan covers these sites with the YARA, JavaScript and PHP passes and the performance checks. Performance checks run at most once an hour.
- On a large server, one scan may not reach every file.
- Some findings come only from real-time monitoring, such as an injected `.htaccess`. A deep scan does not renew them. List the site in `account_roots` to act on those.

CSM refuses a fix or restore if it would have to change the recorded path, for example by removing a `..` component. In this case the item stays in quarantine.

If CSM detects a concurrent edit while fixing a configuration file, the finding stays open. Check the current file before retrying. If another file appears at the original location during quarantine, CSM keeps the quarantine copy and leaves the finding open.

If the site changes during a fix, quarantine or restore, CSM reports the problem. If the final site check fails during a directory restore, CSM tries to return the directory to quarantine. Check the original location and any recovery copy named in the message before retrying.

| The message says | What to do |
|------------------|------------|
| No write access to this site | Add the write grant above and restart the service |
| The file must have a single hard link | Check linked releases and backups. Give the live site a separate copy before retrying |
| The site directory was replaced, moved or changed owner | Find out who changed it. If the directory is right, list it in `account_roots` |
| The path was recorded for one site and is now in another | Scan again as described above. If you added or moved a site, also restart CSM so that real-time monitoring knows it. To restore, list the site in `account_roots` |
| Discovery no longer finds a site | Check the web server configuration, or list the directory in `account_roots` |
| The site of the file is not certain | Run `csm doctor`. It names the site or variable CSM could not resolve |
| The web server configuration alone does not allow changes | CSM cannot confirm that the server uses the site, or cannot tell who owns it. Check both, then list the site in `account_roots` |
| The path is a site directory, or contains another site | Act on the files or directories inside the site instead |
| The quarantine record names no site | List the site in `account_roots`, then restore |

A change to `account_roots` needs a restart before it applies. An entry there authorizes CSM to change files, so check the directory and its owner first.

## Service write access

The packaged service uses `ProtectSystem=strict`, so the daemon cannot write to a custom content tree without a grant.

Keep the account container directory owned by root and not writable by tenants:

```yaml
account_roots:
  - /srv/csm-accounts/*/public
```

For this layout, `/srv/csm-accounts` is root-owned. The account directories below it can belong to their tenants.

Provision the directories before generating the drop-in:

```sh
set -e
fragment="$(mktemp)"
trap 'rm -f "$fragment"' EXIT
csm systemd-roots > "$fragment"
cat "$fragment"
install -d -m 0755 /etc/systemd/system/csm.service.d
install -m 0644 "$fragment" /etc/systemd/system/csm.service.d/50-account-roots.conf
systemctl daemon-reload
systemctl restart csm.service
csm doctor
```

### Further home partitions

cPanel can place accounts on further home partitions such as `/home2`. CSM discovers each registered account's home on these partitions and follows account moves on the next discovery refresh. The packaged service grants only `/home`, so quarantine and restore on the partition need the same drop-in. `csm doctor` reports each partition that has no grant. With default account roots, real-time monitoring starts watching a new partition at the restart that applies the drop-in.

### When to regenerate

Regenerate the fragment after changing roots, provisioning a tree outside existing grants, or placing accounts on a new home partition.

Changing `account_roots` requires a daemon restart. If integrity verification is enabled, update its baseline for an intentional configuration change before restarting, as described in [Configuration](configuration.md).

### What `csm systemd-roots` does

`csm systemd-roots` only prints the drop-in. The generated fragment appends grants to the packaged service; it does not reset that list.

- It grants existing content directories or their nearest root-controlled ancestor.
- It grants each further cPanel home partition that holds a registered account, such as `/home2`, whole, as the packaged service grants `/home`.
- It adds mount ordering for those paths.
- It refuses symlink roots and broad grants such as `/`, `/srv`, or `/etc`.
- It escapes path quoting and systemd specifiers.

### Tenant-owned directories

A tenant-owned directory cannot itself be a grant. Its owner could replace it with a symlink before systemd starts.

If the command cannot find a narrow, root-controlled ancestor, move the accounts beneath a dedicated root-owned container directory and update `account_roots`.

## Verification

### `csm doctor`

`csm doctor` checks configured custom roots, further cPanel home partitions and detected panel roots outside the packaged home grant. It reports missing roots, unsafe aliases, missing service grants, and read-only mounts in the running daemon's filesystem view. A stopped service or an unavailable systemd connection is reported as unverified access.

On hosts without a panel, the `web server sites` line says how many site directories CSM found in the Apache and Nginx configuration and in `account_roots`. The lines after it name each site CSM could not resolve, with the fix. See [Doctor](cli.md#web-server-sites).

These sites get scans, real-time monitoring and [actions by hand](#sites-without-an-entry) without an entry here. Doctor does not check write access for sites that only the web server configuration names.

If one `account_roots` pattern is invalid, doctor names it and stops at the configuration check. Until you correct it, CSM refuses manual fixes and restores under every configured root outside `/home`.

Reloading unit files alone does not change the running service's mount namespace. Restart the service and run doctor again.

### Test account

For `csm scan <user> --full`, supply a single account name. Use ASCII letters, digits, underscores, hyphens and dots. A name cannot consist entirely of dots.

After setup, verify detection, quarantine, listing, and restore on a test account under the custom root. Confirm that the restored file still belongs to its tenant.

A sibling tree outside the configured roots and existing scratch locations must remain ineligible for restore, unless it is a site the web server serves.

## Details

This section is reference material: the exact scope of the setting, its safety rules and the repository's service test.

### Remediation and restore scope

- The same configured content trees are eligible for manual remediation and quarantine restore. On hosts without a panel, so are [sites without an entry](#sites-without-an-entry).
- Detected panel account homes and the existing scratch quarantine locations keep their normal scope.
- A configured content directory itself is not a restore target. Restore operates beneath it.

### Symlinks and unsafe trees

- CSM rejects symlinks in a configured root or its ancestors.
- CSM excludes unsafe trees from remediation without disabling other tenants' valid roots.
- Restore rejects a discovered partition that has become a symlink.
- CSM pins destination directories during restore, including when a tenant renames a directory while the operation is running.

### Disposable systemd service test

The repository includes a disposable systemd service test. Build an image from `build/Dockerfile.systemd-test`, then use the Linux wrapper:

```sh
GO_LINUX_IMAGE=csm-systemd-test scripts/go-linux.sh bash scripts/systemd-account-roots-test.sh
cat .cache/systemd-account-roots/result
```

The test runs production detection, quarantine, listing, restore, and doctor inside the packaged sandbox, with a generated grant for a separate test volume. It verifies owner, permissions, timestamps, and rejected sibling and symlink destinations.

This tests service confinement. It does not start the daemon's watchers or replace panel integration coverage.

Logs and generated grants are saved beside the result file. The harness refuses to run outside its disposable Linux container.
