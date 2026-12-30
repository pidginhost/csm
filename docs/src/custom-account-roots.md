# Custom account roots

`account_roots` tells CSM where account content lives. It accepts absolute, normalized directory paths or glob patterns.

On hosts without a panel, WordPress performance findings for a configured root name the account that owns the site, or the site directory when no account owns it.

On hosts without a panel, scheduled scans also find the sites that Apache and Nginx serve; see [Sites served by Apache and Nginx](detection-deep.md#sites-served-by-apache-and-nginx). Those sites need no entry here to be scanned. If such a site is no longer found, CSM warns you; see [Sites no longer found](detection-deep.md#sites-no-longer-found).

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
| Fix and Bulk fix on the Findings page | Not offered outside the homes, because no finding listed there has one; see [When CSM refuses](#when-csm-refuses) |
| Re-check of a finding | Works for a finding about the content of a file. If CSM cannot be sure of the site, the finding stays and counts as not checked |
| `csm clean` | Works. It runs in your shell, so it needs no write grant |
| Emptying an `error_log`, turning off `display_errors` | Works from the Performance page |
| WP-Cron fix | Not offered; see [The WP-Cron fix](performance.md#the-wp-cron-fix) |
| Restore from quarantine | Works when the quarantine record names the site and the site has not changed |
| Scan of an account, with or without `--quarantine` | Covers the sites the account owns; see [Account scans of found sites](#account-scans-of-found-sites) |
| `csm virtual-patch` | Not available; it needs the cPanel domain map. See [Virtual patch](cli.md#virtual-patch) |

Records of older items and of PHP files cleaned with `csm clean` do not name the site. To restore one of those, first [list the site in `account_roots`](#before-you-list-a-site).

In sites known only from the web server settings, CSM checks for hard links before and after emptying an error log. If the file already has another name, CSM refuses the fix. If CSM detects a new link or a permission change during the fix, it reports what changed.

CSM adds no automatic action because it found a site. Automatic `.htaccess` cleaning, permission fixes and WP-Cron fixes still leave files there alone. Automatic quarantine works there once the service has [write access](#write-grant-for-a-found-site).

### Account scans of found sites

On hosts without a panel, `csm scan <user>` covers the account's home and the sites it owns. The account needs no home directory. The scan reads `account_roots` entries the same way. `csm scan <user> --full --quarantine` also quarantines files in these sites. It needs the write grant below.

In a site, the scan looks for web shells, malicious PHP and phishing pages. A full scan adds the YARA rules. The check for malicious PHP reads `languages`, `mu-plugins`, `plugins`, `themes` and `upgrade` under `wp-content` at the site root. If another site starts inside one of these directories, its own scan continues the PHP check there. PHP files elsewhere get the web shell check, which goes by file name, and the phishing check. A full scan also runs the YARA rules on them. In a home, these checks have the same limits. The other checks of an account scan read only the home: `.htaccess` files, WordPress core files, databases, plugins, file permissions and new files in uploads. No findings from them does not mean a site outside the home is clean.

- A site inside another account's home or site belongs to its own owner. The scan of a site stops there. The scan of a home still reads all of it, so `--all` can report such a file for both accounts. With `--quarantine`, the scan of a home also acts on such files. Outside the homes, only the scan of the site's owner does.
- With `--all`, a site without an owner that lies in a home is reported twice: for that account and under `(unknown)`.
- A site without an owner is part of an account scan only when it lies in that account's home or site.
- When a document root in a home is a link, YARA does not follow it. The scan then counts as incomplete, even if the link leads to a site that was scanned.
- When only a conditional section such as `<IfModule>` names a site, the scan reports findings. It can change files only where CSM already permits fixes, for example below a home.
- When several accounts share a user ID, CSM cannot tell which one owns the site, so it has no owner.
- `csm scan --all --full` scans every account and then every site without an owner. The report lists the findings of the latter under `(unknown)` and quarantines none of them. When such a site lies in a home, the scan of that account can still quarantine files there. Otherwise check each file, then use `csm clean` or remove the file yourself.
- A document root directly under the home that the home scan already covers gets no second walk or extra read warnings. If that root is itself named `wp-content`, the PHP check also reads the WordPress directories directly inside it, and the report names what it could not read there.
- In other sites, an unreadable file or directory, or a link that takes its place during the scan, makes the scan incomplete. The report names the first path and counts the others. Missing files do not count.
- A ZIP archive that the phishing check cannot inspect also makes the scan incomplete. A file with no ZIP records does not.
- Site checks skip symbolic links. When the PHP check of a site needs a directory behind a link, the report names the link and the scan counts as incomplete. This includes a linked `wp-content` with a `plugins` directory. Links further down, such as a linked plugin directory or PHP file, get no warning. Check the files behind links yourself.
- Outside the usual fix roots, `--quarantine` needs the same file with the same contents. A change to timestamps alone is fine. If a file exceeds `thresholds.full_scan_max_file_mb`, check it manually.
- If a site directory changes during the scan, CSM keeps the findings and says so. They can name files that are gone or replaced, and quarantine leaves the site alone. The scan counts as incomplete.
- If CSM cannot resolve every site, the report has a `site_discovery_gap` finding. Run `csm doctor` for the reasons.

Scans that CSM starts by itself, after a malicious process keeps coming back, stay in the home directory.

### Write grant for a found site

The packaged service cannot write to a site outside `/home`, `/tmp` and `/var/tmp`. `csm doctor` warns about each found site it cannot write to. Print the missing grants and review them:

```sh
csm systemd-roots --found-sites
```

The command only prints. It exits with status 1 and prints no grant when no site needs or can get one.

A grant opens a whole directory: for `/var/www/shop` it is usually `/var/www`. The performance fixes, scan quarantine and restores you start need it. If `auto_response.enabled` and `quarantine_files` are on and `auto_response.dry_run` is `false`, it also lets automatic quarantine act anywhere below that directory: CSM moves malicious files to quarantine, and cleans injected code out of PHP files that belong to WordPress, a plugin or a theme.

The block below prints the exact file it will install. Review every line before typing `yes`. The block stops if a command fails.

```sh
(
set -e
fragment="$(mktemp)"
trap 'rm -f "$fragment"' EXIT
csm systemd-roots --found-sites > "$fragment"
cat "$fragment"
printf 'Install these grants and restart CSM? Type yes to continue. '
read -r answer </dev/tty
[ "$answer" = yes ] || exit 1
install -d -m 0755 /etc/systemd/system/csm.service.d
install -m 0644 "$fragment" /etc/systemd/system/csm.service.d/60-found-sites.conf
systemctl daemon-reload
systemctl restart csm.service
csm doctor
)
```

- Run the command again after you add or move a site, or change who owns a directory above one. Compare the new output with the installed file before you install it: a site CSM cannot resolve at that moment is missing from it.
- The grants for `account_roots` stay in their own file. Run `csm systemd-roots` without the option for those. Sites counted as `covered by csm systemd-roots` are below a grant which that output prints. The command does not check whether you installed it; `csm doctor` does.
- The service starts even when a granted directory is missing.

To take the grants back, remove the file and restart the service:

```sh
(
set -e
rm /etc/systemd/system/csm.service.d/60-found-sites.conf
systemctl daemon-reload
systemctl restart csm.service
csm doctor
)
```

#### Sites the command leaves out

The command lists sites covered by a shared grant and explains why it left others out. A shared grant gives the service write access to the whole directory. It does not change which fixes CSM permits. For sites CSM resolved, scans continue and `csm clean` works there from your shell, except on the `.htaccess` of a site that only conditional configuration names.

CSM prints grants only for directories that root alone controls. If the command says that a directory is not under root's control alone, you can make root its owner. A common case on Debian and Ubuntu is `/var/www` owned by `www-data`, or writable by its group:

```sh
chown root:root /var/www
chmod 0755 /var/www
```

Before you change such a directory, check these points:

- Change only the directory itself, never with `-R`. The sites below keep their owners, and their applications can write inside them as before.
- The previous owner and the web server must still be able to enter it. Set the mode together with the owner. For example, a directory with mode `0750` shuts out its previous owner once root owns it, and the site may go offline. With mode `0755` everyone can enter it and list its names.
- The previous owner, and every member of a group that could write there, can no longer create, rename or delete entries directly in it. Root must create new site directories. A deployment that switches a link there, such as `/var/www/current`, must run as root, or keep its link one level down.
- For `/var/www` this affects `www-data` and every PHP application that runs as `www-data`. `/var/www` is also the home directory of `www-data`, so some tools keep hidden files there.
- If the directory is itself the document root of a site, the application can no longer create files at the top of that site. Move the site to a directory below it instead.

If `www-data` owns `/var/www` and another user owns a site below it, discovery can report `path crosses directory owners`. CSM cannot include that site through this declaration until you resolve the ownership conflict.

A site that CSM cannot resolve may still be scanned as part of a home or another site. Check `csm doctor` for discovery problems and service write access.

You can also write a grant by hand, for example when `/data` holds nothing but sites:

```ini
# /etc/systemd/system/csm.service.d/70-sites.conf
[Service]
ReadWritePaths=-/data
```

Name only a directory that root owns and no other user can write to, with parents of the same kind. The `-` lets the service start when the directory is missing. Doctor checks this grant too.

### Before you list a site

An entry in `account_roots` outside `/home` needs a write grant, and `csm doctor` fails until the service has it. An upgrade with the deploy script rolls back while doctor fails.

1. Add a site only if root alone controls a dedicated directory above it. That is a directory that holds only sites, such as `/srv/sites`. Root must also control everything above it. Sites under `/home` already meet this. For a site CSM found, `csm systemd-roots --found-sites` says when this is not so. Correct it first: without such a directory, `csm systemd-roots` prints no grants at all, not even for your other roots.
2. Add the entry to `/etc/csm/csm.yaml`.
3. Run `csm rehash`, then `csm validate`. CSM records hashes of its configuration and refuses to start after an edit you did not record; see [Editing csm.yaml by hand](configuration.md#editing-csmyaml-by-hand).
4. Run the block in [Service write access](#service-write-access). It installs the output of `csm systemd-roots`, restarts `csm.service` and runs `csm doctor`.
5. Check that `csm doctor` reports no failure.

### When CSM refuses

CSM looks up the site again for each action. This includes fixes on the Performance page. If the site directory or its owner has changed since the scan, check the site and scan it again before retrying.

To scan the sites of one account again and quarantine critical web shell, malicious PHP and phishing findings, use `csm scan <user> --full --quarantine`. YARA matches act only for [certain shipped rules](signatures.md#yara-matches-that-act-on-a-file).

The Findings page lists what scheduled scans store. For files in a found site outside the homes, those are YARA, JavaScript, PHP data-flow and performance findings. None of them has a Fix there:

- Use the Performance page to empty an `error_log` or turn off `display_errors`.
- Use `csm clean <path>` for injected code in a PHP file or an `.htaccess`.
- Use the account scan above to quarantine files.

To get a new finding on the page, wait for the next scheduled deep scan or start one with `csm run-deep`. The command also sends alerts.

- The deep scan covers these sites with the YARA, JavaScript and PHP passes and the performance checks. Performance checks run at most once an hour.
- On a large server, one scan may not reach every file.
- Some findings come only from real-time monitoring, such as an injected `.htaccess`. They go to alerts and the History tab, not to the list of active findings, and a deep scan does not renew them. Take the path from there for `csm clean`.

CSM refuses a fix or restore if it would have to change the recorded path, for example by removing a `..` component. In this case the item stays in quarantine.

If CSM detects a concurrent edit while fixing a configuration file, the finding stays open. Check the current file before retrying. If another file appears at the original location during quarantine, CSM keeps the quarantine copy and reports the problem.

If the site changes during a fix, quarantine or restore, CSM reports the problem. If the final site check fails during a directory restore, CSM tries to return the directory to quarantine. Check the original location and any recovery copy named in the message before retrying.

| The message says | What to do |
|------------------|------------|
| No write access to this site | Install the [write grant](#write-grant-for-a-found-site) and restart the service |
| The file must have a single hard link | Check linked releases and backups. Give the live site a separate copy before retrying |
| The site directory was replaced, moved or changed owner | Find out who changed it. If the directory is right and the message comes from a scan, scan again. For a fix or a restore, [list the site in `account_roots`](#before-you-list-a-site) |
| The path was recorded for one site and is now in another | Scan again as described above. If you added or moved a site, also restart CSM so that real-time monitoring knows it. To restore, [list the site in `account_roots`](#before-you-list-a-site) |
| Discovery no longer finds a site | Check the web server configuration, or [list the site in `account_roots`](#before-you-list-a-site) |
| The site of the file is not certain | Run `csm doctor`. It names the site or variable CSM could not resolve |
| The web server configuration alone does not allow changes | CSM cannot confirm that the server uses the site, or cannot tell who owns it. Check both, then [list the site in `account_roots`](#before-you-list-a-site) |
| The path is a site directory, or contains another site | Act on the files or directories inside the site instead |
| The quarantine record names no site | [List the site in `account_roots`](#before-you-list-a-site), then restore |

A change to `account_roots` needs `csm rehash` and a restart before it applies. An entry there authorizes CSM to change files, so check the directory and its owner first.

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
(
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
)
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
- With `--found-sites` it prints the grants for [found sites](#write-grant-for-a-found-site) instead. Without the option its output never depends on found sites.
- It refuses symlink roots and broad grants such as `/`, `/srv`, or `/etc`.
- It escapes path quoting and systemd specifiers.

### Tenant-owned directories

A tenant-owned directory cannot itself be a grant. Its owner could replace it with a symlink before systemd starts.

If the command cannot find a narrow, root-controlled ancestor, move the accounts beneath a dedicated root-owned container directory and update `account_roots`.

## Verification

### `csm doctor`

`csm doctor` checks configured custom roots, further cPanel home partitions and detected panel roots outside the packaged home grant. It reports missing roots, unsafe aliases, missing service grants, and read-only mounts in the running daemon's filesystem view. A stopped service or an unavailable systemd connection is reported as unverified access.

On hosts without a panel, the `web server sites` line says how many site directories CSM found in the Apache and Nginx configuration and in `account_roots`. The lines after it name each site CSM could not resolve, with the fix. See [Doctor](cli.md#web-server-sites).

These sites get scans, real-time monitoring and [actions by hand](#sites-without-an-entry) without an entry here. The `web server sites: write access` line warns when the service cannot write to them. It never makes doctor fail.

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

It then starts the real daemon with Nginx and a few found sites. It checks that the service changes nothing there before the grant, and that quarantine, cleaning and restore work after it. The log is `found-sites.log`. Where the container has no fanotify, the log says that the real-time steps did not run.

This tests service confinement. It does not replace panel integration coverage.

Logs and generated grants are saved beside the result file. The harness refuses to run outside its disposable Linux container.
