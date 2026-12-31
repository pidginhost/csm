# Deep Checks

Deep checks run every 60 minutes by default. Set `thresholds.deep_scan_interval_min` to change the interval. They are the thorough scans of the filesystem, CMS installs, email and databases.

The tables on this page list every check by family. Where a check needs more than one line, a section under its table gives the rules. Most deep checks need cPanel: [Platform Support](#platform-support) lists which ones run elsewhere. [Details](#details) at the end collects edge cases.

## How scans are scheduled

Scheduled checks and account scan checks share one budget inside the daemon. CSM sizes it from the machine's core count: at least two and at most five checks run at the same time.

- Web UI scans and CLI jobs submitted with `csm scan --full` share this budget.
- Standalone CLI scans run in a separate process.
- A canceled or timed-out check keeps its slot until it actually exits, while its caller can return promptly.
- A check that waits for a slot held by another scan is not reported as a stalled queue in the queue health status.

The real-time scanner has a separate pool of two to sixteen workers, also sized from the core count. With at least two workers, other events progress while one content scan is slow.

Both the packaged service unit and the installer-generated one give CSM a lower CPU weight than the default. Under contention this favors sibling services that have the default weight. On an idle host, scans can still use spare CPU. It is not a CPU quota.

## Filesystem

| Check | Description |
|-------|-------------|
| `filesystem` | Backdoors, hidden executables, suspicious SUID binaries. See [Hidden temporary files](#hidden-temporary-files). |
| `webshells` | Known webshell patterns (c99, r57, b374k, etc.) |
| `htaccess` | .htaccess injection (auto_prepend_file, eval, base64 handlers), plus ten hardened per-pattern detectors. See [.htaccess checks](#htaccess-checks). |
| `file_index` | Indexed file listing to detect new/unauthorized files |
| `php_content` | Suspicious PHP functions (exec, eval, system, passthru), including names a script hides. See [Hidden function names](#hidden-function-names). |
| `group_writable_php` | World/group-writable PHP files (privilege escalation) |
| `js_keylogger_dataflow` | JavaScript keystroke exfiltration found by AST data-flow analysis. See [JavaScript keylogger analysis](#javascript-keylogger-analysis). |
| `symlink_attacks` | Links in a site folder to another account, to protected system files, or to a directory that contains them, such as `/` or `/home`. Links to `/proc`, to a process directory in it, or through the working directory or an open file of a process count too. A link to a standard stream, such as `/dev/stdout`, does not. CSM follows every link in between, a document root that is itself a link, and links inside a linked folder. Outside the account, links that root owns do not count. An account whose links take too long to follow, or that has more than 100 dangerous links, is reported, and the rest of its links are not checked. Up to 100 of its earlier findings, the oldest first, stay while their links exist, until a scan can check the account in full. |
| `exposed_files` | Web-downloadable sensitive files under document roots. See [Exposed files](#exposed-files). |

### Scans that run on every deep cycle

The webshell, .htaccess, phishing and filesystem scans run on every deep cycle, alongside the file index. They run while the realtime monitor is active too, because the monitor misses two things. It does not report a setuid bit being set. It sees files renamed or linked into place only where a placement backend runs.

The file index runs on every deep cycle too, including while the realtime monitor is active. It checks new paths and checks again the indexed files that have active findings. Being present in the baseline does not clear an alert.

The exposed-file scan runs in the same tier on its own interval. See [When the exposed-file scan runs](#when-the-exposed-file-scan-runs).

### Incomplete scans keep earlier findings

These problems leave the affected scan incomplete:

- Account discovery fails.
- A directory or file cannot be read.
- The backdoor candidate list is truncated.

The scan's earlier findings stay active until a complete scan can replace them. Detections from the incomplete attempt are still added. Both rules hold whether or not the realtime monitor is active.

The same rules apply to every scheduled check, including the [critical checks](detection-critical.md#checks-that-cannot-finish). `csm doctor` names a check that several scans in a row could not complete.

When a database, plugin, WP-Cron or error log check cannot read one site, it keeps the earlier findings of that site. Fixed findings on other sites clear. A shared finding can clear after each site checks clean, even across separate scans. Older findings without a known site stay until the check completes.

For older reports of outdated or vulnerable WordPress plugins, CSM identifies the site by its installation path. A new report can confirm a directory name that contains line breaks. If the name could still refer to an unread site, the finding stays active. An interrupted plugin check keeps earlier findings even if it identified some unread sites.

The `phishing` and `exposed_files` checks hold back less. A folder, file or archive they cannot read, or a file the web server gives no answer for, keeps only its own findings. An unread page also keeps the finding for its suspected phishing folder. Fixed findings for other files in that folder clear. An account with more than 100 such paths in one home or document root keeps the findings of that whole directory. Other accounts are never affected.

If a scheduled phishing or exposed-file check times out, CSM reports what it found and clears fixed findings only for accounts it finished. Unfinished accounts keep their earlier findings. The next phishing check starts with the account that ran out of time. If that account alone uses up the whole check, the one after starts with the following account. The next exposed-file check starts after the account that ran out of time and wraps around to try it again.

Stopping the daemon before it accepts the scan leaves the previous findings and starting position in place. Once CSM starts saving progress, it keeps the new findings even if shutdown begins during the save.

`csm doctor` and the status API name sites and paths that several scans in a row could not read. See [sites readable](cli.md#sites-readable).

A missing file or program counts as absent. So does a looping link, socket or file that an account puts where a directory belongs. The nulled plugin, TimThumb, PHP isolation and panel WordPress settings checks skip files under a write lease and continue with other accounts. Earlier nulled plugin and TimThumb alerts for the leased script stay active.

On a panel host, a site with stale database credentials does not hold up the WordPress transient check. If the local database server times out or runs out of connections during the follow-up query, earlier alerts stay active.

`wp_core` updates each WordPress install independently. A timeout, a failed checksum download or an interrupted verification leaves the install's earlier findings active. CSM clears findings for removed installs only after it finishes listing sites.

### .htaccess checks

The `htaccess` check combines a generic scanner with ten per-pattern detectors. The generic scanner reports `htaccess_injection` and `htaccess_handler_abuse`. Each per-pattern detector reports under its own name:

- `htaccess_php_in_uploads`
- `htaccess_auto_prepend`
- `htaccess_user_agent_cloak`
- `htaccess_spam_redirect`
- `htaccess_filesmatch_shield`
- `htaccess_rewrite_off_shield`
- `htaccess_header_injection`
- `htaccess_errordocument_hijack`
- `htaccess_cgi_handler_abuse`
- `htaccess_security_disabled`

| Finding type | How it is cleaned and re-checked |
|--------------|----------------------------------|
| Per-pattern finding | The per-pattern audit handles cleaning and re-checks. |
| Generic finding | The generic scanner plus the per-pattern detectors handle its manual fix and re-check. |

Realtime detection uses the combined audit too: the generic scanner plus the per-pattern detectors.

`htaccess_errordocument_hijack` reports an `ErrorDocument` that sends visitors to another site. A target on one of the account's own domains, or on a host whose name resembles the account or folder name, is not reported. A target on a spam-prone top-level domain or an IPv4 address is always reported.

#### PHP Shield prepend settings

With PHP Shield enabled, `php_shield_override` reports an `.htaccess` or `.user.ini` that sets `auto_prepend_file` to anything other than the Shield, in real time and in scheduled scans. This includes an `.htaccess` that sets it through a `PHP_VALUE` or `PHP_ADMIN_VALUE` environment variable, which Apache passes to PHP-FPM. PHP keeps one prepend value. An override stops the Shield loading only for requests where the override applies.

| Setting | Severity | Automatic response | After uninstall |
|---------|----------|--------------------|-----------------|
| The prelude of an installed Wordfence, MalCare, NinjaFirewall or Really Simple Security | Warning | Commented out with `csm-shield-off`; the Shield loads the plugin's prelude after its own checks, so the plugin keeps working. | Put back |
| A cleared value | High | Commented out with `csm-shield-off`. | Put back |
| Any other file, including a file set through `PHP_VALUE` | High | Commented out with `csm-shield-blocked`. | Stays commented out |

The response runs with `auto_response.enabled` and `auto_response.clean_htaccess` on and `auto_response.dry_run: false`. CSM keeps the plugin setting active until it finds the chaining Shield and its effective prepend setting for every installed PHP version, including Plesk and DirectAdmin PHP that you set up by hand. It follows linked directories and ignores a version only when it can confirm removal.

On distribution, Remi, Plesk and DirectAdmin PHP, check for overrides in PHP-FPM pools, web server settings and conditional ini sections. If `open_basedir` allows only the Shield script, PHP cannot read the plugin list. Allow `/opt/csm/` so both are readable.

Each running PHP-FPM master for a supported installation must have started after the Shield setting was written. This applies even if the installation has since been deleted. Unrelated services such as cPanel's own PHP-FPM do not count. If the process scan is incomplete, existing plugin entries remain available to other PHP versions. Run `csm doctor` to check coverage.

On LiteSpeed, CSM switches off a plugin setting inside `<IfModule LiteSpeed>` or a `mod_php` or `php_module` check, which LiteSpeed applies. A setting inside another module check is switched off only when it repeats that setting or an unconditional one. CSM keeps plugin settings when it cannot confirm the plugin, when handlers name different files, or when the sections are malformed.

Plugin settings inside request scopes such as `<Files>` or `<If>` stay in place even inside a confirmed module. Review the active overrides listed by `csm doctor` before editing them. Preserve any routing or other settings on the same line.

The closest matching directory supplies the plugin. A `.user.ini` entry applies only at or below the document root. Apache's PHP module ignores these entries and uses the closest applicable `.htaccess` plugin. PHP opens the plugin at request time and checks its file identity before running it. If an update replaces the file, the next scan can register the new copy. Requests continue when a plugin is missing or throws an exception. Command-line PHP never loads a listed plugin.

The response has its own hourly budget with the same limits as automatic quarantine. Each line it comments out keeps the original text after the marker. Automatic rewrites require a filesystem that supports atomic file exchange. A concurrent site edit takes precedence. Uninstalling CSM, removing the package, or disabling the Shield and restarting CSM puts the `csm-shield-off` lines back. With the daemon stopped, `csm disable --php-shield-overrides` restores them from the configured state directory. Restore waits for the Apache lock to be removed. A restore error stops `csm uninstall` before it removes the service. Package removal warns and continues. The Shield then keeps loading the listed plugins.

##### Locking the setting

`csm enable --php-shield` can make PHP ignore every site setting that would replace the Shield. It does so only with `auto_response.enabled` and `auto_response.clean_htaccess` on, outside observe mode. Dry run does not hold this command.

| PHP handler | Effect |
|-------------|--------|
| PHP-FPM, CGI, LiteSpeed PHP, mod_lsapi | `.user.ini`, `.htaccess`, `PHP_VALUE` and `PHP_ADMIN_VALUE` cannot replace the Shield. |
| PHP as an Apache module (`mod_php`) | Apache locks the prepend setting for each account volume and its subdirectories. A site's `.htaccess` cannot replace it. |

For Apache, CSM checks for `php_module`, `php7_module` or `php8_module` and adds a guarded server include. The lock covers the top-level directories containing account homes and configured web roots. It also covers nested sites. Apache must load the include directly from its main configuration, outside any section. A wildcard can load it alongside other settings. If CSM cannot verify that the lock applies server-wide, enable stops and doctor warns. CSM accepts an alias to the standard EasyApache configuration directory. A custom configuration tree or a per-site include is unsupported.

Run `csm enable --php-shield` after upgrading to apply the lock. A script update alone preserves existing settings. A PHP version installed later gets the lock the other versions already have. Check `csm doctor` and verify a request for each site where you use a different handler or an administrator setting. The Apache check cannot tell which handler serves a request or detect a later administrator override.

| Site setting | After locking |
|--------------|---------------|
| A recognised security plugin | Registered plugins load after the Shield's checks. The command registers at most `auto_response.max_file_actions_per_account_per_hour` settings per account. |
| A recognised plugin inside a condition such as `<Files>` | Stops loading. The command lists the file. |
| Any other prepend file | Stops loading. The command lists the file. |

CSM registers only plugins that apply to the whole directory. It lists settings it cannot keep and continues with the other sites. Running the command again keeps existing registrations that still qualify and applies the same account limit. If registration fails, existing locks stay in place.

A security plugin installed later starts loading once CSM has seen its setting and switched it off. In dry run CSM leaves the setting alone, so the plugin does not load until you run `csm enable --php-shield` again, and `csm doctor` warns about it. On a host where only an unsupported PHP build runs as an Apache module, CSM cannot register extra plugins automatically. Use an unconditional `.htaccess` setting. For plugins over the limit, reduce the number of settings or raise the account limit. Run `csm enable --php-shield` again to register new or deferred plugins. `php_shield_override` still reports site settings, because CSM cannot tell which handler serves each site.

To let sites use their own setting again, turn either option off and run `csm enable --php-shield`, or disable the Shield. Unlocking drops registrations for active site settings. The Shield still loads plugins whose settings CSM switched off. Uninstall leaves files that CSM only registered untouched.

#### Automatic .htaccess cleaning

Automatic cleaning runs only when `auto_response.enabled` and `auto_response.clean_htaccess` are on and `auto_response.dry_run` is `false`. It acts on scan findings and on realtime findings. Observe mode changes nothing.

- It acts on the per-pattern findings and on `htaccess_handler_abuse`. That finding is a handler mapping for a file extension that no site uses.
- It removes only the directives of those findings. Directives flagged only by a suppressed check stay in place.
- Other generic `htaccess_injection` findings keep the manual fix.
- No `.htaccess` finding is handled by file quarantine.
- Directives put back after a cleaning are removed again within the hourly response limits, even when file quarantine is off.
- CSM judges the file as it is when it cleans, not as it was reported. Every line that no check flags is kept.
- To keep a directive that CSM removes, add a suppression rule for its check and path, then restore the file.
- Files that belong to no account, such as a backup unpacked in `/tmp`, are reported but not cleaned.
- Automatic cleaning needs directives it can remove. A prepend directive that the cleaner leaves in place stays reported and does not enter the automatic response budget.
- Oversized files stay unchanged and need manual inspection. A re-check cannot declare them clean.

Automatic and manual cleaning remove whole directives, so the file stays valid:

- A directive continued over several lines is removed with all its lines.
- A malicious rewrite is removed with the conditions that belong to it, so they cannot affect the next rule. If an optional section makes that association uncertain, CSM leaves the file for manual review.

[.htaccess detection rules](#htaccess-detection-rules) lists what each detector reports and what it leaves alone.

### Shell commands with request input

The PHP content analysis reports a shell call that takes request input as High `suspicious_php_content`. The input can be in the arguments of the call or on the line that starts it. Uploaded files and the raw request body count as request input. That includes the temporary path of an upload, because the command can run the uploaded file. A script that passes this path straight to a converter is therefore reported too. A value the web server sets itself, such as the client address, counts when the script also reads other request data. Spaces, comments and line breaks inside the call do not hide it. Calls that PHP runs from inside a string, such as `"{${system (...)}}"`, count too. A second indicator in the same file makes the finding Critical `obfuscated_php`.

### Request input that runs as code

The realtime monitor and the PHP content analysis follow request input through the variables of one function. They report a script that lets the request:

- name the function it calls with other request input, directly, through a variable or as the callback of `call_user_func()` and similar functions,
- supply a shell command in backticks, directly or through a variable.

| What the content shows | Realtime | Scheduled scan |
|------------------------|----------|----------------|
| The request alone picks the function or the program | Critical, file quarantined at once | Critical `obfuscated_php`, file quarantined |
| The script asks whether the function exists, may supply its own callback handler or text filter, or only adds input to its own command | Critical, file stays | High `suspicious_php_content`, file stays |

Quarantine needs `auto_response.enabled` and `auto_response.quarantine_files`. In the end part of a large file these flows are reported but not proven.

If the script writes to a request array or passes the whole array to another function, CSM still reports the call. The call alone cannot trigger quarantine. This includes writes through references and writes to a field chosen at runtime. Changing a local copy or unsetting a local reference leaves the original request intact.

Unpacking the array with `...` supplies its entries as arguments. CSM treats this like a callback handler that passes the entries to the function.

CSM leaves a checked callback alone. The script can compare the name with a fixed value, look it up in a list or pass it to a validator. A check on a copy of the field counts too. A check on the old value need not cover a replacement. CSM does not report method names from the request or backticks with a fixed command. It does not follow input through properties, function parameters, `list()` or `extract()`.

CSM follows captured variables and their array entries into closures and arrow functions. In a `foreach` loop, checking the key does not validate the value. A check through `$_REQUEST` can cover the same field in `$_GET`, `$_POST` or `$_COOKIE`. Checking a GET field alone does not validate a POST field with the same name.

### Hidden function names

The PHP content analysis works out which function a script calls through a variable or an expression. It reads names that are:

- joined from pieces across statements or with `implode()` or `join()` on array elements,
- written with character escapes in double quotes or heredocs,
- built with `chr()` and integer arithmetic,
- decoded from decimal character codes, such as three digits per character.

| What the script does | Finding |
|----------------------|---------|
| Passes request input to a hidden command, `eval`-type or `assert` call | Critical `obfuscated_php` |
| Evaluates the output of a decoder whose name is hidden | Critical `obfuscated_php` |
| Calls a hidden command or `assert` function without visible request input | High `suspicious_php_content` |
| Passes request input to a function built from character codes that CSM cannot resolve | High `suspicious_php_content` |

CSM checks which argument supplies a callback and tracks replacement values before the call. A hidden decoder name on its own is not reported, because some plugins split `base64_decode`. Automatic quarantine acts on the Critical finding. The realtime monitor does not run this analysis on every write; scheduled scans do.

CSM limits the work it repeats for calls nested in each other. A file built to exceed that limit is judged more strictly: request input anywhere behind a nested call counts as its argument.

### JavaScript keylogger analysis

`js_keylogger_dataflow` finds JavaScript that sends keystrokes away. It uses AST data-flow analysis: it follows a key-event value until it reaches a fetch, sendBeacon, XHR, WebSocket, or resource `.src` sink. For fetch and XHR that is the address, the body or a header. That includes flows laundered through variables, which regex rules cannot express.

A key stays followed through string methods such as `toUpperCase` or `replace`, through array methods and the callbacks they run, and through an array that JavaScript turns into text. It also stays followed inside `FormData`, `URLSearchParams`, `URL`, `Blob`, `Headers` and `Request` objects, and in fetch options kept in a variable.

The analyzer follows keys through copied properties, dictionaries made with `Object.create(null)` and getters in object literals and classes. A spread copies the object's own properties and leaves inherited properties behind. Some operations read properties without letting the analyzer run their getters. These include converting an object to text, listing its values or entries and collecting the rest of its properties. When a script reads keys and the analyzer skips a getter, the file counts as incomplete unless a leak was confirmed.

An implicit `toString` or `toJSON` call can read a key from the object, its prototype or a variable used by the method. CSM checks variables used by local helpers, including static methods and helpers stored on functions. If a conversion could conceal a leak or the helper chain exceeds the analysis limits, CSM reports incomplete coverage. An unrelated conversion before the first keyboard event does not make the file incomplete.

The analyzer also detects keystroke leaks in modules that use import or export attributes. It traces leaks through destructured arrow parameter defaults and through statements whose semicolon starts the next line.

A key handler can be registered through `addEventListener`, an `onkeydown`, `onkeypress` or `onkeyup` property or global variable, or a React key prop. Method and property names are read in dot form and as a string in brackets. For DOM listeners and event properties, CSM also follows event names stored in variables or assembled from known text with `+`, template strings, `concat` or an array joined with an empty string. Empty parts are allowed.

An explicit `join` converts each element to text even if the array has its own `toString`. CSM needs a known separator and element order to identify the resulting event name. It recognizes a name returned by `pop()` from a single-element array and names at positions known to survive a `pop()`.

The analyzer reads code that can run: the top level, functions it calls, listeners, timers, and functions assigned to event properties such as `onload` or `onclick`. Functions also run when they are:

- started with `call`, `apply` or `bind`
- passed to jQuery, to `then` or to another call
- constructors or methods of an object
- the `handleEvent` method of a listener object

A function that nothing calls or registers is not analyzed.

A variable can be assigned any number of functions; the analyzer follows a key into each of them. When an expression can be functions from several such variables, it follows keys and key handlers but not everything else given to them. If a key then goes somewhere unknown, the file counts as not completed.

A script can pick a function or a queue entry by a name, such as the event type, also when the function is a method of a class. Before it reports a leak, the analyzer checks that the names it can read let the key through. When they do not, when the check needs too much work, or when a shortcut map picks the function by the pressed key, the file counts as not completed instead of as a keylogger.

Once the analyzer has found a leak in a large script, it limits repeated work on code that no key has reached, so it may not list every leak. When the whole analysis needs too much work or memory, it reports the leaks found by then. Without one, the file counts as not completed. Calls nested more than three deep are analyzed without their arguments, unless they are given a key, a handler or something that sends data, also inside an object. Those are followed eight calls deep. Beyond that, or beyond the class nesting limit, the file counts as not completed unless a leak was confirmed.

A key is followed through any number of helper functions that a handler calls one after another.

The longer call limit also applies to senders held by a closure, a bound receiver, a class instance or a promise. The analyzer cannot always follow keys or senders through Map and Set entries, arguments supplied in advance with `bind`, or groups of promises. When it loses track of them, the file counts as not completed unless a leak was confirmed.

A string that `setTimeout` or `setInterval` runs is read as code, including values joined with it. A string joined outside of quotes, or one that contains quotes itself, can change what the code does and counts as text that cannot be read. When a timer runs text that the analyzer cannot read, such as text decoded, converted or cut up while the page runs, and it finds no leak, the file counts as not completed.

The analyzer recognises `document`, `window`, `fetch`, `FormData`, `encodeURIComponent` and similar built-ins, and the key event under another name, for example as a parameter of a wrapper function or in `var v = e || window.event`.

A variable that a nested function uses is followed between callbacks, wherever it is declared. A key handler and the timer that sends its buffer can both sit inside a wrapper function. `window.name` and the global variable `name` count as the same value. The analyzer also follows `return`, `break`, `continue` and `throw`, so code that a jump skips does not change the verdict. It follows a thrown value into the matching `catch`, also out of a called function or through a rejected promise. A value that a `try` block reads and then overwrites still reaches the `catch` and `finally` blocks, because an exception can come in between.

Code after a call to an `async` function sees what that function wrote before its first `await`. What the function returns or throws later, and what a `then`, `catch` or `finally` callback hands on, is followed to the code that receives it.

It runs inside the scheduled deep scan, on the same file snapshots as the YARA pass. It is independent of the YARA backend and has its own rolling cursor.

To turn it off, add `js_keylogger_dataflow` (or the owner ID `js_taint_deep`) to `disabled_checks`. Disabling the YARA scan does not disable this analyzer.

#### Which files it analyzes

Classification uses content, not file extensions.

| File | What the analyzer does |
|------|------------------------|
| Complete source up to 2 MiB | Analyzes it. |
| Valid candidate JavaScript whose comments or strings contain document markers | Always analyzes it. |
| Recognized PHP and HTML documents (including HTML-first PHP templates), complete JSON/source maps, CSS stylesheets, gettext catalogs | Skips them. They do not count as JavaScript parse failures. |
| JavaScript embedded in templates or data files | Does not extract or analyze it. |
| Ambiguous source, or malformed JavaScript | Keeps its coverage warning. |
| Oversize source | Keeps the size-limit warning. |

PHP analysis and content rules do not provide equivalent JavaScript data-flow coverage for embedded JavaScript.

A file the analyzer could not complete (oversize, parse failure, too much code to follow, a timer that runs unreadable text, a leak that depends on a name) is reported in the Warning-level `js_taint_scan_incomplete` aggregate. Its prior finding is preserved, never silently cleared.

### Exposed files

`exposed_files` reports sensitive files under a document root that anyone can download from the web.

| Finding | What is exposed |
|---------|-----------------|
| `web_exposed_repo_metadata` | A version-control directory: `.git/` or `.svn/`. |
| `web_exposed_db_dump` | A database dump. |
| `web_exposed_backup_archive` | A full-site backup archive. |
| `web_exposed_config_leak` | A config or credential backup, or WordPress settings saved under a text or backup name. |
| `web_exposed_source_backup` | A PHP source-code backup. |
| `web_exposed_phpinfo` | A `phpinfo.php` diagnostics page. |
| `web_exposed_sample_sql` | A sample SQL file under framework or vendor scaffolding. Lower severity: a Warning. |

The scan goes at most `thresholds.exposed_file_scan_depth` directories deep (default 2, maximum 10).

#### How CSM confirms an exposure

CSM reports a candidate only after a reachability probe confirms that the server serves it.

- The probe is pinned to the vhost's configured serving IP. It keeps the domain for HTTP Host and TLS SNI, and bypasses DNS and front-end proxies.
- CSM probes a wildcard subdomain with its own document root as `_.<domain>`. If a site already has that name, CSM reports the wildcard root as unchecked. A shared root keeps its explicit domain when that domain has a serving address.
- The probe is headers-only. It reads status and content type, never the file body.
- HTTP 200 or 206 with a non-executed body confirms the exposure.
- Files the server already blocks (403) are never flagged.
- Shipped samples such as `wp-config-sample.php` are never flagged.

`phpinfo.php` is the one exception to the headers-only rule. A 200 response alone cannot prove a dump, so CSM reads a bounded portion of that one response. It reports `web_exposed_phpinfo` only when the response contains real phpinfo output: the `PHP Version` banner in a dump-sized body. Stub responses are not findings.

#### Sample SQL files

A plain SQL file is reported as the lower-severity `web_exposed_sample_sql` warning when both of these hold:

- Its name is sample/schema-specific.
- It sits under framework/vendor scaffolding: `examples/`, `docs/`, `vendor/`, or an unpacked `*-main/` or `*-master/` directory.

Archived, renamed, customer-named, and other ambiguous dumps stay Critical.

#### Virtual patches for exposed files

Optionally, `auto_response.virtual_patch_exposed_files` writes reversible `.htaccess` `Require all denied` rules for confirmed exposures. It takes one of three values: `off`/`manual`/`auto`.

| Value | What CSM does |
|-------|---------------|
| `off` | Alerts only. |
| `manual` | Applies confirmed findings when you run `csm virtual-patch --apply`. |
| `auto` | Applies every confirmed class except warning-only sample SQL, and honors `dry_run`. |

- A version-control directory is patched by denying the whole directory.
- Recognized backup storage directories are denied as a unit, so regenerated archives stay blocked.
- Each change records a rollback entry. Restore refuses to overwrite a later customer edit.

#### When the exposed-file scan runs

The exposed-file scan runs in the deep tier on its own interval, because it confirms each candidate with a live request to the site and not by reading the file.

- A cycle that skips the scan on that interval leaves its existing findings in place.
- The interval starts after a scan that could read the panel's domain map and find sites in it. Paths that could not be read are tried again after the interval. A scan without the map, or one that timed out, retries on the next cycle, whether or not the realtime monitor is active.
- One scan spends about two minutes at most on the sites of one account. That covers listing the files, reading the archives and waiting for the web server. Files and sites it did not get to keep their findings and are reported as unread. The next scan of that account starts with them.
- One scan goes on to further accounts for ten minutes. When slow accounts use up that time, the accounts left out keep their findings, and the next scan starts with them. The findings of all other accounts are updated.
- A deleted document root does not make the exposure scan incomplete, even if the panel still lists its domain.
- A missing root reached through a symbolic link, and a subdirectory that disappears during the walk, keep their own earlier findings until a later scan can read them.

#### Re-checking an exposure finding

Findings in this family can be re-checked. The version-triggered startup sweep also re-checks existing findings after verifier changes.

A finding clears only after all of these are true:

- The domain map is readable and well formed, and gives this domain an unambiguous serving address. A missing address for a different domain does not prevent the re-check.
- Both origin protocols answer there.
- The shared detection rule does not confirm an exposure any more. A phpinfo re-check repeats the bounded body confirmation too.

A missing local file alone is not enough. The finding stays open in these cases:

- The domain has migrated to another host. The re-check never falls back to DNS, so it does not clear the finding on a stranger's answer.
- The routing data is incomplete.
- The probe is unreachable or half-answered.

[Zip archives in the exposed-file scan](#zip-archives-in-the-exposed-file-scan) explains how CSM classifies a zip whose name does not say "backup".

### Hidden temporary files

The filesystem check reports a hidden regular file in the shared temporary directories when it has any of these:

- executable permissions
- ELF magic
- a leading shebang, long PHP opening tag, or short echo tag

The file name does not matter: a file named like a stock socket or lock file is checked like any other. Aliases of the same inode produce one finding. Distinct files remain separate even when their names match. Failed content reads leave the filesystem scan incomplete and preserve earlier alerts.

An inert staged blob without these signals is outside this heuristic. Nothing else is guaranteed to detect it before it is made executable or interpreted: signature and runtime detection depend on recognizable content and activity. Changing its permissions to executable makes it eligible for the next filesystem scan. This check does not establish that every unreported temporary file is safe.

## PHP Remote-Source Taint Analysis

CSM includes a PHP analyzer that looks for code that fetches content from a remote server and then executes it, even when the fetch and the execution happen in different functions. It reports `php_remote_taint`.

Regular expressions cannot express this flow. Matching it means binding the value a fetch returns to the value handed to execution, which is beyond what YAML pattern rules or YARA-X can do.

The analyzer runs as part of the scheduled deep-content scan, alongside the YARA and JavaScript consumers. To turn it off, add `php_taint_deep` (or `php_remote_taint`) to `disabled_checks`.

### What the analyzer tracks

The analyzer parses PHP source. It tracks whether a value returned by a remote-fetching call reaches a code-execution construct: `eval`, `include`, `include_once`, `require`, `require_once`, `create_function`, or `assert` given a string argument.

For `create_function`, CSM checks both the parameter list and the function body. If the same source supplies both, the finding lists that source once.

It follows the value through:

- variable assignment, including `??=`, `.=`, `+=` on arrays and the bitwise `^=`, `|=` and `&=`
- `foreach` keys, values, list bindings and references
- text that `preg_match`, `preg_match_all`, `parse_str` and `mb_parse_str` store in an argument, excluding the match count or status they return
- values and keys yielded by generators, and values sent to them
- string concatenation and variables in quoted text, including `"${name}"`
- decoding calls
- function and method boundaries: what a function returns, and what it receives as an argument and then runs or stores
- object properties that one method fills and another runs, properties a constructor declares as parameters, and properties set or read from outside the class
- global variables, `$GLOBALS` and other superglobals such as `$_SESSION`, entry by entry; `$GLOBALS` with a computed key can stand for any of them, unless text in the key rules that out
- a `file_put_contents` write, or an `fwrite` or `fputs` write to a file opened with `fopen`, into an `include` of the same path expression, however the text in it is quoted, joined or interpolated

The analyzer does not know in which order functions run. A property or a global can therefore hold whatever any function in the file puts there. Content whose origin is unresolved stays Low after it moves between functions this way, even behind a decoding call. If it is then used only as the path of an `include`, CSM records reduced precision instead of a finding, because ordinary code often keeps its own file names like that.

A remote value that only decides something is not tracked: the condition of `? :`, a comparison, `!`, `isset`, a logical operator or a `match` test. None of its text can run. A value assigned inside such a test is still tracked.

A language or settings cache can save downloaded content as plain PHP data. For example, `file_put_contents($f, '<?php return ' . var_export($data, true) . ';'); $data = include $f;` only loads the value. CSM ignores that use when all of the following hold.

- The value comes from `var_export` with the built-in constant `true` as its second positional argument, or from `(int)`, `(float)`, `(bool)`, `intval`, `floatval`, `doubleval` or `boolval`. An imported constant named `true` does not qualify.
- One expression builds the code from quoted text and those values. The code only produces a value or an array. It can start with a check such as `defined('X') or die;` and must end with `;` or `?>`. For `create_function`, the parameter list must be an empty string.
- A generated file starts with `<?php` followed by a space, tab or line break. The call to `file_put_contents` has only two arguments.

CSM keeps checking code stored in a variable before use, values inside quotes or comments, and the output of `json_encode` and `serialize`. Exporting an object can call a method, so CSM also keeps checking `var_export` when it sees dynamic calls, `unserialize`, `__set_state` or similar names. Dynamic calls, PHP stream addresses and stream filters or wrappers can change what reaches a file.

The returned value remains remote content. CSM follows it through assignments to reference parameters and through reads of the same file with `include`, `require`, `file_get_contents`, `file` or `fopen`. Across functions it matches paths built from quoted text, constants, `__DIR__` and `__FILE__`. A local variable name alone cannot establish that two functions use the same file.

Inside a function, CSM can ignore a read when every alternative in an `if` compares the same variable to quoted text and the branch only builds text in one assignment. For example, an XML-RPC wrapper may insert a type name only after checking it against known names.

CSM keeps tracking the value when the text is a number compared with `==`, or when an object, a reference or a callback could change the value before the read. A file object can return different text on successive reads, so CSM also keeps tracking when it cannot tell which class PHP creates.

When comparing the write and include paths, CSM resolves constants using the namespace and imports at each use. In the global namespace, `ABSPATH` and `\ABSPATH` match unless an import changes the meaning of `ABSPATH`. In a named namespace, a bare name means the namespace constant if the file defines it, and the global constant otherwise.

### Remote sources

| Call | When it is a remote source |
|------|----------------------------|
| `curl_exec`, `curl_multi_getcontent`, `fsockopen`, `pfsockopen`, `stream_socket_client` | Always, whatever the argument. |
| `wp_remote_get`, `wp_remote_post`, `wp_remote_request`, their `wp_safe_remote_` forms, `wp_remote_retrieve_body` | Always, whatever the argument. |
| `ob_get_clean`, `ob_get_contents`, `ob_get_flush` | When an earlier call in the same function printed remote content. CSM checks an unused `curl_exec` result, the path of `readfile` and values that `var_export` may print. |
| `file_get_contents`, `file`, `fopen` | When the path can carry an HTTP, HTTPS, FTP, FTPS, `php://input`, or `data://` scheme, or starts with a value the requester sends. |

`file_get_contents`, `file` and `fopen` are dual-use. CSM also checks the path passed to `readfile` when the same function reads the output buffer. The byte count returned by `readfile` carries no file content. A path written in the call that is clearly local is a local read. A path that cannot be resolved either way needs a second opinion from YARA (see [Severity](#severity)).

#### How the path is followed

The path does not have to be written in the call. The analyzer follows it through:

- variables, references, constants and class constants in the same file
- array elements, `foreach` and list assignments
- conditional expressions, `??` and `match`
- joined and interpolated text, including an address split into pieces
- calls to functions and methods defined in the same file, including named arguments, defaults and wrappers
- escape sequences in quoted text and heredocs
- PHP functions that decode, unpack or put text together, listed below, also inside each other

| Functions | When they are followed |
|-----------|------------------------|
| `base64_decode`, `str_rot13`, `strrev`, `hex2bin`, `urldecode`, `rawurldecode` | When the file contains the whole input. |
| `gzinflate`, `gzuncompress`, `gzdecode` | When the file contains the whole input. A length argument must be a number. |
| `chr` | With a number. |
| `implode`, `join` | With a list whose order is known. |
| `str_replace` | With one text each to search, to insert and to search in. |

CSM computes the same result as PHP and runs no code from the file. A function of the same name defined in the file is followed as an ordinary function instead. Consecutive `.=` statements build one text. Each statement reads the text built so far. When a list repeats a key, decoding uses its last value at its original position.

CSM follows a remote address supplied by a caller even when the helper passes the downloaded content to another function or stores it in a property or global. Each call of a helper is judged by its own arguments. If one call passes a remote address, another call of the same helper with a local path stays unresolved. When two classes define a method with the same name, calls to that method are not followed.

When a helper calls itself, CSM follows changes to its arguments. After repeated unpacking, several values may fit the same position. If the arguments nest too deeply to compare, CSM keeps any proven High or Critical finding and reports reduced precision. Without such a finding it reports a coverage gap.

If any value the path can have is remote, the fetch counts as remote. The analyzer considers assignments in the same scope in any order, including assignments inside conditions.

Constant and class names follow the namespace and imports in effect at the read. An array lookup uses the specified key when known. A dynamic key can select any element. Unpacking preserves string keys and renumbers numeric keys. When the position is uncertain, several numeric elements can be candidates.

A request value counts when the path begins with it: a query, form or cookie value, or a request header. Behind a fixed directory it does not, because the requester then cannot choose another server.

The analyzer does not follow a path through object properties, closure parameters, values returned by helpers or text functions other than those listed. Such a path stays unresolved, and so does one held in a variable that is in fact local. [Unresolved sources](#unresolved-sources) says what happens then.

Not every `php://` stream counts as remote:

- `php://input` is request-controlled and is treated as a source.
- `php://memory`, `php://temp`, and a local `php://filter` resource are not sources.
- A filter that wraps a remote resource still carries its nested remote scheme and is classified by it.

A URL used directly as a sink's own argument, with no acquiring call in between, is out of scope. An example is `include 'http://evil/x.php'`. The pre-filter requires a source keyword before it attempts parsing, and a bare remote include has none. Such a file is reported `not_candidate`, not analyzed.

### Severity

A finding's severity follows how firmly the source was shown to be remote.

| Evidence | Severity |
|----------|----------|
| A decoder-confirmed remote fetch reaches execution | Critical |
| The fetch reads a remote URL, or a path the requester chooses | High |
| Only calls whose path could not be resolved, and a High or Critical YARA rule matches the file | High |
| Only calls whose path could not be resolved, and YARA could not check the file | Warning, for review |

When one file contains several flows, its strongest flow sets the severity.

### Unresolved sources

Template compilers and cache layers read a file and run it, so an unresolved path alone does not make a file suspicious. When a file has no stronger flow, CSM runs the YARA rules on the same content:

| YARA result | What CSM does |
|-------------|---------------|
| A rule with `high` or `critical` severity matches | Reports the file as High and names the rules. |
| The scan completes without such a match | Reports nothing and counts the file in the daemon log. |
| YARA cannot judge the file | Reports a Warning that gives the reason. |

YARA cannot judge a file when no rules are loaded, `yara_deep` is disabled, the scan fails or is canceled, or the file is an archive or over the scan size limit. A rule that declares no severity does not count as a match here.

CSM also keeps the Warning when the file or the rules change during the check. Later files can use reloaded rules. If the YARA backend itself is replaced, the current scan can no longer judge unresolved sources.

Files with a proven remote source never depend on YARA. Keep YARA rules loaded: a loader whose address the analyzer cannot read is otherwise reported only as a Warning.

Each scheduled PHP scan counts files once, before filtering out official releases, and writes one line to the daemon log.

```
php taint: unresolved=3 unchecked=0 scan=complete
```

- `unresolved` counts files where YARA completed without a High or Critical match.
- `unchecked` counts files that earned a Warning because YARA could not judge them.
- `scan` is `complete`, `partial` when the scan covered only part of the files, or `canceled`.

A scan of files planted next to a detected one writes `php taint companion sweep:` with the same two counts, when either is above zero.

A re-check clears an older Warning for an unresolved source when YARA completes on the unchanged file without a High or Critical match. A short read leaves the earlier finding in place.

### Reading a flow

Each flow in a finding's details reads `source -> sink (confidence, basis)`. Examples are `curl_exec -> eval (high, always-remote)` and `file_get_contents -> include (low, unresolved)`.

The basis says how the source was identified:

| Basis | Meaning |
|-------|---------|
| `always-remote` | The call can only read over the network. |
| `literal` | Text in the file gives the path a remote scheme. |
| `decoded` | The scheme appears only after escape or builtin decoding. |
| `request` | A requester can supply the start of the path. |
| `call-argument` | A call site in the same file passes the remote argument. |
| `unresolved` | The analyzer could not decide whether the path is local or remote. |

The basis describes the strongest proof that reaches the sink. That proof can come from a different source call than the one the flow names.

### Finding identity

A finding's identity is its file, its severity and the source and sink pairs of its reported flows.

- A new version that changes only the details wording or the basis does not show a dismissed finding again.
- Any change in those flows or severity, a new file, or a change to the file's content does show it again.
- When evidence is capped, basis ranking does not change which equal-confidence flows are retained.

### Files the analyzer could not examine

Only two outcomes mean a file was actually examined:

| Outcome | Meaning |
|---------|---------|
| **analyzed** | Parsing and the data-flow pass both completed. |
| **not candidate** | A fast pre-check proved the file cannot contain a reportable flow, without needing to parse it. |

Every other outcome is a coverage gap, not a clean result: oversize, a parse failure, a parser recovery that produced only a partial tree, an internal resource limit, cancellation, or an internal error. Never read a gap as "nothing to see here."

The scheduled scan keeps earlier PHP findings if a file shrinks between the first size check and the end of the read. Growth within the size limit counts as a gap only if the bytes read contain a PHP opening tag.

A file too complex to follow every path in it, with too much text to decode, or with too many sinks nested inside each other, is a coverage gap too, unless another flow in it is already proven High or Critical. Then the finding is reported, and its details list the limits reached under "reduced precision".

Coverage the scan could not reach is reported as `php_taint_scan_incomplete`. It names how many files were affected and why:

- A per-file status, such as a timeout or a worker failure.
- A location the walk could not read at all, where the affected files cannot even be listed.

Panics and timeouts are reported in a separate aggregate, so hard analyzer failures remain visible beside routine coverage limits. A file that had a finding and later becomes unexaminable keeps its previous finding.

### The analyzer runs in a separate process

A single file can put the underlying PHP parser into a state it never returns from, and no in-process deadline can interrupt that. So analysis happens in a supervised child process. CSM kills the child outright when a file exceeds its deadline, reports that file as reduced coverage, and continues the scan.

- Repeated failures are rate-limited, so no single account can consume the scan budget.
- Content that fails twice within 24 hours is not sent to the worker again until 24 hours after its last failure. It stays reported as unexamined and does not pause analysis of other files. The record is held in memory, and a daemon restart clears it.
- The analyzer recovers without operator action.
- A file that cannot be examined is reported as unexamined, never as clean. That includes the case where no worker is available.

One check runs in the daemon itself, because it needs no parser: the byte check that decides whether a file could hold such a flow at all. A file without a PHP open tag, a code-execution construct and a remote-fetching call is ruled out there and never reaches the worker. Cancellation during this byte check is still reported as unexamined.

### PHP version support

The parser supports PHP syntax up to version 8.1. A file written against a newer PHP version may use constructs the parser does not recognize. Parsing then recovers what it can, but the result is incomplete. CSM reports the file as reduced coverage (a partial parse), not as analyzed, so an incomplete view is never presented as a complete one.

[Details](#details) covers two more rules: [oversize files](#oversize-files-in-the-php-and-javascript-analyzers) and [reduced precision](#reduced-precision-in-php-taint-analysis).

## WordPress

This family covers WordPress and the database scans for the other supported CMSes.

| Check | Description |
|-------|-------------|
| `wp_core` | Core file integrity via official WordPress.org checksums. See [Core integrity and plugin inventory](#core-integrity-and-plugin-inventory). |
| `wp_plugin_inventory` | Reports persistent plugin inventory failures as `wp_plugin_inventory_unverified`. Shares the existing refresh and interval with the outdated and vulnerable plugin checks. |
| `nulled_plugins` | Cracked/nulled plugin detection |
| `outdated_plugins` | Plugins behind the latest release, graded by version gap. A missing part of a version number counts as zero. |
| `vulnerable_plugins` | Installed plugins whose version is on the built-in list of exploited flaws or in the downloaded advisories. Also reports `plugin_advisories`. Alert-only. See [Vulnerable plugins](#vulnerable-plugins). |
| `vulnerable_timthumb` | Bundled TimThumb (`timthumb.php` / `thumb.php`) image-resizer scripts. Alert-only. See [TimThumb](#timthumb). |
| `db_content` | Database injection, siteurl hijacking, rogue admins, spam and other injected content in WordPress databases. See [WordPress database content](#wordpress-database-content). |
| `db_content_joomla` | Joomla database content scanning. See [Other CMS database scans](#other-cms-database-scans). |
| `db_content_drupal` | Drupal 8+ database content scanning. Drupal 7 not yet covered. |
| `db_content_magento` | Magento 1.x and 2.x database content scanning. |
| `db_content_opencart` | OpenCart database content scanning. |
| `db_content_prestashop` | PrestaShop database content scanning. See [PrestaShop](#prestashop). |
| `db_objects` | MySQL persistence mechanisms: triggers, events, stored procedures, stored functions. See [Database objects](#database-objects). |
| `admin_overlap` | WordPress administrator email overlap across cPanel accounts. Reports when the same admin email appears on the configured number of accounts, with reviewed emails and domains suppressible in `detection`. |
| `credential_reuse` | WordPress administrator password-hash reuse across cPanel accounts. Groups identical hashes with an in-memory fingerprint and reports only the affected accounts and count. |
| `supply_chain` | Composer and npm lockfiles matched against the downloaded advisories (`dependency_advisories`) and your own file (`supply_chain_vuln`). See [Vulnerability advisories](supply-chain-advisories.md). |

### Core integrity and plugin inventory

`wp_core` compares core files with the official WordPress.org checksums.

- A command timeout does not mark files as verified. A timed-out re-check stays unresolved, and so does any incomplete check.
- A core file proven to differ from the release only in line endings is not reported. An install with no other difference counts as verified.
- Standalone PHP deprecation notices do not block this comparison. PHP warnings and ambiguous output still do.
- For any flagged file not proven to differ only in line endings, the daemon log says why at Info level, without copying command output.

Plugin inventory and re-checks run WP-CLI as the hosting account. CSM uses the account name under the standard home directories, including numbered cPanel volumes. For a mapped site on another volume, CSM checks the home recorded for the account. On Plesk, the subscription directory and `wp-config.php` must belong to the same system user. When several logins share that UID, CSM uses the first one listed in `/etc/passwd`.

Root can link a standard home volume, an account home or a Plesk subscription to another disk. CSM checks ownership and permissions up to the account directory, including the parents of link targets. Links inside the account do not change the login. CSM leaves the inventory unverified if it cannot establish a non-root account.

On cPanel, plugin inventory runs WP-CLI with the PHP version MultiPHP Manager has set for the closest document root, including wildcard sites. If the site has no version of its own, CSM uses the server's default PHP. If WP-CLI refuses to run or returns an invalid plugin list on the site's PHP, CSM checks the owner again before retrying with the default PHP. The account's shell startup files and `.htaccess` do not affect the choice.

#### When verification keeps failing

Core verification and plugin inventory report persistent failures separately from malware or integrity findings. The findings are `wp_core_unverified` and `wp_plugin_inventory_unverified`. CSM keeps the site's last known plugin list and its findings if WP-CLI fails, returns an invalid list or the inventory cannot be saved. This includes findings under an earlier name for the site.

If at least half the sites return valid lists, CSM retries the others at the next scheduled inventory. If fewer sites answer, discovery is incomplete or CSM cannot save the results, it retries at the next deep scan.

1. A failed attempt first appears in status.
2. Repeated failed attempts in distinct scan cycles raise a Warning. It names the installation, the last attempt and a bounded reason category.

A missing wp-cli or an unreachable checksum service stops every installation on the host at once. So when one reason covers more installations than the per-cause limit, a host scan collapses the warnings into a single finding. That finding names the reason, the total and a sample of the paths.

- The limit applies across accounts, for each kind of verification and cause.
- Account scans keep installation-specific warnings.
- The collapsed host finding is attributed to an account only when every affected installation is in that account. Sampled paths do not determine account attribution.
- Raw wp-cli output is never stored in this history.
- These warnings do not enter incidents or automatic remediation.
- The history survives restarts. A successful check clears its warning when that scan completes.

#### Checking verification coverage

`csm status`, `csm status --json` and `/api/v1/status` report the last observed coverage for core verification and plugin inventory. These counts describe previous attempts, not a fresh scan of every site. See [verification status](api.md#wordpress-verification-coverage).

Plugin coverage uses `thresholds.plugin_check_interval_min`. `disabled_checks` controls these scheduled checks. [WordPress verification attempts](#wordpress-verification-attempts) has the exact rules for what counts as an attempt.

### Vulnerable plugins

`vulnerable_plugins` reports installed plugins with a known flaw. It uses a built-in list (CISA-KEV and CVEs confirmed as exploited) and the [downloaded advisories](supply-chain-advisories.md). It is alert-only: it never disables a plugin.

From the downloaded advisories, only an active plugin with a critical one is reported here. The others are grouped into one `plugin_advisories` finding per site, which is not emailed. The severity rule below applies to the built-in list.

- It fires only from a fresh shared inventory, when a parseable version is inside the affected range. Patched, stale, and unparseable versions stay silent.
- Matched versions are High or Critical regardless of version gap. That includes inactive plugins, because their files remain reachable.
- `detection.vulnerable_plugin_scanning` turns the check on or off.
- `detection.vulnerable_plugin_allow` accepts one reviewed build, written as `slug@version` (case-insensitive).

#### Plugins without request filtering

For an active install, CSM marks the finding unprotected and raises it to Critical in either of these cases:

- The host engine is `Off` or `DetectionOnly`.
- The account or vhost scope is disabled.

In both cases no request filtering applies and no modsec audit record is written.

- When CSM ships a virtual patch for that CVE (`virtual_patch` in the feed), the alert says that patch cannot run. Otherwise it claims only the filtering gap.
- An inactive plugin is never marked unprotected and is not raised to Critical for this reason. Its files are why it is reported, but WordPress does not load the vulnerable code path, so a missing filter says nothing about reachability.
- An addon domain is linked only to its exact cPanel-associated subdomain. Unrelated parked, main, and addon sites that happen to share a document root do not inherit one another's disabled flags.
- Off cPanel, CSM does not read which sites have ModSecurity off. Findings are left as the detector graded them.

### TimThumb

`vulnerable_timthumb` reports bundled TimThumb (`timthumb.php` / `thumb.php`) image-resizer scripts. TimThumb is an abandoned library whose remote-code-execution bug (CVE-2011-4106) is a recurring WordPress entry point.

CSM confirms a file by TimThumb's own constants, not just its filename, so generic thumbnail helpers are never flagged.

| Copy | Result |
|------|--------|
| A version below the last patch (`2.8.14`), an unparseable version, or an enabled WebShot / external-fetch feature | High |
| A patched-but-deprecated copy | Warning, to remove |
| The final release with external fetching and WebShot switched off | Suppressed |

The final release is suppressed only when `ALLOW_EXTERNAL`, `ALLOW_ALL_EXTERNAL_SITES`, and `WEBSHOT_ENABLED` are defined as false in executable PHP and none is also defined as true.

The check is alert-only. CSM never auto-quarantines TimThumb, since deleting it would break the theme.

### WordPress database content

`db_content` scans WordPress databases for database injection, siteurl hijacking, rogue admins and spam. It also raises the named findings below.

| Finding | What it reports |
|---------|-----------------|
| `db_rogue_admin` | A WordPress administrator registered in the last 7 days or without a valid registration date, normally Critical. Also an administrator that was not there when CSM first scanned the site, whatever its date. High. See [Administrator baselines](#administrator-baselines). |
| `db_options_new_external_script` | An external script loader in an option, on an ordinary HTTPS host that carries no attacker marker. Warning. |
| `db_options_plugin_notice_injection` | Markup that executes inside a plugin status option that WordPress renders as a dashboard notice. Critical. |
| `db_post_injection` | Injected scripts in published posts and [Elementor page data](#elementor-page-data). A script that spells out only quotes, ampersands or line breaks with simple character codes does not trigger an obfuscation finding. |
| `db_post_volume_burst` | A sudden publishing flood measured against the site's own history. Alert-only. |
| `db_spam_taxonomy` | Spam categories, tags and other taxonomy terms left behind when spam posts are removed. |
| `db_stored_code_execution` | PHP-capable snippets stored in the database by WPCode. |
| `db_stored_cloak_logic` | Stored snippets that both defeat request caching and inspect the user agent for a search or SEO crawler. |
| `db_hidden_link_injection` | Outbound links wrapped in a container the page hides from readers. |
| `db_hostname_keyed_option` | An autoloaded option named by a 32-character hex digest whose value base64-decodes to one complete PHP-serialized array. |
| `db_doorway_sitemap_routes` | Rewrite rules that pair an exact `sitemap<N>.xml` route with `feed=xmlsitemap<N>` in the same rule. |
| `db_phantom_post_author` | Published posts attributed to a user that does not exist. |
| `db_siteurl_foreign_host` | A served site whose address names a domain absent from the account's panel domains. High. |
| `db_content_scan_incomplete` | What the scan could not fully inspect. |

#### Where CSM looks for WordPress installs

CSM looks for WordPress in each panel document root, the main site and addon directories in account homes. It checks the root itself and up to two directories below it. A mapped root starts its own search at any depth inside the account. Custom account roots use the same limits.

CSM also checks roots the panel has stopped serving. When the domain map is available, each finding states whether the panel serves the root. Unserved roots hold a live database that publishes again as soon as a domain is pointed at them. When the panel's domain map could not be read, CSM omits the statement entirely and does not guess.

The home search skips account metadata, backup, cache, staging and hidden directories. A panel document root inside one of these directories starts a separate search.

Root can link a home volume, including a numbered volume, or move an individual home or Plesk subscription to another disk. Two home names can point to the same account directory. CSM checks the entire route to the home before entering it. It does not follow a link when a user other than root can replace part of that route.

Panel and direct site aliases can point anywhere inside that home. This includes `www` pointing to `public_html` and a link under `public_html` to a WordPress site elsewhere in the home. The nested directory search does not follow further links. A cPanel link to external access logs does not prevent site rechecks.

WordPress and the other CMS scans share one directory search per scan and account scope. It reads up to 512 directories and 16,384 entries per document root. One account gets up to 2,048 directories and 65,536 entries across its roots. The list of homes on each volume has a separate limit of 65,536 entries. These limits leave room for other sites when a directory has many children. The search of the whole server also stops after one minute. It starts with a different account each time.

CSM still checks the sites it found if the search reaches a limit. Findings for sites it could not reach stay open. A direct check can clear a finding for one site inside a skipped folder without clearing findings for its neighbors. Findings about the whole account clear as usual. If a site exceeds a limit in several scans in a row, CSM reports it as repeatedly incomplete.

A read error or interruption leaves discovery incomplete. Earlier findings for the affected sites stay open, including findings recorded under a site alias.

After a read error, a recheck cannot clear any database finding of the account. If only a limit was reached, a recheck can still clear a finding when its recorded database host, name and table prefix unambiguously match a site it reached. Other findings stay open until a scan or recheck covers them.

Each CMS scan checks only its own installation files. An unreadable Drupal settings file, for example, leaves the Drupal site unchecked without delaying WordPress checks. If CSM cannot verify a direct site alias, it skips that alias and keeps its earlier findings.

The `db_objects`, `admin_overlap`, `credential_reuse`, `wp_core` and plugin checks find installs the same way, and so do their fixers and re-checks. A finding raised here can therefore always be located again by the code that resolves it.

`db_objects`, `admin_overlap` and `credential_reuse` read WordPress tables with the login from `wp-config.php`, on the MySQL server CSM administers. They ignore `DB_HOST`. A site whose login fails there counts as not read. Re-checks of `db_content` findings use the login and the host of the site.

When several WordPress installs match a finding, CSM checks each login. For older findings without a table prefix, the same limit on secondary blogs applies as during a scan.

Discovery and all queries share a 30-second limit. A timeout, a discovery error, a failed login or more rows than requested leaves the finding unchecked.

CSM opens a site's database socket as an unprivileged user. A login that works only because CSM runs as root is refused. In a directory that other users can write to, CSM accepts only a database server that runs as `mysql` or `root`.

CSM rejects incomplete MySQL replies and results with more than 4096 columns. A row can span several packets within the 256 MiB query budget.

#### Multisite

The scan is multisite-aware. When `wp-config.php` declares `define('MULTISITE', true)`, CSM scans up to 100 active secondary blogs alongside the unprefixed main-site tables. The blog tables are `wp_<N>_options` / `wp_<N>_posts`, for blog IDs from `wp_blogs`.

For each blog, CSM scans its PHP-capable WPCode snippets and taxonomy, and checks its posts against the network-wide users table. CSM also checks the super admins of the network, even those with no role on the main site, and [new administrators of the secondary blogs](#administrators-of-secondary-blogs). Larger networks emit `db_content_scan_incomplete` and retain prior findings.

#### Administrators of secondary blogs

CSM reports a new administrator of a secondary blog as `db_rogue_admin`, once per user, when the network is closed to public sign-up. It is closed when the network setting `registration` is `none`. On an open network everyone who starts a blog is its administrator, so CSM does not report them.

- The first scan of a closed network records the existing administrators and reports none.
- Scans and re-checks match the exact `administrator` role for a secondary blog. A custom role such as `shop_administrator` or a blog number outside the unsigned 64-bit range does not count.
- A new administrator with an invalid or missing registration date is Critical. A registration in the last 7 days is also Critical unless it falls within the site's installation grace period. Other new administrators are High.
- An administrator of the main site or the network is not reported again for a blog.
- Changing the database host in `wp-config.php` does not start a new baseline here. Networks of one account with the same database name and prefix on different servers therefore share it. A re-check must cover all these networks before it can clear a finding.
- When a closed network opens, the next scan still reports the administrators added since the last one. It also raises a Warning. Re-check resolves the Warning only when all matching networks confirm that sign-up is closed.
- When sign-up closes again or the operator takes a new baseline, CSM records the current administrators. Anyone absent from that list is new if they return, even if they previously managed the main site or the network.
- A missing or unknown setting counts as open and leaves the scan incomplete. If the setting cannot be read at all, the scan is incomplete and the recorded administrators stay as they are.
- One scan reads up to 1000 of these administrators. More than that leave the scan incomplete.

#### External scripts in options

An external script loader on an ordinary HTTPS host that carries no attacker marker is reported once, as a Warning `db_options_new_external_script`. CSM reports it the first time that host appears in an option after the site's first scan. If a scan is interrupted before it delivers its findings, the next scan reports its new hosts.

CSM reads every option and published post that contains a script, in ID order. One site gets 30 seconds per scan for this. If rows remain unread after that, or one blog reaches 100 script findings in its options, the scan is reported as incomplete with the reason `incomplete_content`. The limit also applies when one option names many new hosts. CSM can report the remaining hosts on the next scan. After an upgrade, hosts in rows that earlier versions did not read are recorded without a warning.

WordPress can escape slashes, quotes, tabs and line breaks in JSON. CSM reads both the stored and decoded forms in options and posts, including page-builder content. It checks each tag separately. A bare double quote in a tag keeps backslash sequences such as `\t` literal. In a quoted address, CSM ignores actual tabs and line breaks as a browser does.

An escaped slash at the start of an address normally indicates a local path when every other slash is escaped too. CSM also checks it as an external address when an IP address or a name below a public suffix follows it. This includes subdomains of shared hosting services. CSM recognizes encoded host names and short or hexadecimal IPv4 addresses. A single decimal number behind one escaped slash, such as a year, stays a folder name.

CSM checks script sources in each stored fragment, including lazy loaders and the `href` or `xlink:href` of an SVG script. It reads quoted attributes and HTML character references. Cleanup removes complete, empty script elements with suspicious sources. It leaves markup with escaped quotes or slashes for manual review and keeps the finding.

On a site with an existing inventory, CSM records ordinary hosts it could not read before without a warning. It still reports a new host in plain markup and any host with an attacker marker. If the main script query fails, CSM leaves the inventory unfinished.

If the SVG lookup fails or stops before the last page, CSM reports the check as incomplete. A regular scan can still report new hosts on the first page. CSM waits for both lookups to finish before treating later pages as inventoried. If the SVG lookup fails, `csm baseline` keeps the previous inventory.

#### Elementor page data

Elementor leaves scripts out of the plain text it copies into the post. CSM checks the JSON in `_elementor_data` for published posts and pages on each blog. It skips revisions and drafts.

- CSM checks each JSON string value separately. It reports scripts from unknown hosts and the same code patterns it checks in post content. It recognizes the blog's own addresses, with or without `www`, and known script services. An inline script alone does not trigger a finding, and neither does one that only prints the date or plain text.
- A script from an unknown host is a Warning, because booking, review and form widgets load this way. It is High when the host is an IP address, uses an abused domain ending or is a known drop site.
- The finding lists up to five post IDs. If a script host raises the severity to High, the sample includes a post with that host. Re-check reads the page data again, including posts outside that sample. CSM leaves the layout and post intact for manual review.
- This scan shares the site's time for script checks. If time runs out, a layout exceeds 4 MiB or CSM cannot read its JSON, the scan stays incomplete and earlier findings remain open.

#### Plugin notice options

WordPress renders some plugin status options as dashboard notices. CSM reads two of them by name: LiteSpeed Cache's CDN setup summary and its stored message list. When one carries markup that executes, CSM reports it Critical as `db_options_plugin_notice_injection`.

Those rows hold plugin state and never site content. So neither host reputation nor the first-seen baseline applies, and a payload stored before the site's first scan is still reported.

- CSM reads the named notice rows without a script-only SQL filter.
- It inspects complete values up to 64 KiB. Oversized or malformed query rows mark the scan incomplete and retain prior findings.
- Notice findings are alert-only. This check does not rewrite stored JSON and serialized data.
- If another finding triggers option cleanup, cleanup refuses to write while any executable notice markup remains, even when its host has no reputation marker.

#### Spam posts

`db_spam_injection` reports published posts that hide a spam keyword from readers or link it to another site. CSM reads every published post that mentions one of the keywords, however many there are.

- Each site has about 30 seconds for this search in one scan. The blogs of a multisite network share that time, and each blog reads at least one page of posts.
- When the time runs out, CSM reports `posts_remaining` and the next scan continues where this one stopped. Until all posts are read, earlier findings stay open and a finding gives the number of posts seen in that scan as "at least".
- Changes to posts already read are seen in the next search. Finished blogs wait while other blogs make progress. A failed or stalled search lets finished blogs start over.
- A new database login starts from the first post. A blog also starts over after a failed query or when it returns to an active network after missing a scan.
- If the posts are too large to read together, CSM reads fewer at a time.
- If a post is unreadable, too large or takes too long to search, CSM reads the posts after it but keeps earlier findings open. A re-check also leaves the finding open.
- A re-check starts from the first post too. If it runs out of time before it finds spam, the finding stays open. An account scan can clear it.

#### Publishing floods, spam terms and phantom authors

`db_post_volume_burst` fires when the oldest published post is at least 400 days old. The site must have published at least 50 posts in the past year and at least five times as many as in its entire earlier history. A genuine content migration looks the same, so the finding is alert-only.

For `db_spam_taxonomy`, a term named after a URL is High. Spam vocabulary alone is Warning.

`db_phantom_post_author` is Critical at 100 posts or more and Warning below. Small orphan groups can result from direct SQL user deletion. Large groups can identify doorway content whose invented author IDs are hidden from dashboard queries.

#### Stored code snippets

Stored code is invisible to filesystem scanning, so CSM reads the snippets that WPCode keeps in the database.

| Finding | Severity |
|---------|----------|
| `db_stored_code_execution` | Critical when the snippet is published and therefore running. Lower when it is a draft or trashed. |
| `db_stored_cloak_logic` | High when published and Warning otherwise. |

For `db_stored_cloak_logic`, a snippet defeats request caching with any of these: true `DONOTCACHEPAGE`, false `WP_CACHE`, WordPress no-cache headers, or LiteSpeed's no-cache response header. CSM recognizes direct, concatenated, and ROT13 crawler names.

A snippet that already matched a malware signature carries the cloak as a bounded note. It does not raise a second finding.

#### Hidden links

`db_hidden_link_injection` depends on how the container is hidden.

| How the container is hidden | Result |
|-----------------------------|--------|
| Off-canvas: a large negative `left`/`top`/`text-indent` | High on its own. |
| `display:none`, `visibility:hidden` or fully transparent opacity | Reported only with corroboration: a second linked domain in the same container, or spam vocabulary. Themes legitimately hide panels that link out. |

- Links back to the site's own registrable domain are ignored. Both the WordPress home and site addresses count as local.
- Corroboration counts registrable domains within one hidden container, not hostnames across a whole row. Multiple subdomains of one linked domain count as one target.
- The scan is skipped when `siteurl`/`home` cannot be read, since every absolute link would then look external.
- Markup is tokenized, not parsed into a tree. Nesting the injection past a tree parser's open-element limit does not hide it.
- CSM reads large posts and options one at a time, with a separate limit for each table. Each row counts once.
- If a full read fails or disagrees with the initial samples, CSM checks the available samples and marks the scan incomplete. If parsing stops early, CSM also checks the end of the value.

#### Hostname-keyed options and doorway sitemap routes

For `db_hostname_keyed_option`, kits key the digest to the site's own hostname so one payload serves many sites. Both halves are required, the digest name and the base64 value, because plugins do write hashed cache keys and base64 alone is ordinary.

For `db_doorway_sitemap_routes`, the matching number is what distinguishes a doorway cluster from paginated sitemaps. Sitemap plugins add numbered rewrite rules too.

Option reads are size-limited. A read that leaves out any stored bytes marks the scan incomplete, and that row does not produce a finding.

#### Site address checks

WordPress builds every asset URL from the site address. CSM reports a site address when its shape cannot be one: a missing host, an invalid port, a backslash, a query string, a fragment, a script for a path, or a non-web scheme.

Invalid-address findings are alert-only. Only explicit code injection enters database auto-response.

Serving a site under a domain hosted elsewhere is ordinary and is not reported on its own. `db_siteurl_foreign_host` (High) is reported once per site when both of these hold:

- The panel serves the root.
- The site address names a domain absent from that account's panel domains.

Ownership follows the panel's most-specific exact or wildcard domain mapping. A delegated subdomain therefore belongs to its own account, not to the account holding its parent.

A migrated copy on an unserved root stays silent. CSM also skips the ownership check when the panel map is missing, malformed or lists conflicting owners. A value already reported by the address shape check gets no second finding.

CSM accepts underscores and unusual hyphens. It compares international names with their Punycode equivalents. Only a literal `*.` prefix in the panel map delegates a wildcard.

If the panel gives the account and document root but CSM cannot decode a domain, CSM still scans the site. Host and account scans give one such name in a warning. CSM skips the ownership check only for that account's served sites. Their earlier foreign-address findings stay open, while completed checks can clear other findings. The account's readable domains still limit what other accounts can claim.

When a served site and a dormant copy share a database, CSM checks ownership for the served site even if it finds the copy first.

#### How WordPress findings are told apart

WordPress content findings use the account, database server, database name, and table prefix to stay separate. Secondary blog administrator findings and sign-up warnings omit the server. Changes to the panel's document-root map do not create duplicate findings.

| Change | Result |
|--------|--------|
| A suspicious snippet that was inactive is published | A fresh alert, even when the earlier condition was baselined or dismissed. |
| An orphaned-post group grows into a Critical content farm | A fresh alert, even when the earlier condition was baselined or dismissed. |
| An ordinary count change within the same orphaned-post severity tier | The existing identity is kept. |

Hidden-link findings are tracked per account, database host, database, and table prefix.

- More affected rows or a different row order do not raise another alert for the same destinations and concealment strength.
- Off-screen concealment raises a new High even after an earlier Warning was baselined or dismissed.
- Changes to destinations outside the displayed sample also produce a new finding.
- After an upgrade from a version that identified hidden-link findings differently, existing hidden-link findings can appear once more. Previous dismissals do not transfer to them.

#### What the scan could not inspect

The WordPress database scan reports what it could not fully inspect as `db_content_scan_incomplete`. The finding counts affected installs against the number discovered. It names one bounded example config path per reason:

- `unreadable_config`
- `undecidable_config`
- `missing_credentials`
- `unresolved_table_prefix`
- `query_failed`
- `posts_remaining`: the search for spam posts needs more time than one scan has. The next scan continues from there.
- `incomplete_content`
- `incomplete_domains` means CSM could not read every panel domain for the account serving the site. The warning gives one such domain. Correct or remove it in the panel.

[WordPress database scan coverage](#wordpress-database-scan-coverage) has the counting rules and explains which findings an incomplete scan keeps.

#### How the configuration is read

CSM reads the login and the table prefix from the PHP configuration file without running it. It follows the same rules as PHP: the first definition of a constant counts, the last value of a variable counts, and comments and code that never runs do not. The other CMS scans, the database cleanup commands and the forensic snapshot use the same reader.

- A site in an account home can use a linked home or a link to another folder within that home. CSM skips the site if its PHP configuration folder points outside the home.
- Files that the configuration includes by a fixed path are followed up to four levels deep. They must lie in the account's own folder, not behind a link, and belong to its owner or to root. PHP must be able to read them whichever user it runs as. An access control list can make that uncertain even when the file looks readable.
- CSM rechecks the configuration, included files and missing names before using the settings. A change to one of them, or to the owner or permissions of a folder on the way, stops the scan for that site. Other files that come and go in those folders do not matter. If the configuration changes PHP error logging, later file checks may depend on warnings that PHP writes.
- An administrator can own the WordPress folder, configuration or core files. If `wp-settings.php` sits beside the configuration, PHP must be able to read it. CSM skips the site if the configuration folder changes or a link to it switches targets during the read.
- WordPress can load its configuration from the folder above the install. When CSM cannot identify the WordPress folder, it recognizes the usual `ABSPATH` load but cannot assume that another file named `wp-settings.php` starts WordPress.
- A setting can depend on the PHP version, the environment, the request or a function CSM cannot follow. WordPress scans report unresolved settings as `undecidable_config` and keep earlier findings open.
- WordPress cleanup stops if it cannot read the selected configuration or determine a usable database name and table prefix. It never switches to another site after a read failure. Object removal refuses a database that no readable configuration of the account names.
- Joomla, OpenCart and PrestaShop can use an empty prefix for plain table names. WordPress scans skip an explicitly empty prefix. Nonempty prefixes must contain only ASCII letters, digits and underscores.
- Magento scans use the older XML configuration only when the Magento 2 configuration is absent.
- Settings from outside the configuration file are not seen, such as a file loaded by `auto_prepend_file` or a `db.php` drop-in that connects elsewhere.

To have such an install scanned, put the database name, user, password, host and table prefix in the configuration file as plain values.

### Other CMS database scans

The Joomla, Drupal, Magento, OpenCart and PrestaShop scans work the same way. Each finds installs by a marker file, reads the database login from the CMS configuration, and scans settings, content and administrator rows.

These rules apply to all five:

- Every query is capped at 200 rows and runs under the scan deadline.
- Each scan uses the [same directory limits as WordPress](#where-csm-looks-for-wordpress-installs) for panel roots, main sites and addon directories.
- Administrator rows are baselined on the first pass. See [Administrator baselines](#administrator-baselines).

#### How installs are found

Joomla, Drupal, Magento, OpenCart and PrestaShop each search up to two directories below the document root. A marker's own subdirectories do not count toward that depth. Each scan applies `thresholds.account_scan_max_files` to its candidates, newest first. Magento applies the limit separately to each version and prefers Magento 2 at a shared site.

A direct alias can lead to a site beyond the search depth. If CSM later cannot read or resolve that alias, earlier findings for the site stay open. A clean scan of another site in the same account still clears that site's findings.

CSM tracks up to 100 distinct direct aliases per site, including unread aliases from earlier scans. CSM still scans sites with more aliases. Their findings stay open if any site in that account goes unread. Other accounts can still clear their findings. A complete scan with at most 100 aliases restores individual tracking.

| CMS | Install marker | Credentials |
|-----|----------------|-------------|
| Joomla | `configuration.php` containing `class JConfig` | The public properties of the `JConfig` class. |
| Drupal 8+ | `sites/default/settings.php` plus the `core/lib/Drupal.php` marker | The `default` connection in `$databases`. Connections with a table prefix or a list of servers are reported as incomplete. |
| Magento 1.x and 2.x | `app/etc/env.php` (M2, preferred within each site) or `app/etc/local.xml` (M1) | Parsed via `encoding/xml` for M1 (CDATA-aware) or from the array the file returns for M2. |
| OpenCart | The `config.php` + `admin/config.php` pair, both containing `define('DB_DRIVER'` | The `DB_DRIVER` / `DB_HOSTNAME` / `DB_USERNAME` / `DB_PASSWORD` / `DB_DATABASE` / `DB_PORT` / `DB_PREFIX` constants. |
| PrestaShop | `config/defines.inc.php` containing `_PS_ROOT_DIR_` | See [PrestaShop](#prestashop). |

CSM reaches each database the way the site's own PHP does. A site configured with `localhost` is read through the MySQL socket, even when the setting also names a port. OpenCart and Drupal are the exception: a port inside the host name selects TCP, except with OpenCart's old `mysql` driver. A Drupal `unix_socket` setting replaces the host.

#### What is scanned

| CMS | Tables |
|-----|--------|
| Joomla | `<prefix>extensions` params, `<prefix>content` article bodies, and `<prefix>users` joined with `<prefix>user_usergroup_map` for Super User detection (group_id=8). |
| Drupal | `config`, `node_revision__body`, and `users_field_data` joined with `user__roles` (administrator role). |
| Magento | `core_config_data`, `catalog_product_entity_text`, `cms_block`, `cms_page`, and `admin_user` (with the configured `db.prefix`). |
| OpenCart | `<prefix>setting` (`config_url` / `config_ssl` are canonical hijack targets), `<prefix>product_description`, `<prefix>information_description`, and `<prefix>user` (admin/staff). |
| PrestaShop | See [PrestaShop](#prestashop). |

OpenCart stores settings and descriptions HTML-encoded and decodes them when it prints a page. CSM checks both the stored and the decoded text.

#### Findings

| CMS | Findings |
|-----|----------|
| Joomla | `joomla_extensions_injection`, `joomla_content_injection`, `joomla_admin_injection` |
| Drupal | `drupal_settings_injection`, `drupal_content_injection`, `drupal_admin_injection` |
| Magento | `magento_settings_injection`, `magento_content_injection`, `magento_admin_injection` |
| OpenCart | `opencart_settings_injection`, `opencart_content_injection`, `opencart_admin_injection` |
| PrestaShop | `prestashop_settings_injection`, `prestashop_content_injection`, `prestashop_admin_injection` |

#### Administrator baselines

On the first pass CSM records the administrators that exist. Only an administrator that appears later is reported, once, as High. Later additions produce one High finding per new administrator. Finding details identify the affected database and prefix.

CSM keeps a separate administrator list for each combination of hosting account, CMS, database server, database name and table prefix. This applies to WordPress, Joomla, Drupal, Magento, OpenCart and PrestaShop. Secondary blogs of a WordPress network share a list across database hosts.

Changing the case of a DNS name, spelling an IP address differently or writing out the default TCP port keeps the same list. Local socket names follow the database client's selection. Extra slashes and single-dot components in socket paths do not change the list. CSM keeps different DNS names, TCP ports and socket paths separate. A TCP connection to the local machine can reach a different server from the local socket.

On upgrade CSM uses the list for the configured spelling first. If that list is missing, it checks common alternatives. For sites that older versions could not assign to an account, CSM can use the earlier list as a starting point. Each account records later changes separately. When older lists disagree, CSM keeps the chosen list across spelling changes and restarts. An explicit baseline replaces it.

If you also plan to change the database address, let the first complete scan finish with the old spelling. Earlier records do not contain the original address, so a change from an unusual spelling during the upgrade can start a new list.

- Two sites under one account keep separate baselines when they use different databases or prefixes.
- Paths that share the same database and prefix share the same administrator set. A second path does not repeat a new administrator finding at the same severity.
- Upgrading from account-wide baselines starts a fresh baseline for each installation on its first complete administrator query.
- Administrator baselines and recorded IDs change only after a complete result. A successful empty administrator result also establishes a baseline.
- New IDs in a partial result can still be reported against an existing baseline.
- Joomla, Drupal, Magento, OpenCart and PrestaShop scans read administrators before settings and content. WordPress checks recent accounts and disposable email addresses before comparing the full administrator list.
- If a scan is interrupted before it delivers its findings, the next scan reports its new administrators.
- On a WordPress network, the main site, the super admins and the [secondary blogs](#administrators-of-secondary-blogs) have separate baselines.
- On WordPress, an administrator that the 7-day check already reports as High or Critical gets no second finding.

#### Accounts and copies that are skipped

The Joomla, Drupal, Magento, OpenCart, and PrestaShop scans skip suspended accounts. A suspended account's database user is locked, so scanning it would only leave the check incomplete.

- The skip happens before CSM reads the configuration or applies the account scan file limit.
- Both Magento configuration layouts use this filter.
- Only installs with a resolved owner and a cPanel suspension marker are excluded. Unowned paths remain eligible.
- Active accounts still scan when others are suspended.

PrestaShop also skips staging, backup and cache copies: folders named `staging`, `backup`, `backups`, `cache` and `.trash`, matched without regard to case.

#### PrestaShop

Where the credentials come from depends on the version. No other configuration value is read.

| PrestaShop version | Credentials |
|--------------------|-------------|
| 1.7.4 and later, 8 and 9 | The six `database_*` entries of `app/config/parameters.php`. |
| 1.6 | The `config/settings.inc.php` defines, used when neither `parameters.php` nor `parameters.yml` exists. |
| 1.7.0 to 1.7.3 | These shops keep their live settings in `parameters.yml`. The scan stays incomplete. |

The scan covers every language and shop, and raises one finding per setting, page, product or category. It reads:

- `<prefix>configuration` and `<prefix>configuration_lang` values
- `<prefix>cms_lang` content
- `<prefix>product_lang` descriptions and short descriptions
- `<prefix>category_lang` descriptions

Setting values are never shown, because the mail password is stored among them.

Back-office employees are baselined on the first pass.

| Change after the baseline | Finding |
|---------------------------|---------|
| An employee appears | Reported once as High. |
| A new employee has the SuperAdmin profile, or an existing employee is moved to it | Reported once as Critical, instead of the High finding. |

An employee demoted and later promoted again is reported again.

When the employee query returns more rows than the limit, coverage stays incomplete and the recorded employee baseline and SuperAdmin set are left unchanged. Settings and content queries still run within their own row limits and the scan deadline.

#### Re-checking a CMS finding

A CMS re-check covers the same main, addon and nested sites as the scan. Both use the panel's account for a mapped site on a numbered home volume even before the account registry lists it. Each install uses its own database login and endpoint, including custom ports and sockets.

| Finding | Where it is re-checked |
|---------|------------------------|
| Administrator findings and every PrestaShop finding | CSM checks each login that matches the recorded database host, database name and table prefix. |
| Joomla, Drupal, Magento, and OpenCart settings and content findings | They do not record an install, so the re-check looks at every install of that CMS on the account. |

| Finding | When it resolves |
|---------|------------------|
| Joomla, Drupal, Magento, and OpenCart settings and content | Only when the row is clean or absent in every install of that CMS on the account. |
| PrestaShop settings and content | Only when every language, shop and scanned column is clean or absent. |
| New employee | Only when the employee is deleted. |
| SuperAdmin | When the employee is deleted, and also after demotion. |

A finding stays unchecked in these cases:

- An install is unreadable, or the recorded database is one that no install uses.
- The configuration cannot be read, a login fails or a query fails.
- The re-check exceeds 30 seconds, including discovery and all queries.
- Listing the home directory or discovering installs fails.
- The home folder holds a symlink loop, or a permission or I/O error occurs.

CSM ignores links in the home folder that point nowhere or to regular files. It checks linked folders once when they use the same login and tables.

Re-checks inspect every relevant database even after finding an injection, so a later query failure still leaves the finding unchecked.

[CMS database scan limits](#cms-database-scan-limits) covers configuration reads, row limits and query errors.

### Database objects

`db_objects` reports MySQL persistence mechanisms: triggers, events, stored procedures and stored functions.

| Case | Severity |
|------|----------|
| The body matches known-malware patterns (`sys_`+`exec`, `INTO OUTFILE`, `LOAD_FILE`, etc.) | Critical |
| The body gives a WordPress user the administrator role, or names the role and either writes user metadata with a value CSM cannot tell apart from it or runs a prepared statement that is not plainly a read. A number that runs into a word, such as `0.5SET`, also counts, because servers read it differently. Code that only checks for the role does not count. | Critical |
| An object exists at all (vanilla CMSes ship none) | Warning |

- `detection.db_object_scanning` turns the check on or off.
- `detection.db_object_allowlist` suppresses Warnings. When the owner is not confirmed, an entry for the same database, kind and name applies whatever account it names.
- `csm db-clean --drop-object` drops an object manually.

CSM lists the objects as MySQL administrator. An account writes the database name in its own configuration, so CSM first confirms that the database belongs to the account. One of these is enough:

- The cPanel MySQL inventory names the account as owner and lists the database on the local server. Incomplete database user records or users on another server rule out this proof. The account need not have PostgreSQL databases.
- The site's login works on the server that supplied the object and may manage objects of that kind in the database.

Without this proof CSM still reports the object and its severity. The finding names the database, the kind and the object. It omits the account, site path and code. CSM URL-encodes unusual identifiers. Automatic cleanup skips it. If another site in the same scan proves that it owns the database, only the finding for that site remains.

A re-check of an account finding leaves it unchecked if the object still matches and CSM cannot confirm ownership. A fresh database scan replaces earlier object findings even if CSM cannot read the site's users.

When a trigger waits for a secret token in a display name, CSM searches the site's users for that token with the site's own login. CSM repeats the ownership check before each token re-check. If CSM cannot confirm ownership or read the users, the site counts as unread and existing token user findings stay open.

## CMS Scanner Support Policy

New CMS scanner work targets upstream-supported major versions. EOL versions are best-effort when the existing scanner covers them through the same low-risk layout or schema. Adding a new EOL-only scanner needs operator fleet data and an explicit security reason.

Current scanner scope:

- WordPress single-site and multisite.
- Joomla installs using the common `configuration.php` / `JConfig` layout and standard content/user tables used by supported Joomla releases.
- Drupal 8 and newer. Drupal 7 is not a planned support target.
- Magento 1 and 2.
- OpenCart installs using the standard storefront and admin config pair.
- PrestaShop 8 and 9; 1.7 and 1.6 best-effort through the same schema.

Database object scanning (`db_objects`) discovers WordPress installs only.

The supported kinds are declared once in `internal/cms`. Tests check three things against that table:

- The database scanners and the PHP taint analyzer's knowledge of each CMS's bootstrap path constants are tested against it.
- Every typed CMS kind constant, including local declarations and aliases, must have exactly one descriptor. Membership drift fails the tests.
- The clean-corpus manifest is validated against it: every supported CMS is either pinned as a source or listed as pending with a reason.

Support does not by itself mean a CMS has clean-corpus false-positive evidence (see [the clean corpus](clean-corpus.md)).

## Phishing & Malware

| Check | Description |
|-------|-------------|
| `phishing` | 8-layer phishing detection (kit directories, credential harvesting). See [Phishing scans](#phishing-scans). |
| `email_content` | Outbound email body scanning for credentials and suspicious URLs. See [Outbound email content](#outbound-email-content). |

### Phishing scans

Suspected kit directories are reported for review. `auto_response.quarantine_files` applies only to eligible page findings.

The `phishing` entry in `disabled_checks` controls the check, kit archive scanning included.

When checking for a page that fills the screen with an external frame, CSM ignores examples in comments, scripts and templates. It checks the frame's dimensions, inline style and stylesheet rules, including rules inside `@media` and similar blocks. A fixed element around the frame counts too. A selector that CSM cannot resolve counts as a match.

#### Kit archives

CSM judges a kit archive from its file list. An isolated worker reads the list without decompression.

- If an archive's file list cannot be read or is malformed, earlier findings for that archive stay listed.
- If the ZIP worker is unavailable, the same holds for every kit archive. ZIP parsing never falls back into the daemon.

An archive that causes two worker failures within 24 hours is skipped on later scans. CSM raises a `phishing_kit_archive_unscannable` warning that names its path and SHA-256. That skip alone does not count as an unread archive.

- The failure record expires 24 hours after its last failure. It is held in memory, and a daemon restart clears it.
- Changed content is eligible for scanning. A file rewritten while the worker runs cannot acquire a failure for its replacement contents.
- Malformed listings, canceled scans, and a worker that CSM refuses to start after repeated failures leave the archive unread without adding failures against it.
- While a failure record exists, scans hash each candidate archive before requesting its list. Once all failure records expire, the hashing stops.

#### Brand evidence in titles

Only a complete HTML closing tag ends the title. Spaces and attributes are allowed in the closing tag.

Phishing title analysis ignores a brand that appears only inside an email address, even when the page also carries a login form. A blog author archive named after its author is one example.

Elsewhere in the title, password capture or a login title lets a brand glued to other words still count. Malformed address-like text does not hide brand evidence.

Directory brand evidence uses the same title rules as page analysis and checks visible body content. A brand that appears only inside an email address in the title, or only in hidden markup, does not establish impersonation.

#### Sign in with Google

A "Continue with Google" button can load Google's sign-in library or open its OAuth page. Those URLs alone do not count as Google impersonation. Both scheduled and realtime scans still check the page title, other brand references and links to other Google Accounts pages.

#### Which paths are read

- Phishing directory analysis honors `suppressions.ignore_paths` for the pages it reads, just as page analysis does. Explicit audits can bypass those exclusions.
- The phishing and group-writable PHP scans include dependency and source-control folders within their depth budgets.
- Neither scan recurses through directory symlinks.
- Phishing content reads also refuse file symlinks and special files, and a special file such as a FIFO cannot make the scan hang. This holds when a regular file is replaced during a scan.
- The PHP permissions check uses regular-file permissions, so a symlink's write bits do not produce a finding.

### Outbound email content

`email_content` scans only mail submitted on this server. Unauthenticated mail arriving from other servers is not scanned.

- Scanning covers any authenticated SMTP client, including logins Exim records without a mailbox, and local processes.
- Messages are found in both flat and split Exim spool layouts.
- A sender name counts as brand impersonation only when it names the brand. An ordinary word that contains the same letters does not count.
- Oversized headers are checked from a bounded prefix, even if the entire value is on one line. Long padding lines do not discard readable evidence or stop body checks.
- Quarantine and re-check act only on the message ID the finding names. The envelope sender is shown in the finding details and mailbox field.

## Files Planted Alongside Malware

A webshell kit is usually dropped in one session: a loader no rule matches, an encrypted payload, a binary dropper, an access file. Removing only the member a scanner recognized leaves the rest in place. When CSM proves one file malicious, it looks at the other files in that file's directory and reports the ones planted with it. This page calls that a sweep.

Files are matched by change time, not modification time. Kits backdate modification times, but the kernel sets the change time on every write and an account cannot forge it.

### What triggers a sweep

| Event | Sweep |
|-------|-------|
| A Critical finding from a content scanner, a YARA or signature rule, or a known webshell or backdoor name | Yes. The source can be the realtime monitor or a scheduled scan, including the startup scan. |
| A successful quarantine or cleaning through the daemon, including manual dashboard actions and access-file cleanup | Yes. The metadata comes from before the move or rewrite. |
| A refused action | No. |

An account scan sweeps for the detections in its own results and includes the outcome in its report.

### Which files a sweep considers

- A sweep covers the detected file's own directory, not its subdirectories.
- It never follows or reads symlinks and special files.
- Content is read through the directory the sweep opened and from the file version it selected. A file or directory swapped in during the sweep is not read in its place.
- Only files owned by the detected file's owner count, because an account can only create files it owns.
- The window runs from ten minutes before to ten minutes after the detected file's change time. Only files changed inside it are considered.

A file caught as it is written may be the first of its kit to land. Its sweep waits until the window has closed.

### How the files are scanned

A first pass reads metadata only. Then two groups get a full content scan, regardless of scan caches: the files in the window, and the directory's `.htaccess` whatever its age. The content scan uses YARA, the PHP content heuristics, PHP taint analysis and the `.htaccess` audit.

- A match is an ordinary finding and follows the normal response policy.
- PHP taint analysis uses its own size limit even when the file is too large for YARA. An explicit account scan limit still applies to every check.
- Failed PHP analysis is reported as incomplete, not as a clean result.
- A huge directory costs one metadata read per entry. Only files written in the window and `.htaccess` are opened.

### What the finding lists

Files in the window that nothing matched are listed in one High `malware_companion_files` finding. A file is listed when it is PHP, an executable, an archive, a file without an extension, or `.htaccess`. Each entry shows size, change time and modification time.

A modification time more than a day older than the change time is marked as possible backdating. Unpacking an archive also keeps old modification times, so treat the mark as a hint.

CSM never quarantines these files on its own. Review each one first.

### When a sweep fails or cannot help

| Case | Result |
|------|--------|
| The sweep times out | A `check_timeout` warning. |
| A directory or content scan fails | `malware_companion_scan_incomplete`. |
| A bulk ownership or permission change, or an account restore, touched the directory | Every touched file gets a new change time. A detection there lists every file of a reported kind from the same operation. |
| The daemon restarts while a sweep waits for its window | Waiting sweeps are held in memory, and a restart drops them. |
| A standalone CLI cleanup command did the action | The daemon worker does not run. Use an account scan to inspect companions when the action runs outside the daemon. |

[Companion sweep limits](#companion-sweep-limits) lists how often a directory is swept and how sweeps share scan capacity.

## System Integrity

| Check | Description |
|-------|-------------|
| `rpm_integrity` | Changed programs and libraries, and added setuid or setgid bits, in system packages. See [System packages](#system-packages). |
| `os_security_updates` | Installed system packages with a pending security update. See [Security updates of system packages](#security-updates-of-system-packages). |
| `os_security_updates_unknown` | CSM cannot tell whether all security updates are installed. Shown on the Findings page, not sent by email or webhook. |
| `kernel_reboot_pending` | A newer installed kernel waits for a reboot. See [Kernels waiting for a reboot](#kernels-waiting-for-a-reboot). |
| `open_basedir` | Accounts without PHP isolation: CageFS is off and no active `open_basedir` keeps PHP out of `/`. A value that applies only to some files or paths does not count. |
| `php_config_changes` | Security-weakening `.user.ini` and `php.ini` files under account web roots: `allow_url_include` on, `disable_functions` emptied, or `open_basedir` lifted with an empty value, `/` or a word such as `none` |
| `java_runtime_exposure` | Running Java runtimes exposed to a known JVM vulnerability. See [Java runtimes](#java-runtimes). |
| `hardening_audit` | Hardening checks that passed before and fail now, reported as `hardening_regression`. See [Daily hardening audit](#daily-hardening-audit). |
| `site_dropped` | Sites that CSM found in the web server configuration before and no longer finds. Only on hosts without a panel. See [Sites no longer found](#sites-no-longer-found). |

### System packages

`rpm_integrity` verifies the installed packages that handle login, privilege changes, init, cron, the shell and crypto, plus the C library and core utilities. Packages that are not installed are skipped. It reports:

- A program or shared library that no longer matches its package, or that a link has replaced.
- A setuid or setgid bit on a packaged file that the package does not ship. A bit added with `dpkg-statoverride` is reported too. CSM can [remove added bits](auto-response.md#added-setuid-and-setgid-bits).

RPM records the permissions each package ships. dpkg does not, so CSM looks up the bits Debian and Ubuntu ship for each program by its full path. It recognizes both the original and the merged `/usr` paths, such as `/bin/wall` and `/usr/bin/wall`.

On dpkg hosts outside the [verified releases](auto-response.md#added-setuid-and-setgid-bits), including derivatives, CSM accepts a bit if any verified release ships it for that program. It reports other bits and leaves permissions unchanged.

If CSM cannot identify the package system, read the package inventory or checksums, or inspect a changed file, it keeps earlier findings and can still report new ones. Missing documentation alone does not make the scan incomplete.

A re-check can resolve a finding only if the package still lists the flagged file. On Debian and Ubuntu, a changed program or library also needs a recorded checksum. Changing its executable mode or removing the file does not by itself resolve a reported change. Removing an added setuid or setgid bit resolves that finding.

### Daily hardening audit

`hardening_audit` runs the same audit as the web UI's Server Hardening page once a day and stores the report the page shows. The first run records which checks pass. After that:

- A check that passed and now fails or warns raises one `hardening_regression` finding with the value before and the value now. A failed check is High, a warning is Warning.
- The finding clears when the check passes again.
- A check that already failed on the first run raises nothing until it has passed once.
- A check that could not run leaves its history and any earlier finding unchanged. The page labels it "Not checked" and offers no automatic fix. Only verified passes count toward the score.

When a check disappears for more than 7 days, for example after you remove a PHP version, CSM clears its finding. If it returns, it must pass again before it can raise a new finding. The retry limit still applies.

CSM can [apply a lost fix again](auto-response.md#lost-hardening-fixes) when an operator had applied it through CSM. To turn the daily audit off, add `hardening_audit` to `disabled_checks`.

### Security updates of system packages

`os_security_updates` lists the installed packages that have a security update waiting, with the version to install. On hosts with DNF or APT, deep scans check again after 6 hours. A failed query is retried on the next deep scan. The finding clears at the first successful run after the update. CSM never installs updates.

| Host | How CSM decides | Severity |
|------|-----------------|----------|
| RPM with DNF, including Fedora | The repository publishes a security advisory for the update. | High when the worst advisory is Critical or Important, else Warning. The finding names the rating of each package. |
| dpkg with APT | A release from a Debian or Ubuntu security archive is missing, even when a later ordinary update replaced it. | Warning. The archives publish no rating. |

CSM uses downloaded metadata. On RPM hosts with DNF it reads the installed rpm database and runs dnf in cache-only mode. DNF5 reads metadata from `/var/cache/libdnf5` and uses `dnf -C advisory list --security --updates --json`. A private directory links to enabled repositories and keeps the query locks and logs separate. Vendor plugins stay enabled.

CSM uses only regular files directly inside `repodata` to check for advisories and determine when DNF last refreshed a repository. DNF decides whether it can load the package index.

On Debian family hosts CSM reads APT policy without locking or writing the cache.

An update that `excludepkgs` or an APT pin hides from the package manager is not reported. A package held with `dnf versionlock` or `apt-mark hold` still is. Large lists show a count of omitted entries.

`os_security_updates_unknown` is a Warning. It means a host without an update finding may still miss updates. Its details give the reason:

| Reason | What to do |
|--------|------------|
| The query failed, returned invalid data or ran during a metadata refresh. | Run `dnf -C advisory list --security --updates --json` on DNF5, `dnf -C updateinfo list --security` on DNF4 or `apt-cache policy` on APT. Findings from the last successful run stay. |
| CSM cannot read the advisory metadata of a DNF repository. | Run `dnf clean metadata` and `dnf makecache`. CSM stops the query and keeps earlier findings. |
| DNF cannot load an enabled repository, for example when its metadata was never downloaded or its package index is missing or damaged. CSM still lists updates from other repositories. | Run `dnf makecache`, or disable the repository. |
| The last DNF refresh was more than 7 days ago, or the APT package lists are more than 7 days old. | Run `dnf makecache` or `apt-get update`, and check why the scheduled refresh does not run. |
| No security repository is configured. | Add the security archive of the distribution. |
| A repository does not say which updates fix vulnerabilities, and it has a pending update. Many vendor repositories publish no advisories. | Review the vendor's notes or install the listed updates. This warning clears when the repository has no updates waiting. |

### Kernels waiting for a reboot

`kernel_reboot_pending` is a Warning. It reports an installed kernel package that is newer than the running kernel. It compares kernels of the same build only, so a debug or cloud kernel does not count as newer than the standard one. On Debian it also notices a new build under the same kernel name.

On Oracle Linux, CSM compares stock kernels only with stock kernels and the Unbreakable Enterprise Kernel (UEK) only with other UEK builds. On Fedora it compares stock kernels across distribution upgrades.

CSM skips containers that share the host kernel.

CSM reads KernelCare's effective version from `/proc/kcare/effective_version`. It suppresses the warning only when the patch covers the installed kernel series and flavour, including any Debian rebuild. On RPM hosts, KernelCare can omit the architecture. For example, `.fc44` matches `.fc44.x86_64` and `.lve.el8` matches `.lve.el8.x86_64`. An explicit architecture must match. On Debian and Ubuntu the full flavour must match.

Other live patches do not name the kernel version whose fixes they contain, so the finding stays and mentions the loaded patch.

If CSM cannot read the installed kernels, it says so in a finding and keeps an earlier one.

### Java runtimes

`java_runtime_exposure` reports running Java virtual machines (JVMs) whose runtime is exposed to a known JVM vulnerability. It checks every JVM started by the `java` launcher or by `jsvc`. It reads the runtime's `release` file, the JVM's command line and the Java option variables it started with. It never runs code inside a JVM and never starts one.

The first vulnerability covered is CVE-2026-114938, "Java4Shell". See [CVE Mitigations](cve-mitigations.md#cve-2026-114938---java4shell-openjdk).

| Case | Result |
|------|--------|
| The runtime is in an affected range, the CPU has every feature the flaw needs, and the JVM started without a workaround flag | High |
| CSM cannot place the runtime with confidence | Warning, to verify |
| The runtime is fixed or not affected, the CPU lacks a needed feature, or a workaround flag is in effect | No finding |

A Warning names its reason. The usual ones:

- The vendor's build is not in CSM's data, or the vendor has not confirmed which of its builds carry the fix for that release. Compare the version in the finding with the vendor's advisory.
- The runtime was updated on disk after the JVM started. Restart the JVM.
- The runtime's `release` file is missing, or its version cannot be read.
- The runtime is a pre-release (early-access) build.
- Some JVM options come from an argument file or an options file.
- CPU feature reports differ across processors or are incomplete.
- The JVM's environment is too large to read in full.

CSM identifies the runtime from the loaded JVM library. A separate launcher can belong to a different Java installation. Application arguments after the main class do not affect the verdict.

Only `-XX:-UseBASE64Intrinsics` and `-XX:UseAVX=2` (or a lower value) count as a workaround.

How findings are grouped:

- One finding covers a runtime installation for one hosting account and lists its JVMs. A runtime used by several accounts gets a finding in each account.
- Paths are shown as the JVM sees them. For a JVM in a container, in CageFS or in a jailed shell, look inside that view.
- A JVM in a container is listed under the hosting account that owns its user ID on the host, if any.
- Dismissing a finding accepts that runtime for that account at that severity, for every JVM on it. A finding for a newer runtime version, a Warning that becomes High, or a JVM left running on a runtime replaced on disk alerts again.
- `disabled_checks` turns the check off.

## DNS & SSL

| Check | Description |
|-------|-------------|
| `dns_zones` | Security-sensitive DNS zone changes (delegation, mail, apex, and wildcard records) |
| `ssl_certs` | First AutoSSL certificate of a new domain (phishing or subdomain takeover) |
| `waf_status` | WAF mode, staleness, bypass detection. See [WAF rule staleness](#waf-rule-staleness). |

`ssl_certs` reads the AutoSSL run logs of cPanel and raises one `ssl_cert_issued` Warning when a domain gets its first certificate:

- CSM waits for a successful installation on that website. A failed installation cannot add names to another website.
- Every new name counts, including an alias that joins an existing website.
- When the log does not show every name of a certificate, CSM takes the names AutoSSL asked for, so a name that was refused can be reported before it has a certificate.
- The first scan and an explicit baseline silently record hosted domains and successful installations in existing logs. Renewals stay quiet.
- A subdomain counts as a domain of its own. Names that cPanel adds itself, such as `www.`, `mail.` or `webmail.`, count as their domain.
- A domain that comes back within 90 days, for example after an account restore, is not new.
- A scan lists up to 20 new domains per account, and one more finding counts the rest.
- CSM tracks up to 10,000 domains per account. Above that, a warning names the affected account. CSM keeps a limited history to recognize renewals when domains return.
- Each scan reads up to 32 MiB across the latest 10,000 runs, and the first scan up to 512 MiB. CSM reports an incomplete check for unread logs and gives the backlog priority over new text.
- CSM also reports an incomplete check if it cannot identify all installed names. It can keep up to 1,000 new names per request and 10,000 pending names and websites across scans.

### WAF rule staleness

| Platform | How `waf_status` judges staleness |
|----------|-----------------------------------|
| cPanel | It follows vendor configuration files that WHM reports as active and ignores retired trees that remain on disk. The warning means at least one loaded vendor has not refreshed in over a month. |
| Other platforms | It keeps the conservative oldest-artifact check, so an unused fresh tree cannot hide stale loaded rules. |

## Email Security

| Check | Description |
|-------|-------------|
| `email_weak_password` | Email accounts with weak passwords; in-process verification with [supported hash formats and cost limits](email-av.md#email-password-audit) |
| `email_password_audit_incomplete` | Password verification was interrupted or encountered a hash outside the supported audit formats or limits |
| `email_forwarder_audit` | Forwarders redirecting to external addresses, piping mail to a command, or discarding it. See [Forwarders](#forwarders). |
| `email_mail_filters` | Exim mail filters and dovecot/Roundcube Sieve scripts that forward mail externally, pipe it to a command, or blackhole all mail. See [Mail filters](#mail-filters). |

### Forwarders

`email_forwarder_audit` does not report pipes that run cPanel's autoresponder, BoxTrapper or Mailman list software. Scheduled and real-time scans interpret command quoting and escaped destination quotes using Exim's rules. A pipe to these programs is still reported when a quoted entry holds a backslash or its quotes do not enclose the whole entry, because Exim can read that as an address. As Exim does, they join an indented line to the entry above it and accept an entry without a colon. The Web UI forwarder list reads entries the same way.

An address counts as local only when it is written plainly: `name@domain`, with or without quotes, or a name followed by the address in angle brackets. Any other address, such as one with a comment, a backslash or an open quote, is reported and listed as external, because Exim can read it differently than it looks. A list that starts with `#` is ignored, as Exim does. A list that starts with `:fail:`, `:defer:` or `:blackhole:` ends there, so an address in the message after them is not a forward. After any other item, CSM still reports what follows a `#` or one of these words, because Exim can read it as part of a broken item, but it is no proof that the mailbox keeps a copy.

When an alias uses `:include:`, CSM reads the included list, and lists that it includes in turn, and judges each destination like one in the alias file. The finding names the included file. CSM reads a list only inside the home directory of the domain's account, also behind links, and within limits on size, depth and total work. A list that it cannot check is reported as an external forwarder with its path. To accept such an include, add it to `known_forwarders` as written in the finding. A change in an included list is found by the next scheduled audit, because the real-time watcher follows only the alias files. The Web UI forwarder list does not show included destinations.

The account must own the list. CSM treats a list with multiple hard links as unchecked. It also discards the destinations if the list changes or its directory moves during the read.

If the real-time watcher loses events in a burst of changes, it checks every forwarder file again. Unchanged files raise nothing.

### Mail filters

`email_mail_filters` reports Exim mail filters and dovecot/Roundcube Sieve scripts that do any of these:

- copy mail to an external address while keeping a local copy
- forward externally
- pipe to a command
- blackhole all mail

CSM scans both Exim and Sieve filters. In Exim conditions, quoted text stays literal even when it contains escaped quotes. CSM reads words, escapes and comments in Exim filters as Exim does. If a filter exceeds the size or work limit, CSM reports the scan as incomplete.

Exim runs a filter file as an Exim filter, a Sieve script or a plain list of forwards, depending on its first line. CSM reads the file the same way. In a plain list, `:include:` counts as an external forward. So does a line with an open quote or comment, or one that ends in a backslash.

A filter pipe to a cPanel mail program is reported when its arguments hold an escape or an expansion other than the mailbox's own address, because an expansion can run any command.

An expansion anywhere else in an Exim filter, such as in a condition, a save path or the text of an automatic reply, can also run a command. CSM reports the filter unless every expansion only works on text, such as a variable, `lc`, `substr` or an `if` that compares two texts. A lookup is reported too, because the list it reads can hold a command.

Exim also expands the message file of `mail` or `vacation` with the `expand` option, and `~/.vacation.msg` for a `vacation` without a `file` option. CSM checks the text of that file the same way. It reports the filter when the file cannot be read or lies outside the account's home directory.

A filter can build a forwarding address from a variable or an expansion. CSM treats a forward as external when its address is only known at delivery, and says so in the finding. Exim variables that hold the mailbox's own address do not count. The [address rule for forwarders](#forwarders) applies here too. A Sieve redirect whose domain is written out is judged by that domain, unless the address also holds a comment. A forward to an address only known at delivery cannot be listed in `known_forwarders`; write the address into the filter instead.

The `mail` and `vacation` commands send a new message. CSM treats one as a forward that keeps a copy when it goes to an external address, in any recipient option or extra header, and holds the original mail. That is the case with `return message`, or when its text or expanded message file uses the message body or the full headers. A reply to the sender does not count, and neither does a notice that quotes single headers such as the subject.

All recipients of one command share the same local delivery. If CSM cannot verify an expanded message file, it reports the unchecked file and draws no conclusions from its contents.

A forward that leaves the mailbox its own copy is what a webmail forward rule produces. Its severity depends on corroboration:

| Forward that keeps a local copy | Severity |
|---------------------------------|----------|
| On its own | Warning, for review |
| Corroborated by an independent forwarding layer on the same mailbox, by mail the mailbox never receives, or by the same destination across accounts | Critical |
| To an address only known at delivery or not written plainly, which cannot be compared across accounts | Critical |

Each Critical forward is also [compromise evidence](detection-realtime.md#mailbox-compromise-evidence) for its mailbox. An uncorroborated forward that keeps a copy is not.

A rule that forwards selected mail outside and also delivers it to another address on the server is Critical too, because a local address can lead back to the mailbox and hide the forward.

Rules that handle the same mail are judged as one, so it makes no difference whether the outside forward and the local delivery stand in one rule or in two. A second rule proves a kept copy only when it has no condition, or exactly the condition of the forward, character by character, and that condition reads nothing the filter can change. A `headers charset` command between the two rules also ends the proof, because the same condition can then give another result. Any other condition proves nothing, even if it seems to match all mail.

A second rule can also count against the forward. One that delivers to another local address, or saves to a path outside the mailbox, does so when its condition repeats the first one or a part of it, or may always hold. One that discards mail must have a test in common with the forward or no condition. One that files mail in the mailbox itself, such as a folder rule, never does. Two rules with different conditions stay apart, and the forward is then reported as High when it is new.

CSM counts a copy as kept when the filter delivers to the mailbox, saves into the mailbox's own mail folders, or leaves the normal delivery in place. A save to any other path, or to a path only known at delivery, is no proof of a kept copy, so the forward is Critical.

CSM reads the filter as a whole. The copy does not count when the filter stops or rejects the mail before it is filed, or when another rule keeps the same mail out of the mailbox. A discarding rule whose condition is negated, or looks at nothing in the message, counts as one that always runs. A rule for bounces only does not. If another rule only discards part of the mail, such as spam, the forward stays a Warning and the finding says so.

The full audit runs on the email audit interval. The next deep scan picks up edits to a Sieve script, including the target of an active script link.

## Performance

| Check | Description |
|-------|-------------|
| `perf_php_handler` | On LiteSpeed, PHP versions whose handler in use is CGI |
| `perf_mysql_config` | MySQL my.cnf optimization |
| `perf_redis_config` | Redis configuration |
| `perf_error_logs` | Error log file growth (bloat) |
| `perf_wp_config` | WordPress wp-config.php settings |
| `perf_wp_transients` | WordPress database transient bloat |
| `perf_wp_cron` | WordPress cron scheduling (missed crons) |
| `perf_wp_loopback` | WordPress self-requests sustained above once a minute |
| `perf_wp_myisam` | WordPress tables still on the MyISAM storage engine |

## Platform Support

The deep checks are the most cPanel-biased part of CSM, because they iterate account home directories and per-user public_html trees. On hosts without cPanel the account-scan based checks still run, but they look for `public_html` in each home under `/home` (`/var/www/vhosts` on Plesk) and miss sites stored elsewhere.

### cPanel-only checks

These checks are built around the cPanel layout. On other hosts, the ones that walk account homes still run on `/home` (`/var/www/vhosts` on Plesk). The ones that read cPanel files find nothing there. On cPanel, `/home` below also stands for every further home partition holding a registered account, such as `/home2`.

| Checks | What they read |
|--------|----------------|
| `htaccess`, `file_index`, `php_content`, `group_writable_php`, `symlink_attacks` | They iterate `/home/*/public_html/**`. |
| `wp_core`, `outdated_plugins`, `vulnerable_plugins`, `db_content`, `db_objects`, `admin_overlap`, `credential_reuse` | They find WordPress installs through the shared discovery. See the list below the table. |
| `supply_chain` | It scans `composer.lock` and `package-lock.json` under `/home/*` and `/home/*/public_html`. |
| `phishing`, `email_content` | They scan user home directories and Exim spool. |
| `dns_zones`, `ssl_certs` | They read cPanel's DNS zone store and AutoSSL logs. |
| `email_weak_password`, `email_forwarder_audit` | The password audit reads mailbox `shadow` files under `/home/*/etc/<domain>/`. The forwarder audit reads `/etc/valiases` and `/etc/vfilters`. |
| `email_mail_filters` | It reads per-mailbox Exim filters under `/home/*/etc/<domain>/<localpart>/filter` and domain filters under `/etc/vfilters`. |
| `open_basedir` | It reads the CageFS state, each account's `.user.ini` and `.htaccess` in `public_html`, and `local.ini` under `/opt/cpanel/ea-php*/root/etc/php.d/`. |
| `php_config_changes` | It recursively scans `.user.ini` and `php.ini` below account web roots. Incomplete walks emit a coverage finding and preserve prior findings. |
| `perf_php_handler` | PHP handler introspection via cPanel's EA-PHP layout. |

The [shared CMS search](#where-csm-looks-for-wordpress-installs) checks panel document roots, primary sites and addon directories. It covers two levels below each root.

Unresolved document-root aliases retain prior findings and cached plugin inventory. CSM does not treat a partial walk as a clean result.

### Checks that run on every platform

| Checks | How they run |
|--------|--------------|
| `filesystem`, `webshells` | fanotify and file-tree scans over `/home`, `/tmp`, `/dev/shm`. |
| `rpm_integrity` | It runs `rpm -V` for RPM packages and `debsums` or `dpkg --verify` for Debian packages. |
| `waf_status` | It detects ModSecurity on Apache, Nginx, and LiteSpeed across all supported distros. CSM checks the Apache main configuration and module files, including the Apache tree used by cPanel LiteSpeed. A `LoadModule` for ModSecurity or a `SecRuleEngine` directive counts. Conditions, includes and log paths alone do not. |
| `perf_mysql_config`, `perf_redis_config` | They rely on standard service locations. |
| `perf_error_logs`, `perf_wp_config`, `perf_wp_transients`, `perf_wp_cron` | They walk the web roots. On cPanel the error-log and WP-Cron checks also use the domain map for addon and subdomain roots. On a host without a panel they walk the [served sites](#sites-served-by-apache-and-nginx). |
| `yara_deep` | The scheduled YARA sweep and its JavaScript and PHP passes walk the same web roots. |
| `perf_wp_myisam` | It uses shared WordPress discovery in the deep tier, including account home layouts when no panel map is available. |
| `os_security_updates`, `kernel_reboot_pending` | The update check uses DNF or APT. The reboot check needs only RPM or dpkg. |
| `java_runtime_exposure` | It reads running processes and Java runtime files. Containers and CageFS are included. |
| `hardening_audit` | It checks what the host has: SSH, kernel settings, the firewall, PHP, the web server and mail, plus cPanel where it is installed. |
| `site_dropped` | It runs only on hosts without a panel. See [Sites no longer found](#sites-no-longer-found). |

<a id="generic-web-roots-on-plain-linux"></a>

### Sites served by Apache and Nginx

On a host without a panel, CSM reads the Apache and Nginx configurations to find sites for these scans.

- the scheduled YARA sweep and its JavaScript and PHP passes
- `perf_error_logs`, `perf_wp_config`, `perf_wp_transients` and `perf_wp_cron`
- the check for programs started from a document root
- scans of one account or of all accounts; see [Account scans of found sites](custom-account-roots.md#account-scans-of-found-sites)

CSM reads these directives:

- Apache: `DocumentRoot`, `Alias`, `ScriptAlias`, literal `AliasMatch` and `ScriptAliasMatch` targets, and `UserDir` directory names. `VirtualDocumentRoot`, `VirtualDocumentRootIP`, `VirtualScriptAlias` and `VirtualScriptAliasIP` are reported but not followed. To cover the site directories they serve, [list them in `account_roots`](custom-account-roots.md#before-you-list-a-site).
- Nginx: `root` and `alias` in `http` servers and their locations.

CSM reads the configuration of running and failed servers. It skips stopped servers. To cover a native LiteSpeed site, [add its directory to `account_roots`](custom-account-roots.md#before-you-list-a-site), but only if root alone controls a dedicated directory above it.

`account_roots` adds to the served sites. It never removes one. A site inside another site is scanned once, as its own site.

A finding is attributed to the account that owns the site directory, when that owner is a regular local account. Sites owned by root or a service account have no account.

Each scheduled run reads the configuration again. A new or moved site is scanned from the next run. No restart is needed for these scans.

Some problems leave the result incomplete:

- CSM cannot tell whether a web server is running
- a configuration file cannot be read or parsed
- a directive uses a variable
- a site directory is refused or unreadable
- LiteSpeed is the host's web server

Scans still visit the sites CSM could resolve. They keep findings and baselines for sites they could not read.

A complete process check clears every document-root program alert it does not confirm, including alerts for removed sites. During an incomplete check, an alert clears only if CSM finished checking the site that contained the executable. This also applies to deleted executables and alerts from real-time monitoring.

If CSM cannot check a nested site, it keeps WordPress performance findings for the enclosing site too. Earlier scans may have attributed the problem to the enclosing site.

WordPress performance findings from 4.21.0 and earlier do not name their site. They clear after a complete check or when a partial check can clear findings for at least one site. CSM reports any remaining problem when it can check the affected site again.

The WordPress settings check follows links to regular files, including files on network mounts. The WP-Cron check skips a linked `wp-config.php` and can still finish checking the site.

Both checks treat special files, kernel interfaces such as `/proc` and autofs entries as unread. WP-Cron also treats the site as unread if the opened configuration differs from the file it checked.

Real-time monitoring covers these sites too. The file monitor reads them when CSM starts. Restart CSM after adding or moving a site so the monitor covers it. Scheduled scans pick up the change on their next run.

Discovery does not change automatic responses. Automatic file actions in these sites need CSM write access to them, as [Custom account roots](custom-account-roots.md) describes. You can also act on files there by hand, with the exceptions in [Sites without an entry](custom-account-roots.md#sites-without-an-entry). The other account and CMS scans still use the account home layout. Hosts with cPanel, Plesk or DirectAdmin are not affected.

### Sites no longer found

On a host without a panel, each deep scan compares the sites it found with those of earlier scans. `site_dropped` is a warning for each site that is gone, because the scans listed under [Sites served by Apache and Nginx](#sites-served-by-apache-and-nginx) no longer cover it as a site. The first scan only records the sites.

| The warning says | What to do |
|------------------|------------|
| The configuration still names the site, but CSM cannot use it | Follow the fix in the warning. `csm doctor` shows the same one |
| CSM found no declaration, but could not read everything | Fix the named problem first. The site may still be served |
| No declaration leads to an existing site there | If the site is still in use, restore its configuration, or [list the site in `account_roots`](custom-account-roots.md#before-you-list-a-site) |
| The service of a web server is stopped, or its configuration cannot be read | Start the service or fix the configuration. One warning covers all sites of that server, except those that were already gone |
| Sites owned by one account, or sites of one server, are no longer scanned | More than 10 sites went together. The warning counts them and lists the first ones |

If the change is intended, dismiss the warning. It returns only if CSM finds the site again and then loses it. A dismissed warning for several sites covers the sites it counted, not those that go later. If those sites changed while you dismissed it, it comes back. A suppression rule for the path stays in force, so it hides later warnings for that site too.

The warning clears when a deep scan finds the site again. A scan that could not finish looking for sites changes nothing.

There is no warning in these cases:

- The site is listed in `account_roots`, or lies inside a directory that is still scanned.
- A configured link, such as a release link, now leads to another directory.
- A web server crashed. CSM still reads its configuration.

| Limit | Effect |
|-------|--------|
| Real-time monitoring | It keeps watching the sites found when CSM started, including a dropped one, until CSM restarts |
| A site that two stopped servers served | Both warnings count it. It is dismissed once you dismiss both |
| A warning that covers several sites | When more sites join it, the count changes without a new alert |
| A site that comes and goes | Alert email is sent again only after a day without the warning |
| 5000 stored sites | CSM logs a line and does not remember further sites |
| `csm baseline` | It forgets the sites that are already gone and records the ones it finds. A site that goes later gets a warning |

## Alert delivery

Alert email and the generic alert webhook share repeat state: one record of which findings were already sent. A successful send through either channel counts as delivered.

A finding that was not delivered remains eligible on later reports, without waiting for the daily history reminder. That covers findings held by the hourly cap, failed sends, and disabled notifications. It includes findings derived from current observations.

Baselines, dismissals and suppression rules still apply, including to the sources of cross-account summaries. The signed phpanel stream keeps its separate delivery policy.

### Findings that keep one alert identity

These findings keep one alert identity per condition and severity:

| Finding | What identifies the condition |
|---------|-------------------------------|
| SMTP probe | The source address. |
| Self-deleting dropper | The removed file, directory or document root. |
| Sensitive file write | The written file with its writer and, when the write can be tied to the file's content, that content. |
| Email AV degraded | The scanner condition. |
| Auto-block notice | The kind of notice. |

Counts, process or message IDs, ages, sizes, error text and the files sampled in a burst can change without a new alert.

Dismissing one of these findings covers its later reports until it goes unseen for 24 hours. A return after that alerts again.

### Cross-account summaries

- A cross-account summary alerts again when the affected accounts change, including after a dismissal.
- More reports for the same accounts do not repeat the summary.
- Summaries are derived per dispatch batch. Different scan tiers or realtime batches can therefore report different subsets of the affected accounts, and each subset is emailed once.

### When a finding alerts again

| Case | Result |
|------|--------|
| An undismissed finding goes 24 hours without an observation | It can alert again, even when no other batch arrived to clean up old state. |
| A finding stays on the findings page | It counts as observed, even on the runs its check skips between reports. A check that reports once a day does not email daily. |
| CSM was down for at least 24 hours | An open finding alerts once on its next report. |
| A completed scan covered the finding and does not report it any more | A later return can alert. |

Scan coverage warnings follow their own policy. See [Scan coverage alerts](#scan-coverage-alerts).

### Acknowledged findings

Keeping acknowledged findings listed does not rewrite alert state. The one exception is a dismissal of one of the [findings that keep one alert identity](#findings-that-keep-one-alert-identity): it lapses once the finding has gone unseen for 24 hours.

Other retained findings use the existing periodic save. Their delivery state survives restarts, and the displayed last-report time does not change.

## Scan coverage alerts

A coverage warning says that a scan could not examine everything. The PHP, JavaScript, YARA, host-wide WordPress database coverage, and unfinished email password verification warnings each keep one alert identity while their counts change.

Alert email and the alert webhook send each warning once. History records it again once a day unless it is acknowledged.

| Case | Result |
|------|--------|
| The owning scan returns without the condition | Its acknowledgment clears, so a later recurrence can alert again. |
| An unacknowledged condition returns | It is emailed again only if it went unreported for 24 hours. A gap that is missing from one complete scan and back in the next sends no new email. |
| An unrelated scan, throttled check, timeout, or cancellation | It does not prove recovery. |
| You disable a scanner | Its current coverage condition clears. |
| A partial scan cannot inspect some installations | Existing per-install database limit acknowledgments for them are kept. |

### JavaScript coverage gaps

JavaScript scans bound the paths retained for coverage gaps. If that list is truncated, the coverage warning says so and still counts every analysis failure.

The scan keeps all earlier JavaScript detections and can report new ones. A later complete scan can clear findings for content it has examined or that is gone.

### Analyzer and check crashes

PHP analyzer crashes and stalls are tracked by the failing file paths, contents, and failure statuses, including files outside the displayed examples. Different failing inputs can therefore alert even after an earlier failure was dismissed.

Check crash alerts ignore stack-trace churn, keep account scans separate by account, and re-arm after the same check returns successfully.

## Official WordPress files

Scans and re-checks can dismiss a content finding on installed WordPress core or a wordpress.org plugin. The scanned bytes and the version declaration must both match the same official release at their exact installation paths.

CSM keeps the finding if either checksum is missing, the file changes during verification, or a link makes the location uncertain. Copies in uploads, themes and update staging do not qualify. Findings about permissions, ownership, location, names, databases and incomplete scans stay.

Host-wide scans use the daemon's available checksums immediately. An account scan can wait up to 15 seconds for its own downloads. A later scan or re-check can verify the file once both checksums are available. Scans without the daemon's cache report as before.

## Re-verifying Findings

A finding records what was true when it was raised. Someone else often resolves the condition behind it: an operator cleans a file, or a virtual patch denies an exposure. None of that changes CSM's own rules. So re-verification runs once per deep-scan cycle, and also when the re-check logic changes.

### Which findings a scan retires

A scan retires a finding it did not raise again only for files it actually examined. Coverage is tracked per file and scanner.

| Coverage gap | Findings that are kept |
|--------------|------------------------|
| A gap that names a file: one past the scan size limit, or one that could not be opened | That scanner's findings for the file, and nothing else. |
| A gap with no path, such as a directory the walk could not enter or a stat that may hide a subtree | Every finding the scanner owns, because the unscanned range is unknown. |

Tracking per file matters. A single oversized log that will never fit under the limit is a permanent gap, and treating it as a whole-scanner gap would freeze every finding on the host indefinitely.

- On a large server the rolling deep scan covers the files over several runs. Each run retires findings for the files it examined, up to where its time budget ran out.
- Overlapping and symlinked scan roots are walked in one path order, so an interrupted run never retires findings in a root it has not reached.
- A finding raised by an older version is not tied to its file this way. It waits for a complete scan or re-verification.

### Re-check outcomes

Each family is re-checked by running again the test that raised it. There are four outcomes:

| Outcome | When |
|---------|------|
| **Cleared** | The condition is provably gone: the file was removed, the server has stopped serving it as an exposure, or the file is now byte for byte the [official WordPress file](#official-wordpress-files). If the same detection returns later, it alerts as a new finding. |
| **Demoted to Warning** | The flagged content is gone but the file changed since detection, so the cleanup cannot be proven byte-for-byte. |
| **Restored** | A demoted finding whose replacement stops being inert returns to the severity it came from. |
| **Left alone** | Anything uncertain: an unreachable or half-answered probe, a domain that this host has stopped serving, a replacement that changed while it was being read, a file that still matches. |

A finding keeps its identity throughout. Only its severity changes.

### Demotion rules

A demoted finding is kept, because an attacker must not be able to retire one by editing the file. It stops ranking beside live threats.

Only a replacement proven inert qualifies for demotion:

- an empty file
- a comment-only PHP stub with a valid opening tag and no closing tag

A malformed opening tag can leave the file serving page content, so it does not qualify. Attribute declarations do not qualify as comment-only stubs either.

This is an allow-list on purpose. A deny-list of dangerous shapes would make every omitted include, callback or inline script a way to buy a lower severity.

Restoring exists so that a second edit into a detection gap cannot leave live content sitting at Warning.

### Re-checks and newer reports

A re-check applies its verdict only to the finding as it was when the re-check examined it. If a scan or realtime alert refreshes the same finding while a re-check is in flight, the older verdict never overwrites it.

An unconfirmed demotion also survives a scan that does not raise the finding again. That scan is weaker evidence than the verifier that reads the file.

## Details

The sections below are reference material for edge cases. You do not need them to read a finding or to run the checks.

### File index and PHP content scans

The file index:

- File names containing line breaks occupy one entry. CSM still reads older baselines.
- Failed content reads preserve prior findings for that file.
- After a large deletion, scans walk the directories again until the smaller baseline is adopted. CSM adopts a much smaller baseline only after several scans in a row find it. Cached entries therefore cannot bring removed paths back or break that run of scans.

The PHP content scan reuses a clean result only when the file's identity and timestamps still match a stable read.

- Recently changed files, files that change during inspection, and files without usable identity metadata are read again on the next visit.
- After an upgrade, older cached results are refreshed as files are visited.
- Interrupted scans retain progress.
- Periodic host scans bypass the cache.
- Explicit full-content scans always read the files they visit.

PHP execution heuristics tell executable calls apart from attribute metadata and multiline string contents:

- Literal examples do not establish callable bindings or invoke them.
- Scanning continues through code after attributes.
- String boundaries and legacy line endings preserve the executable code that follows them.

PHP and phishing checks read `${'_POST'}` and `$GLOBALS['_POST']` as `$_POST`. The same text inside a quoted string or a comment is ignored.

### .htaccess detection rules

Every detector reads a directive continued over several lines as one directive, as Apache does. Text that belongs to a continued comment is not a directive. A line with unusual line endings continues only where Apache continues it. Quotes around a directive name or an argument make no difference, and `%{HTTP:User-Agent}` counts as `%{HTTP_USER_AGENT}`.

Prepend and append targets:

- Every prepend or append target carried in a line is judged. That includes `SetEnv` values and `RewriteRule` environment flags, with variable names expanded by Apache.
- Apache quoting and flag separators are not part of the target.
- Harmless prepend settings and defensive rewrite patterns are not reported.

Redirect checks read rewrite patterns with quotes or escaped spaces and distinguish punctuation in user information from the destination host. A target counts as a web address when Apache would build one from it, also when a variable or a backslash stands in `https://`.

Handler mappings:

- CSM checks both `<Files ~ ...>` and `<FilesMatch>`. When the pattern cannot be narrowed to a fixed set of extensions, the content scan checks every file in scope. A pattern that names only PHP extensions, such as `\.php[57]$`, is not reported.
- A `RewriteRule` that sets a PHP handler or type with its `H` or `T` flag counts as a handler mapping for the files its pattern matches. In upload and cache folders it is also cleaned automatically.
- A `#` starts a comment only at the start of a line. After an extension list, Apache maps the words of a trailing remark too, so they are reported. When only such words make a CGI mapping suspicious, cleaning leaves the line in place.
- A handler-abuse finding requires a complete extension argument in an active handler directive. There is one finding per directive.
- Disabling CGI suppresses CGI handler mappings only when the active options keep CGI disabled. PHP mappings remain reportable.

`htaccess_user_agent_cloak`:

- A rewrite condition belongs to the next `RewriteRule`, also when other directives stand between them. A `<Files>`, `<FilesMatch>` or `<If>` section keeps its own conditions.
- Cleaning removes the rule and its conditions. The directives between them stay.

`htaccess_spam_redirect`:

- It reports `RewriteRule`, `Redirect`, `RedirectMatch`, `RedirectPermanent` and `RedirectTemp` when they lead to a domain ending often abused for spam, such as `.xyz` or `.top`.
- For all of them except `RewriteRule`, a redirect to a domain of the same account, or below one, is not reported.
- The account's domains come from the cPanel domain map. A folder that root created and named after its domain, such as `/var/www/example.xyz`, counts too.
- For any other redirect to such a domain that you want to keep, add a suppression rule for the check and path.

`htaccess_header_injection`:

- It reports a `Header` directive that sends a tracking header known from injection campaigns, such as `X-Affiliate-Id`. It covers `set`, `add`, `append`, `merge` and `setifempty`, with or without `always` or `onsuccess`.
- Directives that only remove or edit such a header are not reported.

`htaccess_security_disabled`:

- It covers the mod_security 1.x spellings too, because LiteSpeed obeys them by default.
- Magento's stock block that turns ModSecurity off is reported and cleaned like any other.

`htaccess_rewrite_off_shield`:

- It reports rewriting switched off beside an access grant whose FilesMatch pattern can match no file name. That is the unfilled template a dropper kit writes.
- Asset folders that grant named file types stay quiet.
- Only active access grants count, including quoted and continued directives.
- Cleaning preserves unrelated bytes. It removes an enclosing rewrite module block only when the offending switch is its entire body.

A prepend of a security plugin's own file is not reported, unless the file is in a temporary directory. For Really Simple Security the rule is strict:

- The target must be the absolute path of `wp-content/advanced-headers.php` beside the `.htaccess`, with no dot segments.
- A document root reached through a symbolic link counts as the same place.
- Any other target naming that file is reported wherever it points. When it is a prepend it is never cleaned automatically.

### Zip archives in the exposed-file scan

A zip whose name carries no backup wording is classified from its central directory instead. So an archive named after the site it holds is reported when it contains any of these:

- a site-root or structured CMS configuration path
- a regular Joomla configuration file at any depth whose same case-sensitive folder also holds a regular Joomla core file
- a document-root directory
- a database dump at the archive root

Plugin and theme bundles offered as ordinary downloads stay quiet.

- Readable backup evidence is retained even if later directory records are damaged.
- The complete entry list is inspected within a fixed metadata budget, without extracting or decompressing payloads.
- An archive that exceeds the budget leaves the scan incomplete. It does not silently clear an earlier finding.

### Oversize files in the PHP and JavaScript analyzers

Both analyzers are handed every readable file the walk produces, and their own pre-check rejects the rest instantly. That pre-check never runs on a file too large to send. Without another step, every large image, archive and compiled catalog on the host would count as source the scan had failed to examine.

So an oversize file is judged once more before it counts. Only a file whose leading bytes could be source of that language is reported.

| Language | How the prefix is judged |
|----------|--------------------------|
| PHP | By an opening tag anywhere in the inspected prefix, including after binary content. Binary content carrying PHP tokens can therefore remain reportable. The prefix alone cannot establish that it is inert. |
| JavaScript | JavaScript has no such marker. A prefix without NUL is admitted. One containing NUL gets a conservative lexical check, since binary characters are legal in JavaScript literals and comments. Incomplete tokens and ambiguous syntax remain reportable. |

Neither gate looks for taint source or sink keywords in the prefix. When the prefix cannot be read, the file is reported for either language, because a file the scan could not examine is exactly what the report exists to name.

### Reduced precision in PHP taint analysis

Separately from the outcome, an analyzed file can still report reduced precision. Some constructs defeat static variable identity:

- `extract()`
- `compact()`
- variable variables
- a call dispatched through a value
- an assignment or `foreach` target the analyzer cannot name
- a call to a function in the same file with unpacked arguments that cannot be matched, or with arguments passed by reference
- functions in the same file that call each other in a circle
- a value a closure or arrow function captures from its enclosing scope
- `parse_str` or `mb_parse_str` without a result argument, which creates variables named by the text
- remote content stored in a property when neither the object nor the property name is known
- a path with unresolved origin that another function supplies to an `include`
- text a listed decoding function cannot decode, or that a loop builds, when a source call uses it
- remote content written to a path that is not plain text and variables, such as a property, or through a handle that cannot be traced to `fopen`, when the same code also includes a file

CSM records each one alongside the result. A recorded loss means tracking stopped at that point and the file may hold a flow that was not followed. It is never left implicit.

The capture case is recorded only when the captured value was itself tainted. It therefore marks a real loss, not the mere presence of a closure.

### WordPress verification attempts

What counts as an attempt:

- Cache reads do not count as attempts.
- A wp-cli refusal that explicitly identifies a non-WordPress directory is recorded as not applicable, not as an outage.
- A completed core check that finds modified or missing files retains its existing integrity findings and is counted separately.
- Only the completed checksum summary establishes a negative verification result. Partial warnings without that summary remain unverified.
- Overlapping scans preserve attempt order and failure streaks even when they finish out of order.
- New discovery alone does not discard an attempt still finishing in another scan.

Plugin coverage:

- Partial refreshes keep the existing refresh policy.
- If CSM cannot follow one document root, it keeps the last plugin list and refreshes the other sites on schedule. Cached scans report the root as unread until a later host refresh can read it or confirm its removal.
- An account scan cannot replace the host's list of unread directories. A failed domain map or home directory listing leaves the host refresh due.
- Plugin coverage performs no refresh when both inventory consumers are disabled.

Discovery:

- Cancellation and incomplete discovery retain earlier evidence.
- A completed scan removes missing installations and aliases within its scope. Sites left out by a search limit keep their core verification history and plugin results, including on cached scans. An unread directory also keeps results from an overlapping scan that finishes later.
- A domain the panel still lists after its directory was deleted holds no installation. It does not make discovery incomplete when the original mapped config path is also confirmed absent.
- Ambiguous links, account boundary violations and inspection errors retain earlier evidence. When CSM cannot resolve a link, it also protects possible earlier targets in the same account.

### WordPress database scan coverage

These rules apply to `db_content_scan_incomplete` and to the findings an incomplete scan keeps.

#### How installs and reasons are counted

- Each install counts once. Installs sharing a failed database count as affected without retrying its queries.
- Content gaps include truncated or unusable query results, and script rows left unread when the time for one site runs out.
- Example paths and domain names use ASCII escapes for control characters, non-ASCII bytes, quotes and backslashes. The length limit applies after escaping.
- A database read failure affects every copy that uses the same login. An undecodable domain affects only served sites. If both problems occur, the warning names the domain and counts each install once under the read failure.
- Incomplete discovery is reported separately in the details, because additional installs may be missing from the total.
- With no attributed reasons, including when discovery stops before reaching any install, the generic three-cause sentence remains the fallback.
- Multisite safety limits keep their own account-specific warning. They do not count again in the summary or hide unrelated failures.
- Installation findings carry an opaque database scope. The host-wide coverage summary remains unscoped.

#### Which findings an incomplete scan keeps

| Case | What happens to findings |
|------|--------------------------|
| One installation completes while another fails | The complete installation scan retires its resolved findings. |
| A panel row lacks a readable account or document root | Discovery is incomplete. Earlier foreign-address findings stay open for all accounts. |
| An installation fails or is not discovered | It retains its findings. |
| An older finding has no database scope | It stays until reobserved or until the whole scanner completes. CSM does not guess its database from message text. |
| A multisite scan is partial or the list of blogs is invalid | Findings are kept for the entire network. |
| A site needs several scans to search its posts for spam | Its findings stay open until CSM reads every matching post and clears the saved position. |
| Credential aliases share a database scope | All must complete before that scope can retire findings, regardless of scan order. |

The alias rule includes an alias whose database and table prefix are known but whose login credentials are missing.

Incomplete or interrupted scans protect earlier findings from eviction when new results fill the active list. That holds when every database or discovery attempt fails, the scanner times out, or an internal panic stops execution.

- The protection applies to findings already in the active list.
- Newly detected conditions compete for the remaining space under the normal priority order. Repeatedly incomplete scans therefore cannot grow the list beyond its cap.
- Retained findings can still refresh their details without losing their first observation.

#### Query errors

Query diagnostics include the detector stage, failure class and numeric MySQL error code. Repeated errors are counted together, with bounded detail when many causes occur. Raw SQL, server error messages and credentials are never included.

| Error | Effect |
|-------|--------|
| A known statement error, such as a missing table or column | The scan is incomplete, but independent detectors continue. |
| A server regular-expression timeout | A statement-local failure. Independent checks continue. The failed check keeps coverage incomplete and preserves earlier findings. |
| A result that is too large to read | The same as a statement error. The spam search first asks for fewer posts. If even the post ID cannot be read, CSM reports the failed query. |
| A connection, authentication or unknown failure | Further queries for that database stop. |

#### Hidden-link selection

- Selection examines only the leading and trailing parts of each value that the parser reads, so large values cost no more than the parsed sample.
- When the parser joins those parts into a complete value, selection examines them together too.
- Ordinary CSS declarations are matched with literal searches. Guarded expressions handle commented and encoded styles without admitting unrelated page text.
- Comment bodies are preserved during matching, so normalization cannot change their meaning.
- If the server stops a regular expression, the selection is repeated without commented styles. Plain and encoded styles stay covered, and the coverage gap is still reported.

### CMS database scan limits

These rules apply to the Joomla, Drupal, Magento, OpenCart, and PrestaShop scans.

Configuration reads:

- They accept regular files up to 1 MiB.
- Configuration symlinks and special files are rejected, including during Joomla, OpenCart, and PrestaShop marker probes. Drupal's version marker must also be a regular file.
- Reads use the opened file throughout, reject changes observed during the read, and stop when the scan is canceled.
- CSM skips a site if the folder of a configuration file it reads points outside the account home or switches targets during the read. It does not try an older configuration in that case.
- Read failures and missing required credentials leave that site unread. Other sites can still clear resolved findings.
- A manual re-check keeps the finding unresolved when its configuration cannot be inspected.

Incomplete scans:

- Database errors and query limits keep earlier findings for the affected site.
- A search limit keeps findings for sites the search missed. An interrupted search or a limit on the number of configurations to scan keeps earlier findings for the whole CMS check.

Queries:

- Queries inspect at most 200 rows and request one extra row to detect overflow.
- Known statement errors and overflow allow independent queries to continue.
- Connection failures and cancellation stop further queries for that installation.

### Companion sweep limits

These limits apply to the sweeps described in [Files Planted Alongside Malware](#files-planted-alongside-malware).

- Each plant window of a directory and owner is swept once a day at most. Another member of the same kit, a repeated alert or the quarantine of the detected file does not sweep it again.
- Sweeps run one at a time. They share the scan concurrency limit and per-check execution deadline with periodic checks.
- Matches are delivered in batches, and the scan slot is released while waiting for delivery.
- Overlapping windows do not repeat content findings for the same file version.
- However often a file is detected, CSM keeps one recorded version of it. Expired records are removed even when no new work arrives.
- A sweep that is still waiting for its window to close keeps its once-a-day claim until it runs.
- The `.htaccess` audit counts the PHP files beside an `.htaccess` once, reading the directory in batches. It stops when the scan is canceled or as soon as it has counted enough files to decide.

### YARA worker error logging

Repeated YARA worker buffer-scan failures are logged at most once per minute per tracked error. When the error recurs after that window, the log reports the suppressed count.

If many distinct failures exhaust the tracking limit, additional errors share a bounded summary and do not reset suppression. Scan errors still reach callers and preserve incomplete-scan reporting.
