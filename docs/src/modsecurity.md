# ModSecurity Integration

CSM detects ModSecurity (WAF) on Apache, Nginx, and LiteSpeed across cPanel and plain Linux hosts. Every platform gets status, staleness, and event detection. CSM installs its own rules on Apache and Nginx everywhere, and on LiteSpeed under cPanel.

## Supported Web Servers

| Web server | Config candidates | Status check | Custom rule deployment |
|-----------|-------------------|--------------|------------------------|
| Apache on cPanel EA4 | `/usr/local/apache/conf/*`, `/etc/apache2/conf.d/modsec*`, `whmapi1 modsec_is_installed` | Yes | Yes (via cPanel modsec user conf) |
| Apache on Debian/Ubuntu | `/etc/apache2/mods-enabled/security2.conf`, `/etc/apache2/conf-enabled/*`, `/etc/apache2/conf.d/modsec2.conf` | Yes | Yes (`/etc/apache2/conf-enabled/`) |
| Apache on RHEL/Alma/Rocky | `/etc/httpd/conf.d/mod_security.conf`, `/etc/httpd/conf.modules.d/*` | Yes | Yes (`/etc/httpd/conf.d/`) |
| Nginx on any distro | `/etc/nginx/nginx.conf`, `/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf`, `/etc/nginx/modsec/main.conf` | Yes | Yes (`/etc/nginx/conf.d/`) |
| LiteSpeed | `/usr/local/lsws/conf/httpd_config.xml`, `/usr/local/lsws/conf/modsec2.conf` | Yes | cPanel only |

### When ModSecurity is not installed

The `waf_status` check emits an install hint for the platform:

```
# On Ubuntu + Nginx:
Install: apt install libnginx-mod-http-modsecurity modsecurity-crs

# On Ubuntu + Apache:
Install: apt install libapache2-mod-security2 modsecurity-crs && a2enmod security2

# On AlmaLinux + Apache:
Install (requires EPEL): dnf install -y epel-release && dnf install -y mod_security mod_security_crs && systemctl restart httpd

# On AlmaLinux + Nginx:
Install (requires EPEL): dnf install -y epel-release && dnf install -y nginx-mod-http-modsecurity && systemctl restart nginx

# On cPanel:
Install: WHM > Security Center > ModSecurity
```

### When the engine does not block

`waf_status` raises a Critical finding when the global configuration sets `SecRuleEngine Off`. Nothing is inspected or logged in that state. When a site or path sets its own mode to `On` or `DetectionOnly`, the finding is High and says that only such sites are covered. `waf_detection_only` raises a High finding for `SecRuleEngine DetectionOnly`, which logs attacks and blocks none.

Without cPanel, CSM starts at the main Apache or Nginx configuration file and follows its includes. The last value set for the whole server counts. A value inside one site does not change it. When a condition hides the value, CSM falls back to the standard ModSecurity files of the distribution.

## Features

| Feature | What it does |
|---------|--------------|
| Custom CSM rules | Ships rules with IDs 9900000-9900999 in `configs/csm_modsec_custom.conf`. See [Where CSM installs its rules](#where-csm-installs-its-rules) and [CSM rules](#csm-rules). |
| Rule override management | Writes `SecRuleRemoveById` directives to suppress false positives. |
| Escalation control | Turns firewall escalation on or off per CSM rule. The rule itself still applies. |
| Live deny escalation | Turns repeated deny events from one IP into a finding that feeds auto-response blocking. See [Deny escalation](#deny-escalation). |
| Disabled-scope detection | Reports domains and accounts with the engine switched off. See [Disabled-scope detection](#disabled-scope-detection). |
| WAF event log parsing | Correlates events by IP, URI, and rule ID. |
| Hot-reload | Applies changes without a web server restart. |
| Rule activation | Reloads the web server when CSM's installed rules change. See [Rule activation](#rule-activation). |

## Where CSM installs its rules

On cPanel, CSM keeps its rules in a marked section of the shared `modsec2.user.conf`. Your own rules in that file stay as they are.

On other Apache and Nginx servers, CSM installs files of its own. It never changes your files, your OWASP CRS files or the engine mode.

| Server | Files |
|--------|-------|
| Apache on Debian/Ubuntu | `csm-modsecurity.conf` and `csm-modsecurity.overrides` in `/etc/apache2/conf-enabled/` |
| Apache on RHEL/Alma/Rocky | The same two files in `/etc/httpd/conf.d/` |
| Nginx | `csm-modsecurity.conf`, `csm-modsecurity.rules` and `csm-modsecurity.overrides` in `/etc/nginx/conf.d/` |

The daemon installs the rules at startup and checks them with every WAF check:

- It installs them only when the web server reports ModSecurity in use: the module is loaded in Apache, or a site has `modsecurity on` in Nginx.
- On Nginx, CSM still manages the rules if it reads `modsecurity on` before a Lua block. A Lua block alone raises no warning.
- CSM warns, keeps working rules in place and retries at the next check if Apache omits its module list, Nginx omits its configuration or Lua obscures a possible `modsecurity on` setting. It does the same if the reports disagree about whether ModSecurity is in use.
- It tests the web server configuration, confirms that the web server reads the new file, and then reloads. If a step fails, CSM restores the previous working files and raises a `waf_status` warning. It leaves out a broken include when a dependency is missing or the server can start only without it. It tries rules the web server refused again after a day, a restart or an update.
- When ModSecurity is no longer in use, CSM takes its rules out and keeps your list of disabled rules. It checks again that ModSecurity is unused before reloading.
- CSM rewrites changes made by hand to its own files. A file with the same name that CSM did not create stays, and CSM reports it. This also applies to symbolic links and the list of disabled rules.

The rules follow the engine mode you set. With `SecRuleEngine DetectionOnly` they log matches without blocking requests. In Nginx, a site's own mode applies to the CSM rules on that site.

To keep CSM from installing rules, point `modsec.rules_file` at your own rules file or use [observe mode](configuration.md). To turn off single rules, use the ModSec Rules page.

```bash
csm webserver-integration modsec status    # what is installed and whether it blocks
csm webserver-integration modsec install   # install or retry now
```

If the configuration test fails, CSM reports the error type and file location when it recognizes them. It omits directive values. For the full diagnostic, run the web server's configuration test locally.

CSM does not install its rules on LiteSpeed without cPanel.

### Request limits

With Apache on cPanel, CSM answers requests from one address with `429` above these limits:

| Request | Limit |
|---------|-------|
| `POST` to `wp-login.php` | 10 in 5 minutes |
| `xmlrpc.php` | 100 in 5 minutes |
| `POST` to the REST batch endpoint | 20 in 1 minute |

- The time follows the server clock, for example from 10:05 to 10:10. Refused requests do not extend it.
- CSM opens ModSecurity's `ip` collection for these requests only. You do not need a vendor ruleset for that. Each limit has a record of its own for every address and time window, so a request that a client keeps open cannot take back counts. OWASP CRS shares this collection for the same requests.
- ModSecurity stores a count when the request ends. Requests that are open at the same time can therefore pass together. CSM's access log detection counts every `POST` to `wp-login.php` and `xmlrpc.php`.
- The login and XML-RPC limits count a request whatever its query string. Login forms that post with a query, such as two-factor steps and password-protected posts, count too.
- XML-RPC requests marked as Jetpack in the query are not counted, because WordPress.com calls all sites on a host from a few addresses. CSM's access log detection still sees them.
- The limits count connecting addresses. If a proxy or CDN stands in front of Apache, set up `mod_remoteip`, or its visitors share one count.
- The limits do not follow `thresholds.xmlrpc_threshold`. If your sites need more XML-RPC requests, turn off rule `9900007` on the ModSec Rules page.

CSM leaves the limits out on LiteSpeed, where they are not proven to work, and on every server without cPanel. Some ModSecurity 3 releases never reset the count. There, CSM detects login and XML-RPC floods from the access log and has no REST batch limit. When a cPanel server changes between Apache and LiteSpeed, the next WAF check adds or removes the limits.

`csm doctor` warns when a limit cannot work, for example when `SecDataDir` is missing or the web server cannot write to it, when another rule opens the `ip` collection first, when a later line removes a limit rule, when Apache does not load ModSecurity, or when the engine does not block. It also warns if the rules are incomplete, no server-wide `SecRuleEngine` setting applies, or it cannot confirm the settings because of unreadable includes or conditional directives. A limit rule you turned off on the ModSec Rules page gives no warning, and the check names it.

A request refused by the login or XML-RPC limit does not count toward a firewall block, because the access log detection already acts on these floods and can offer a challenge first. Repeated refusals by the REST batch limit do count. See [Default escalation exclusions](#default-escalation-exclusions).

### Rule numbers

CSM rules use the numbers 9900000-9900999. Earlier releases used 900000-900999, which OWASP CRS uses for its own setup rules. On upgrade, CSM carries over the rules you disabled and your escalation exclusions.

On cPanel, your own configuration may exclude a CSM rule by its old number, for example with `SecRuleRemoveById 900112`. That rule keeps its old number, so the exclusion keeps working. `csm doctor` names the file. Add the new number alongside the old one in the same site, condition and target. CSM checks again at the next WAF scan. If it cannot read the whole configuration tree, it keeps existing rule numbers.

Some old CSM numbers now identify OWASP CRS setup rules. When you disable one of those CSM rules on cPanel, CSM keeps both numbers for rollback and applies only the active removals inside its rule section. Leave the CSM overrides file to CSM. Keep your own directives outside the managed section in the user configuration. CSM stops the update if a separate include would also load the rollback settings.

The ModSec Rules page shows current numbers even while the server logs old ones. Counts and escalation settings cover both numbers. Applying changes keeps exclusions for rules missing from the current installation. If CSM cannot read your overrides, the page reports an error and leaves them alone.

## Rule activation

Muting `waf_status` or `waf_rules_stale` hides only the matching alert. CSM still deploys its rules, runs configured reloads and updates stale cPanel vendor rules, even if it cannot read the suppression rules.

Rule changes from the CLI, daemon and ModSec Rules page share a lock that survives a daemon restart. If another update holds it for 30 seconds, CSM stops waiting. Retry after the other update finishes.

ModSecurity reads rules only when the web server starts or reloads. Outside cPanel, CSM reloads the web server itself after it installs new rules. On cPanel, it does so when you set `modsec.reload_command`:

- When CSM's installed rule sections change, for example after an upgrade or `csm install`, the daemon runs `modsec.reload_command` at startup or during its WAF check.
- Each rule change reloads once. After you apply changes on the ModSec Rules page, the next WAF check may reload once more.
- Scan previews such as `csm check` leave vendor rules, installed files and the running web server unchanged.
- A failed reload raises a `waf_status` warning and is retried.
- `modsec.reload_command` has 30 seconds. After that, CSM stops it with its child processes and reports the reload as failed.
- Without a command, CSM only warns at startup and the rules wait for the next web server restart.

### Choosing the reload command

The reload command runs inside CSM's systemd sandbox. Use a service-manager command such as `systemctl reload lsws` for LiteSpeed, so the web server's service performs the reload. Direct reload scripts inherit CSM's filesystem restrictions and may fail.

A LiteSpeed reload restarts workers and can briefly raise load.

## Deny escalation

Repeated ModSecurity deny events from one IP emit an escalation finding that feeds auto-response blocking. CSM-owned rules keep their per-rule escalation controls. CSM rules that match one specific exploit escalate on the first deny.

- First-deny escalation requires a blocking action for an exact CSM rule ID.
- Request text cannot turn a warning into a deny.
- Disabling a rule's firewall escalation excludes both new events and retained evidence from later blocking decisions.
- Existing firewall bans keep their configured expiry.

### Default escalation exclusions

CSM adds the default escalation exclusions for browser-marked upload progress requests, browser-marked comment submissions, the [crawler action-link filter](#crawler-action-link-filter), and the login and XML-RPC [request limits](#request-limits) once, including on upgrade, and keeps later operator changes. A new install also starts with the WordPress user enumeration rule `9900112` excluded. [PHP session upload-progress filter](#php-session-upload-progress-filter) and [WordPress comment payload filter](#wordpress-comment-payload-filter) explain the rules behind them.

If the saved exclusions cannot be read, CSM keeps running and blocking requests but pauses ModSecurity firewall escalation. The rules page reports the error and does not overwrite the exclusions. The next start retries the default update.

## Disabled-scope detection

CSM reports domains and accounts with the engine switched off. It covers both the userdata flag and the per-account and per-domain config includes that Apache and LiteSpeed use in the std and ssl trees.

A malware finding from a scheduled or account scan gets a context line when it is on such an account, or on a file served by such a domain. The line names the scope and the file that switches the engine off. It shows in alerts, the web UI, scan reports, webhooks and the audit log.

- CSM reads only the accounts and sites with malware findings for this.
- The line is not part of the finding's identity, and the finding keeps its severity.
- Turning the engine off or on neither re-alerts the finding nor undoes a dismissal.

## Rule staleness alerts

Rule-staleness alerts scan two layouts:

- The flat CRS layout used by distro packages, `/usr/share/modsecurity-crs/rules/*.conf`.
- cPanel vendor trees, including nested layouts such as `modsec_vendor_configs/VENDOR/rules/*.conf`.

| Host | What CSM checks |
|------|-----------------|
| cPanel, when WHM provides the mapping | CSM maps WHM's active configuration files to their vendor trees and checks the newest artifact in each loaded tree. |
| cPanel when WHM cannot provide the mapping, and other platforms | CSM judges staleness by the oldest rule artifact in the scanned directories. This is the conservative choice: a fresh rule tree that is not loaded cannot hide stale rules that are in use. |

The cPanel mapping has three effects:

- It honors individual configuration overrides.
- It keeps retired trees out of the result.
- It prevents a fresh unloaded vendor from hiding a stale loaded one.

LiteSpeed also keeps the on-disk check as a backstop while cPanel rebuilds the active configuration list and rule tree.

Update instructions are platform-specific: `apt update && apt upgrade modsecurity-crs`, `dnf upgrade modsecurity-crs`, or WHM on cPanel.

## CSM rules

### LiteSpeed Cache role-simulation filter

The LiteSpeed Cache role-simulation filter covers privileged routes and writes, including WordPress REST method overrides, when requests carry simulation cookies with a weak hash. Ordinary public GET/HEAD crawling remains allowed.

This is a request-scoped mitigation. Public reads still run under the simulated identity, so upgrading the vulnerable plugin remains necessary.

The usual hash discriminator is 1-16 alphanumeric characters versus the fixed plugin's 32-character hashes. Numeric equivalents are also filtered because the vulnerable plugin compares hashes loosely; padding or exponent notation must not turn a weak hash into an exempt one. These checks also keep public crawler reads allowed.

### WordPress user enumeration filter

The WordPress user enumeration filter blocks anonymous requests for the REST users route. It matches the route in any letter case, in both forms:

- The route follows `wp-json/` in the path.
- The route starts at `wp/v2/users` in the `rest_route` query parameter.

Other page paths and REST namespaces are left alone. Query values are matched as already decoded by the query parser.

Requests that carry an `Authorization` header or a WordPress logged-in cookie pass, so admin screens, the editor and Application Password clients keep working. Both are presence checks: the filter turns away anonymous scanners, and WordPress still decides who is signed in.

The filter has these limits:

- It runs in phase 1 and does not inspect request bodies.
- A route supplied only in a POST body, including with a REST method override, is outside its scope.
- Sites that need to restrict the public users endpoint must enforce that policy in WordPress.

Disabling rule `9900112` disables this filter for both route forms. Its helper rules only set transaction-local flags and do not block requests.

### Blocked paths

These rules look at the decoded request path, so the query string, a percent-encoded letter, repeated slashes, dot segments or a further path after the file name make no difference.

| Rule | Refuses |
|------|---------|
| `9900001` | `.haxor` and `.cgix` files. |
| `9900002` | Anything under a `LEVIATHAN` directory. |
| `9900003` | PHP files under `wp-content/uploads`. |
| `9900004` | PHP files directly in `wp-content/languages`, except `.l10n.php` translation files. |
| `9900005` | `wp-config.php` and copies such as `wp-config.php.bak`. |
| `9900008` | Common webshell names such as `shell.php` and `c99.php`. |
| `9900102` | The Really Simple Security two-factor onboarding route. |
| `9900105` | The Backup Migration heartbeat script. |
| `9900107` | The WP File Manager upload connector. |
| `9900111` | PHP files under `wp-content/upgrade`. |
| `9900115` | `.env` files. |
| `9900116` | Version control folders, PHPUnit, and debug and Telescope panels. |
| `9900120`, `9900121` | The WP Coder preview and attributes routes. |

Rules `9900003`, `9900005`, `9900111` and `9900115` also refuse a query field that names such a file, because vulnerable download scripts take a file name there. Rule `9900116` does the same for version control folders. Disabling one of these rules disables both checks. Their helper rules only set transaction-local flags and do not block requests.

Rules `9900102`, `9900120` and `9900121` match a WordPress REST route in any letter case, in the path and in the `rest_route` query parameter. With `SecRequestBodyAccess On` they also read `rest_route` from a form body. They decide in phase 2, after the body has arrived. A longer endpoint name such as `preview-help` does not match `preview`.

The rules for vulnerable plugins below read the path the same way. They were tested on Apache with ModSecurity 2 and Nginx with ModSecurity 3, not on LiteSpeed.

### WordPress SQL injection patches

Three rules refuse SQL injection against known plugin vulnerabilities. They read the query and, with `SecRequestBodyAccess On`, the form body, in any letter case.

| Rule | Plugin | Request |
|------|--------|---------|
| `9900100` | WP-Automatic | Any file under the plugin's folder. |
| `9900101` | LayerSlider | The popup request to `admin-ajax.php`. |
| `9900104` | Ultimate Member | The member directory request to `admin-ajax.php`. |

Rule `9900104` also refuses SQL delay functions such as `SLEEP()`, which attackers put in the sort order. A popup slug such as `select-shop` and a member search for `Union College` pass. A LayerSlider slug that holds an SQL word between spaces gets a 403. These are stopgaps: update the plugin.

### PHP session upload-progress filter

The PHP session upload-progress filter denies requests whose form field names contain PHP's default `PHP_SESSION_UPLOAD_PROGRESS` field name. The match is case-insensitive, so quoted spellings are covered. A custom `session.upload_progress.name` is outside this filter's coverage.

PHP handles that field before any script runs, which leaves the web server as the only layer that can drop the request. See [CVE Mitigations](cve-mitigations.md) for the PHP-side setting that removes the handler.

| Request | What happens |
|---------|--------------|
| GET or HEAD | It passes. |
| Another method, with both `Origin` and `Sec-Fetch-Site` absent | The first-deny escalation rule handles it. |
| Another method, marked by a browser | The separate rule handles it. That rule's escalation is off by default. |

Keep the default escalation exclusion for that browser-marked rule, to avoid browser-steered bans. See [Default escalation exclusions](#default-escalation-exclusions). A browser whose extension or proxy strips `Origin` on a plain-HTTP request can still reach the first-deny rule.

### WordPress comment payload filter

The WordPress comment payload filter refuses comment and review submissions that carry a script payload. It inspects every submitted field, including the name, website and any extra review fields, and denies:

- script tags;
- event-handler attributes such as `onerror` or `onfocus`;
- links and object URLs that use the `javascript:` scheme;
- inline frame documents set with `srcdoc`.

It covers WordPress core comments and WooCommerce product reviews submitted to `wp-comments-post.php`, including subdirectory installs and URLs with path info. Comments can contain ordinary XML tags such as `<scripture>` and links with query parameters. A handler assignment paired with autofocus can be refused in either order. Quoted prose that resembles a handler assignment can also return a 403. So can a comment that merely mentions a script tag, such as `<script>`.

A literal `srcdoc=` assignment can also return a 403 in plain text, even when the comment contains no frame.

Only POST submissions are inspected, including forms submitted from another site. A GET carrying the same text passes. On a POST, the filter checks parsed form fields when `SecRequestBodyAccess On` is set. Apache also checks the query parameters of a POST, LiteSpeed does not. WordPress reads comment fields from the form body only.

| Submission | What happens |
|------------|--------------|
| `Origin` and `Sec-Fetch-Site` both absent | Denied by `9900135`. Each denial counts toward the configured [deny escalation threshold](#deny-escalation) for the sender. |
| Either header present | Denied by `9900136`, whose escalation is off by default. |

You can disable either comment rule independently. A page on another site can make a visitor's browser submit a comment, so keep the default exclusion for `9900136` to avoid browser-steered bans. Repeated submissions from one address still count toward the comment flood check.

The filter has these limits:

- Review and form plugins that post to their own endpoints are outside its scope.
- Comments created through the WordPress REST API are not inspected.
- The filter looks for nearby signs of script markup. It can miss unusually long or widely separated attributes.

### Crawler action-link filter

Shop links can add or remove a product, undo a removal or update a wishlist. Each such request builds an uncached page and writes a session. A crawler that follows them all can keep a hosting account at its CPU limit, even when `robots.txt` disallows the links.

Rule `9900137` answers 403 when both of these hold:

- The client names itself as a crawler that collects pages in bulk for AI training, AI search or SEO tools: `meta-externalagent`, `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `anthropic-ai`, `PerplexityBot`, `Bytespider`, `Amazonbot`, `CCBot`, `PetalBot`, `AhrefsBot`, `SemrushBot`, `MJ12bot`, `DotBot`, `DataForSeoBot`, `BLEXBot`, `Barkrowler`, `ImagesiftBot`, `TikTokSpider`, `meta-webindexer` or `SERankingBacklinksBot`, in any letter case.
- The raw query contains `add-to-cart=`, `remove_item=`, `undo_item=`, `add_to_wishlist=` or `remove_from_wishlist=` at the start or after `&`, in any letter case.

The same crawlers keep reading every other page, including product listings and filter links.

| Client | What happens on an action link |
|--------|--------------------------------|
| Browsers | Not matched. |
| Search engines such as Googlebot and bingbot | Not matched. |
| Link-preview fetchers such as `facebookexternalhit` | Not matched. |
| Ad landing-page checkers such as `AdsBot-Google` and `Storebot-Google` | Not matched. |
| Fetchers acting for one person, such as `ChatGPT-User` | Not matched. |
| A listed crawler | 403 from `9900137`. |

By default, the live monitor excludes these denials from firewall escalation. A crawler's addresses also carry its link-preview fetches, and the name is whatever the client sends. Keep the default exclusion. See [Default escalation exclusions](#default-escalation-exclusions).

The filter matches a complete crawler name in the User-Agent header. A longer product name or a crawler name in a contact URL does not qualify. A crawler that identifies itself as a browser passes this filter.

## Web UI Pages

### ModSecurity (`/modsec`)

The page shows the WAF status overview, the event log and the active block list. You can filter by time range, minimum severity, and source country.

### ModSec Rules (`/modsec/rules`)

The page manages rules one by one:

- View the CSM rules with descriptions and hits in the last 24 hours.
- Enable or disable individual rules. Changes are staged and applied with one reload.
- Turn firewall escalation off for a rule. The rule still denies the request, but CSM does not block the IP in the firewall.

The page counts hits immediately. CSM saves them every 30 seconds, when 1,000 distinct rules have pending hits, or on shutdown. A crash can lose up to 30 seconds of hits. Each save drops the hours older than a day.

Escalation exclusions are listed and edited here even when rule management (`modsec.rules_file`, `modsec.overrides_file`, `modsec.reload_command`) is not configured, since the daemon applies them either way.

To apply individual changes, send `disable` or `enable` or both as arrays of rule IDs. To replace the full list of disabled visible rules, send only `disabled`. An empty `disabled` array enables all visible rules. CSM rejects a request without either form.

## API Endpoints

```
GET  /api/v1/modsec/stats            WAF statistics
GET  /api/v1/modsec/blocks           Blocked request log
GET  /api/v1/modsec/events           WAF event details
GET  /api/v1/modsec/rules            Loaded rules list
POST /api/v1/modsec/rules/apply      Disable or enable rules and reload
GET  /api/v1/modsec/rules/escalation Rule IDs excluded from firewall escalation
POST /api/v1/modsec/rules/escalation Exclude one rule from escalation or turn it back on
```

## Details

This section is reference material: how CSM reads ModSecurity logs and rule files, with the exact rules and known limits.

### Which error-log lines count as ModSecurity events

Live monitoring, scheduled WAF checks, and the Web UI use the same parser.

- The module marker, `ModSecurity:` or `[MODSEC]`, must follow the server's structured header directly.
- Markers inside ordinary file errors, PHP errors, or other message text do not create WAF detections.
- Standard Apache, Nginx and LiteSpeed headers are accepted. Custom headers outside those formats are ignored.
- On Apache 2.4 a line must carry ModSecurity's own module tag (`security2` or `security3`).
- Lines that another module tags, such as PHP or CGI output, and LiteSpeed PHP stderr lines are never ModSecurity events, even when their text holds a ModSecurity message.
- A LiteSpeed line must have its standard header, with the connection field directly before `[MODSEC]`.

### Where the client address comes from

ModSecurity error-log detections take the client address only from the structured prefix before `ModSecurity:` or `[MODSEC]`. Fields later in the same record cannot supply a client address.

| Log format | IPv6 handling |
|------------|---------------|
| Apache's module-qualified error prefix, including `[:error]` | The client field is `address:port`. For an unbracketed IPv6 address CSM treats the number after the last colon as the connection port, not as part of the address. |
| Legacy Apache and libmodsecurity client fields | They keep the complete IPv6 address. |
| Bracketed addresses with a port | Accepted. |
| Custom Apache logs | They must retain the module field to distinguish unbracketed IPv6 addresses with ports from bare addresses. |
| LiteSpeed IPv6 connection formats | Unsupported. Events keep an unknown client and cannot trigger an IP escalation. |

The Web UI uses the finding's recorded source address. For older findings it falls back to the raw log, reading the prefix only. It leaves the client unknown when neither is available.

### Apache 2.2-style headers

Apache 2.2-style headers without a module tag remain accepted for compatibility. They cannot distinguish ModSecurity output from a hosted site's message that starts with the same marker, so false alerts and visitor escalation remain possible with that format. Use module-tagged Apache logs to separate writers.

### File-based records are not authenticated

Header validation does not authenticate file-based records. Nginx can write literal line breaks from decoded filenames into its error log, which lets request text create an entire apparent record on a new line.

File-based real-time escalation and scheduled error-log scans remain exposed to that case. Native ModSecurity audit logs provide transaction framing for scheduled scans. Fixing real-time ingestion requires a source that preserves authenticated record boundaries rather than splitting arbitrary log bytes into lines.

### Scheduled audit scans

Scheduled audit scans read these formats:

- Native serial logs and concurrent indexes from ModSecurity 2 and libmodsecurity 3.
- libmodsecurity 3 JSON logs.

Counts use the recorded client address and the denial action or response status. Request and response content cannot select another client or cancel another client's counts. The `web_server.modsec_audit_logs` setting selects the candidate logs.

Scheduled scans honor the same [escalation exclusions](#default-escalation-exclusions) as the live monitor when the log identifies the denying rule. A concurrent index or a status code alone cannot identify the rule. Denials with missing or ambiguous rule information still count.

Only complete transactions within the recent line window contribute to these counts.

- The first scan, and scans after log rotation, read from the file's start to establish transaction boundaries.
- Later scans resume from the saved position.
- Large existing logs can take longer on the first scan.
- Memory use stays bounded, and incomplete writes wait for the next scan.

### Scanning error-log records instead

To scan error-log records, include the source in the `web_server.modsec_audit_logs` candidate list and identify it with `modsec_error_log` or `web_server.error_logs`. Detected platform error logs are also recognized.

- These sources count only messages starting with `Access denied with code` after the module marker.
- Request text cannot switch their interpretation to an audit index or suppress a denial.
- Other audit candidates accept native audit records only.
- Custom error-log candidates must be identified this way when upgrading.
- Changing a source's type restarts its scan, so earlier counts cannot carry across formats.

### How CSM tells a deny from a warning

LiteSpeed logs every rule match as `triggered!`, whether or not the rule denied the request. CSM therefore looks up each rule's action in the installed rule files. Apache logs say whether a request was denied and do not need the lookup.

On cPanel, LiteSpeed can also write an Apache-format record for the same match. CSM uses the Apache action and site when the two records have the same logged client and rule and closely matching server timestamps. It keeps unpaired notices, including on mixed-format logs. If a pair cannot be identified, both records go through normal processing.

On cPanel, a finding shows the account associated with the requested hostname when CSM can resolve it. History and timeline searches use the recorded site account. An unknown hostname leaves the account empty. Web attack incidents and escalation use the source address. A request without an identifiable source stays in finding history.

A rule whose action is `block` does what the `SecDefaultAction` for its phase says, and `pass` when there is none, as in ModSecurity. OWASP CRS in anomaly scoring mode sets `pass`, so its detection rules count as warnings, not denies.

CSM does not follow `Include` order. A `SecDefaultAction` applies to the rules in its own directory and below, so a vendor pack's setup file governs that pack and no other.

CSM reads rule IDs, phases and actions from the rule's action argument. Text inside an operator, message or log data cannot override them. Explicit disruptive actions take precedence over inherited `block` actions.

When setup files in the applicable directory cannot be read or parsed:

- Inherited `block` actions remain blocking until CSM can resolve them.
- Explicit actions are still usable.
- Rules without a disruptive action remain unknown.

### How CSM walks rule directories

The directory walk follows symlinked packs and rule directories. Defaults follow the configured directory layout, including nested overrides. Directory cycles are reported as incomplete reads and prevent caching the result.

### Rule-action registry refresh

CSM checks the rule-action registry every five minutes and rebuilds it when rule or setup file contents change.

- Read failures leave the build uncached, so the next check retries.
- Files that were read in full but exceeded the parser's line limit are reported, without forcing unchanged files to be parsed again.
- Rules appended after parsing reaches the end of a file are picked up on the next check.

### Regression test for Apache ModSecurity v2

For Apache ModSecurity v2 regression validation, run `python3 scripts/test-litespeed-modsec.py` in a disposable Debian Linux environment with `apache2`, `libapache2-mod-security2`, `libapache2-mod-php`, and `python3` installed. For ModSecurity 3, add `--nginx` in an environment with `nginx`, its ModSecurity module, the PHP command line and `python3`. Use `--conf` to test the rules file CSM installed.

The test loads the complete shipped configuration and exercises HTTP requests through the actual engine and PHP parser. It shortens the time of the request limits to a few seconds. It does not establish LiteSpeed runtime compatibility. Verify changed rules on the supported LiteSpeed engine before deployment.
