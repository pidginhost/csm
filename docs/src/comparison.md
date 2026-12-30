# How CSM compares

This page compares CSM with the tools a web hosting admin is most likely to weigh it against: Imunify360, BitNinja, CSF/LFD, Fail2ban with ClamAV and Linux Malware Detect, and CrowdSec.

How to read it:

- Every claim about another product comes from that product's own documentation or website, read on 2026-12-10. The links are in [Sources](#sources).
- Products change. When this page and a vendor's documentation disagree, the vendor is right. Please [open an issue](https://github.com/pidginhost/csm/issues) so the page gets fixed.
- It compares features, not detection quality. No public, repeatable test covers all of these tools, so this page makes no detection-rate claims.
- The rows include the places where CSM is the weaker choice. See [Where the others are stronger](#where-the-others-are-stronger).

## At a glance

| | CSM | Imunify360 | BitNinja | CSF/LFD | Fail2ban + ClamAV/LMD | CrowdSec |
|---|---|---|---|---|---|---|
| Open source | Yes, AGPL-3.0-or-later | No | No | Yes, GPLv3 | Yes, GPL | Engine yes (MIT), console no |
| Cost | Free. Paid support is optional | Paid per server, from $12 a month | Paid per server. Free tier for a small VPS | Free | Free | Engine free. Console plans and larger blocklists are paid |
| Real-time malware scanning | Yes | Yes | Yes | No | Yes | No |
| CMS database scanning | Yes, 6 CMSs in supported account layouts | Yes, 3 CMSs | Yes, 2 CMSs | No | No | No |
| Web application firewall | Yes, own ModSecurity rules on Apache and Nginx. On LiteSpeed only with cPanel | Yes, own ModSecurity rules | Yes, own proxy | No | No | Yes |
| Firewall and brute-force blocking | Yes | Yes | Yes | Yes | Bans only | Bans only |
| Outbound spam and hacked mailboxes | Yes | SMTP port control. Mail filtering is an add-on | Detects, does not act on the account | SMTP port control and alerts. Optional blocks by sending address | No | No |
| Inbound spam filter | Optional, through rspamd | Add-on, cPanel only | No | No | No | No |
| PHP run-time protection | Limited, through PHP Shield | Yes | No | No | No | No |
| Live kernel patching | No | Yes, through KernelCare | No | No | No | No |
| Shared attacker reputation | Public feeds. Opt-in central database, in active development | Yes, built in | Yes, built in | Public blocklists | No | Yes, built in |
| Runs without a vendor account or cloud | Yes | No | No | Yes | Yes | Yes, with fewer features |
| ARM64 | Yes | No | No | Yes | Yes | Yes |
| One console for many servers | No | View only | Yes | No | No | Yes |
| Vendor support | Optional, paid | Included, 24/7 | Included | None | Community | Community. Paid plans add support |

## The tools in one paragraph each

**CSM** is one open source Go daemon. It watches files, logins, web traffic, mail and processes, scans CMS files and databases, and responds through nftables, quarantine and mail controls. Its state, Web UI and API live on the host. It is the youngest project on this page.

**Imunify360** is CloudLinux's commercial security suite for hosting servers. It combines a malware scanner with automatic cleanup, a ModSecurity ruleset, a firewall, run-time PHP protection and a reputation network. It is the most complete paid suite here and the usual default on cPanel.

**BitNinja** is a commercial suite managed from the vendor's cloud console. It combines a malware scanner, its own WAF proxy, IP reputation with a CAPTCHA for false positives, and log analysis.

**CSF/LFD** is the firewall and login failure daemon most cPanel admins grew up with. Its author closed down on 2025-08-31 and released CSF under GPLv3. cPanel now maintains a fork for cPanel servers with security and stability fixes only, and community forks continue it elsewhere. The malware scanner that many paired with it, cxs, was commercial and receives no more updates.

**Fail2ban with ClamAV and Linux Malware Detect** is the free stack that admins assemble by hand. Fail2ban bans addresses from log lines, ClamAV is a general antivirus engine, and Linux Malware Detect adds hosting-focused signatures, inotify monitoring and quarantine. Each part is maintained and each is configured separately.

**CrowdSec** is an open source engine that reads logs, detects attack patterns and bans addresses through separate remediation components. It includes a WAF component and a community blocklist fed by more than 300,000 engines (vendor figure). It does not scan files, databases or mail content.

## Malware in files and databases

| | Real-time file scanning | Automatic cleanup | Database scanning |
|---|---|---|---|
| CSM | Watches for changes with fanotify. Scans with YAML signatures and optional YARA-X rules | Restorable quarantine. Optional cleanup backs up PHP and `.htaccess` files before removing supported injections | WordPress, Joomla, Drupal, Magento, OpenCart and PrestaShop in [supported account layouts](detection-deep.md#platform-support). Cleanup covers WordPress only. Cleaned options and dropped database objects are backed up first. Deleted spam posts are not |
| Imunify360 | fanotify, with an inotify fallback. Part of the analysis runs in the vendor's cloud | On by default. Removes the injected code and keeps the file, with an option to restore from backup | WordPress, Joomla and Magento 2 |
| BitNinja | auditd or inotify | Quarantine. Cleaning injected files needs an extra setting | WordPress and Joomla on MySQL. Off by default |
| CSF/LFD | None | None | None |
| ClamAV and LMD | LMD watches with inotify and scans in batches. ClamAV has fanotify on-access scanning | LMD can quarantine and has cleaner rules for some injections. Both are off by default | None |
| CrowdSec | None | None | None |

CSM also analyzes PHP and JavaScript data flow during [scheduled deep scans](detection-deep.md).

CSM, Imunify360 and BitNinja all ship their own signatures. This page does not rank them, for the reason given at the top. Imunify360 has a dedicated malware research team and years of data from a very large install base, and that matters for signature quality.

## Web application firewall and patching

- **CSM** ships its own ModSecurity rules. They cover virtual patches for exploited WordPress plugin CVEs, webshell and exploit-tool requests, PHP execution in upload directories, access to `wp-config.php` and `.env` files, and, with Apache on cPanel, rate limits for login, XML-RPC and REST batch floods. CSM installs the rules on Apache and Nginx where ModSecurity is in use, and on LiteSpeed under cPanel. It can reload the web server when they change, and you can switch each rule on or off in the Web UI. On cPanel, it also reports sites with ModSecurity disabled. On every platform, CSM reads ModSecurity events on Apache, Nginx and LiteSpeed, and repeated denies can trigger an IP block when automatic blocking is enabled. The limits: the rule set is targeted, not a general one, so keep OWASP CRS or a vendor ruleset next to it. The ModSecurity engine comes with the web server, not with CSM. Outside cPanel, CSM does not install its rules on LiteSpeed. CSM also flags known-vulnerable WordPress plugins. Separately, it can deny web access to exposed files on servers that honor its reversible `.htaccess` rules.
- **Imunify360** ships its own ModSecurity ruleset for Apache, LiteSpeed and Nginx, plus WebShield, which challenges suspicious visitors from a web server module (the default on cPanel with Apache) or from a reverse proxy. A WordPress plugin adds virtual patches for vulnerable plugins, themes and WordPress core. Imunify Patch, a separate subscription, patches vulnerable CMS files on disk.
- **BitNinja** runs WAF Pro, its own proxy in front of the web server, so it does not depend on Apache, Nginx or LiteSpeed. A separate module can patch vulnerable CMS files on disk.
- **CrowdSec** has an AppSec component with virtual patching rules and support for ModSecurity rules, including OWASP CRS. It works through its Nginx, OpenResty, Apache, HAProxy, Traefik and Envoy Gateway components, and through a WordPress plugin that checks requests handled by WordPress. LiteSpeed is not on that list.
- **CSF/LFD** and **Fail2ban** have no WAF. Both can ban addresses that show up in ModSecurity logs.

## Firewall, brute force and challenges

| | Firewall | Brute-force sources | Challenge instead of a block |
|---|---|---|---|
| CSM | Manages nftables ports, GeoIP rules, subnets and timed blocks. Settings can be applied with a rollback timer | SSH via PAM, FTP, SMTP, IMAP and POP, cPanel/WHM API authentication, WordPress, Joomla and phpMyAdmin logins | Proof-of-work page, with an optional CAPTCHA fallback |
| Imunify360 | iptables. Ports, countries, allow and block lists | SSH and FTP through PAM, IMAP and POP, panel and WordPress logins | JavaScript challenge for greylisted addresses |
| BitNinja | iptables and ipset, with nftables support added in 2026. Countries, port honeypots | SSH, FTP, mail, MySQL, cPanel and CMS logins. The vendor documents the Exim, Postfix, Dovecot and Pure-FTPd rules as off by default | CAPTCHA that lets a visitor delist their own address |
| CSF/LFD | iptables front end. Ports, countries, connection limits, port scan tracking, blocklists | SSH, FTP, mail, cPanel and WHM, and custom log patterns | Messenger page that explains the block, with an optional reCAPTCHA that lets a visitor unblock their own address |
| Fail2ban | Bans only, through nftables, iptables, firewalld and others. It does not manage the rest of the firewall | Any log with a filter. Stock filters cover SSH, mail, FTP, Apache and Nginx | None |
| CrowdSec | Bans only, through the firewall component (nftables, iptables, ipset, pf) | Hub collections for SSH, web servers, mail, FTP, WordPress and cPanel | CAPTCHA and a browser challenge in its web components |

Imunify360 can run next to CSF, and turns off its own port blocking, DoS protection and SMTP traffic manager when it does.

## Mail

- **CSM** detects mail login attacks. On cPanel with Exim, it also detects abusive PHP mail relays and suspicious forwarders. With response enabled, CSM can suspend a compromised mailbox or hold a cPanel account's outgoing mail. Optional attachment scanning uses ClamAV and YARA-X on the Exim spool. CSM configures inbound spam filtering through rspamd on cPanel/Exim and on Postfix hosts already wired to rspamd. Postfix with Dovecot gets login protection. On Stalwart, CSM can disable sign-in for a compromised account and supply an IP list to [Stalwart's own spam filter](antispam.md#stalwart-hosts).
- **Imunify360** protects mail logins and controls who may use the SMTP ports. Spam filtering is Imunify Email, a separate add-on that needs cPanel.
- **BitNinja** detects outbound spam from mail logs and reports it. It does not suspend or limit the account. With its WAF on, it can put a CAPTCHA in front of the domain that hosts the spam script, by hand or automatically. It has no inbound spam filter.
- **CSF/LFD** blocks mail login attacks, can restrict outgoing SMTP, and alerts on scripts and accounts that send a lot of mail. Options that are off by default can block the sending address or disable the script's directory.
- **Fail2ban** and **CrowdSec** ban addresses that attack mail logins or that the mail server keeps rejecting. Neither looks at mail content or at which account is sending.

## Shared reputation and the central abuse database

Imunify360, BitNinja and CrowdSec each run a reputation network fed by a very large installed base. This is where they are strongest. The table below compares what each network shares and how a server can respond to a listing.

CSM's central abuse database is running and under active development, so expect this section to change. See [Abuse reporting](threat-intel.md#abuse-reporting) for node setup.

How it works today:

- It is opt-in and off by default. A node enrolls with its own key, and the database operator approves it.
- The report body contains only the source IP, abuse class, count, and first and last observation times. Signed request headers carry the node ID and key ID.
- The classes are brute force, credential stuffing, PHP mail relays, outbound connections to bad networks, spam sources, and web attacks. Nodes do not report PHP mail relays at present.
- The database scores addresses and publishes a signed list. An address is listed only when independent, trusted nodes report it. Reports from one node are not enough, however many it sends, unless that node is a honeypot run by the database operator.
- The daemon verifies the list with the public key supplied at enrollment. The published [format 2 specification](protocol-v2.md) describes short-lived signing keys certified by a root key and an offline recovery root. The daemon still uses format 1.
- The database never orders a block. It publishes scores and abuse classes, and each node decides.
- An enrolled node can pull the list without sending reports or taking action. A challenge or block requires a qualifying local finding against the same address. Under the block policy, lower scores take the challenge path. A live block also requires automatic IP blocking with dry run off. See [Acting on the central list](threat-intel.md#acting-on-the-central-list).
- The database operator can delist an address, and it leaves the next published list.
- The format 2 specification includes test vectors, so anyone can review or reimplement a node. The service itself is not open source.

| | CSM central abuse database | CrowdSec | Imunify360 | BitNinja |
|---|---|---|---|---|
| Joining | Opt-in. The operator approves each node | On by default. Sharing can be turned off, which shrinks the blocklist you receive | Part of the product | Part of the product |
| What leaves the server | Source IP, abuse class, count and times. Signed requests include the node ID and key ID | Attacker address, scenario name and version, time, machine ID. Also the list of enabled scenarios and the versions of its engines and components | Security events and server data, including domains, URIs and request data. Suspicious files are uploaded by default | Incident logs, server statistics, Linux usernames and, by default, the subject and sender of emails. See the vendor's data policy |
| What a listing does | No action, or a challenge or block with local attack evidence | Ban or CAPTCHA through the remediation components | Block across the network | Block list or challenge list |
| Free list size | One list, no tiers | 3,000 addresses, or 15,000 for servers that share. Up to 60,000 on paid plans | Paid product | Paid product |
| Network size | Small and new | More than 300,000 engines (vendor figure) | More than 57 million domains (vendor figure) | More than 100 million listed addresses (vendor figure) |
| Service code | Closed. Protocol published | Closed | Closed | Closed |

Today the CSM database sees far fewer attackers than the three vendor networks. CSM can use other reputation sources alongside the central list. It reads the free Spamhaus DROP, blocklist.de and CINS Army feeds. Operators can also enable AbuseIPDB lookups with an API key.

## Where your data goes

- **CSM** keeps its state on the host. Local monitoring runs without a vendor account or cloud connection. CSM refreshes public threat feeds and, by default, crawler IP ranges. By default it also checks GitHub for new CSM releases and asks WordPress.org about installed core versions and plugins. When it finds a weak mailbox password, it looks up breach counts at Have I Been Pwned with a short hash prefix. Other connections include rule updates, GeoIP updates with a free MaxMind account, AbuseIPDB lookups, remote alerts and opt-in abuse reporting.
- **CSF/LFD**, **Fail2ban**, **ClamAV** and **LMD** run locally and download signatures or blocklists.
- **CrowdSec** analyzes logs locally and sends attack metadata to its central API. It keeps detecting and banning with the central API turned off, without the community blocklist and console.
- **Imunify360** needs a license registered with the vendor, and its cloud features need the connection. Its license agreement lists the server data it may collect.
- **BitNinja** is configured from the vendor's cloud console. Settings in the console overwrite changes made on the server.

## Platforms

| | Operating systems | Control panels | CPU |
|---|---|---|---|
| CSM | Version 8 or later of AlmaLinux, Rocky, RHEL, CloudLinux or CentOS Stream. Ubuntu 20.04+ and Debian 11+ | Deepest on cPanel/WHM. Plesk and DirectAdmin paths are detected. No panel is a supported target | x86_64 and ARM64 |
| Imunify360 | CentOS and RHEL 7 to 9, CloudLinux 7 to 10, AlmaLinux and Rocky 8 to 10, Ubuntu, Debian | cPanel, Plesk, DirectAdmin and others, each with a plugin. Stand-alone mode needs manual integration | x86_64 only |
| BitNinja | CentOS, CloudLinux and RHEL 7+, AlmaLinux and Rocky 8+, Debian 8+, Ubuntu 16.04+ | Panel independent. Plugins for cPanel/WHM, Plesk and others | x86_64 only |
| CSF/LFD | cPanel fork: cPanel servers only. Community forks: most Linux distributions | cPanel, DirectAdmin, Webmin and others, depending on the fork | Any |
| Fail2ban, ClamAV, LMD | Fail2ban and ClamAV are packaged by most distributions. LMD has its own installer | LMD detects common panel paths | Any |
| CrowdSec | Linux, FreeBSD, Windows, containers | WHM plugin, last released in 2024 | x86_64 and ARM |

## Running it

| | Interface | Many servers | Support |
|---|---|---|---|
| CSM | Built-in Web UI, CLI, HTTPS API, Prometheus metrics, audit log for a SIEM. A WHM link on cPanel | No central console. Each host has its own UI and API | Commercial support from PidginHost, optional |
| Imunify360 | Plugins inside the panel, with views for the admin and for each hosting customer. CLI | Multi-server dashboard and a hosted portal (public beta), both for viewing. IP allow and block lists can apply to a group of servers | 24/7 vendor support in every plan |
| BitNinja | Cloud console, CLI, REST API, panel plugins | Yes, with settings per account, server group or server | Chat, tickets and email |
| CSF/LFD | Panel UI and CLI | Cluster mode shares blocks between your own servers | None. The cPanel fork ships fixes without configuration support |
| Fail2ban, ClamAV, LMD | CLI and config files | No | Community |
| CrowdSec | CLI and hosted console | Yes. Engines can share one local API, and the console shows all of them | Community forum. Paid plans add support |

## Where the others are stronger

- **Reputation network size.** Imunify360, BitNinja and CrowdSec see attacks across a very large number of servers. CSM's central database is new and small.
- **Imunify360 run-time PHP protection.** Proactive Defense analyzes what a PHP script does while it runs and can stop it. CSM's PHP Shield can block web requests that execute PHP from configured locations, including WordPress uploads and temporary directories. It checks directly requested scripts under `wp-content` for web shell patterns. It does not follow what a script does while it runs, and it does not see code injected into files that WordPress loads itself. See [what PHP Shield inspects](auto-response.md#what-php-shield-inspects).
- **Imunify360 kernel patching.** It offers KernelCare live kernel patching. CSM does not patch kernels. It audits the kernel, recognizes KernelCare patches and applies mitigations for specific CVEs.
- **A general WAF ruleset.** Imunify360, BitNinja and CrowdSec each ship one. CSM does not. On Apache, Nginx and LiteSpeed it works with the ruleset the host already runs, such as OWASP CRS, and blocks addresses that keep getting denied. CSM installs its own targeted rules on Apache and Nginx with ModSecurity, and on LiteSpeed only under cPanel.
- **A view for hosting customers.** Imunify360 shows each customer their own findings inside the panel. CSM's Web UI is for the server admin.
- **One console for a fleet.** BitNinja and CrowdSec manage many servers from one place. CSM exposes an API, metrics and logs per host and leaves the fleet view to your own tooling. A [read-only console](design/fleet-console.md) is planned.
- **Track record and support.** Imunify360 and BitNinja have years of production use on many servers, research teams and support desks. CSM is the youngest project here and comes from one company, PidginHost, which develops and supports it.
- **Reach beyond Linux hosting.** CrowdSec runs on FreeBSD, Windows and Kubernetes and has a hub with hundreds of community detection scenarios. Its MIT license is also more permissive than AGPL.
- **Simplicity.** Fail2ban and CSF are small, well understood and available everywhere. If all you need is to ban addresses after failed logins, they are enough.

## Where CSM is different

- **One daemon for the whole hosting server.** CSM monitors files, CMS databases, logins, web traffic, mail, processes and the firewall. It groups related findings by [incident kind and correlation key](incidents.md). Failed mailbox logins group by attacker IP. Evidence of abuse after login can open a mailbox takeover incident.
- **Open source and self-hosted.** The daemon is public under AGPL-3.0-or-later. Releases and remote signature rule updates are signed. Local monitoring needs no vendor account. There is no license tier by number of hosting accounts.
- **Mail is part of the product.** CSM can respond to outbound abuse at the account level on cPanel. It integrates with a separately installed rspamd for inbound filtering on cPanel/Exim and Postfix.
- **Careful by default.** Auto-response is off by default. Automatic IP blocks start in dry run. [Observe mode](observe-mode.md) records findings and sends alerts while disabling automatic remediation. Operators can restore quarantined files, restore cleaned WordPress options and dropped database objects from their backups, reverse exposed-file patches, and apply firewall settings with a rollback timer.
- **Local control over shared reputation.** Reports are minimal, lists are signed, and central data alone never blocks.
- **Modern platform support.** Native nftables, ARM64, BPF telemetry where the kernel supports it, and hosts without a control panel.

## Which one to pick

- You want one supported commercial suite on cPanel, with run-time PHP protection, kernel patching and a customer-facing view: **Imunify360**.
- You want a commercial suite managed from one cloud console across many servers: **BitNinja**.
- You want an open source, self-hosted monitor that covers malware, mail, logins and the firewall on a hosting server, and you are comfortable operating it yourself or with PidginHost support: **CSM**.
- You mainly want to ban attacking addresses on many kinds of systems, with a large community blocklist: **CrowdSec**. It also runs well next to a malware scanner.
- For login bans alone, consider **CSF/LFD** or **Fail2ban**. If you also need a firewall front end, choose **CSF/LFD**.

## Sources

Read on 2026-12-10.

- Imunify360: [documentation](https://docs.imunify360.com/), [installation requirements](https://docs.imunify360.com/installation/), [features](https://docs.imunify360.com/features/), [CSF integration](https://docs.imunify360.com/ids_integration/), [Imunify Email](https://docs.imunify360.com/email/), [end-user interface](https://docs.imunify360.com/user_interface/), [configuration file](https://docs.imunify360.com/config_file_description/), [pricing](https://imunify360.com/pricing/), [license agreement](https://imunify360.com/legal/eula/)
- BitNinja: [documentation](https://doc.bitninja.io/), [system requirements](https://doc.bitninja.io/docs/Installation/system_requirements), [malware detection](https://doc.bitninja.io/docs/Modules/malware-detection), [database scanner](https://doc.bitninja.io/docs/Modules/SQLCleaning), [WAF Pro](https://doc.bitninja.io/docs/Modules/waf-pro), [spam detection](https://doc.bitninja.io/docs/Modules/Spam_detection), [cloud configuration](https://doc.bitninja.io/docs/Cloudconfig), [server data policy](https://doc.bitninja.io/docs/Data%20policy/server_data), [pricing](https://bitninja.com/pricing/)
- CSF/LFD: [cPanel on the end of ConfigServer](https://www.cpanel.net/blog/products/the-end-of-configserver/), [cPanel fork](https://github.com/cpanel/cpanel-csf), [community fork](https://github.com/Aetherinox/csf-firewall)
- Fail2ban: [repository](https://github.com/fail2ban/fail2ban)
- ClamAV: [documentation](https://docs.clamav.net/), [on-access scanning](https://docs.clamav.net/manual/OnAccess.html)
- Linux Malware Detect: [repository](https://github.com/rfxn/linux-malware-detect), [project page](https://www.rfxn.com/projects/linux-malware-detect)
- CrowdSec: [documentation](https://docs.crowdsec.net/), [central API](https://docs.crowdsec.net/docs/next/central_api/intro), [community blocklist](https://docs.crowdsec.net/docs/next/central_api/community_blocklist/), [application security component](https://docs.crowdsec.net/docs/next/appsec/intro), [network data](https://www.crowdsec.net/our-data), [pricing](https://www.crowdsec.net/pricing)
