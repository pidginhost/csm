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
| Open source | Yes, AGPL-3.0 | No | No | Yes, GPLv3 | Yes, GPL | Engine yes (MIT), console no |
| Cost | Free. Paid support is optional | Paid per server, from $12 a month | Paid per server. Free tier for a small VPS | Free | Free | Engine free. Console plans and larger blocklists are paid |
| Real-time malware scanning | Yes | Yes | Yes | No | Yes | No |
| CMS database scanning | Yes, 6 CMSs | Yes, 3 CMSs | Yes, 2 CMSs | No | No | No |
| Web application firewall | No. Works with ModSecurity | Yes, own ModSecurity rules | Yes, own proxy | No | No | Yes |
| Firewall and brute-force blocking | Yes | Yes | Yes | Yes | Bans only | Bans only |
| Outbound spam and hacked mailboxes | Yes | SMTP port control. Mail filtering is an add-on | Detects, does not act on the account | SMTP port control and alerts | No | No |
| Inbound spam filter | Yes, through rspamd | Add-on, cPanel only | No | No | No | No |
| PHP run-time protection | Partial | Yes | No | No | No | No |
| Live kernel patching | No | Yes, through KernelCare | No | No | No | No |
| Shared attacker reputation | Opt-in, in active development | Yes, built in | Yes, built in | Public blocklists | No | Yes, built in |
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
| CSM | fanotify, with YAML and YARA-X signatures and PHP and JavaScript data-flow analysis | Quarantine with restore. Cleans injected PHP and `.htaccess` and keeps a backup | WordPress, Joomla, Drupal, Magento, OpenCart and PrestaShop. Supported cleanup is reversible |
| Imunify360 | fanotify, with an inotify fallback. Part of the analysis runs in the vendor's cloud | On by default. Removes the injected code and keeps the file, with an option to restore from backup | WordPress, Joomla and Magento 2 |
| BitNinja | auditd or inotify | Quarantine. Cleaning injected files needs an extra setting | WordPress and Joomla on MySQL. Off by default |
| CSF/LFD | None | None | None |
| ClamAV and LMD | LMD watches with inotify and scans in batches. ClamAV has fanotify on-access scanning | LMD quarantines and has cleaner rules for some injections | None |
| CrowdSec | None | None | None |

CSM, Imunify360 and BitNinja all ship their own signatures. This page does not rank them, for the reason given at the top. Imunify360 has a dedicated malware research team and years of data from a very large install base, and that matters for signature quality.

## Web application firewall and patching

- **CSM** is not a WAF. It reads ModSecurity events on every supported web server, blocks addresses that keep hitting deny rules, and reports sites where the engine is switched off. On cPanel it also adds its own ModSecurity rules for exploited CVEs. You still need ModSecurity and a general ruleset such as OWASP CRS. Separately, CSM lists known-vulnerable plugins and can apply reversible virtual patches that deny access to exposed files.
- **Imunify360** ships its own ModSecurity ruleset for Apache, LiteSpeed and Nginx, plus WebShield, a proxy that challenges suspicious visitors. A WordPress plugin adds virtual patches for vulnerable plugins.
- **BitNinja** runs WAF Pro, its own proxy in front of the web server, so it does not depend on Apache, Nginx or LiteSpeed. A separate module can patch vulnerable CMS files on disk.
- **CrowdSec** has an AppSec component with virtual patching rules and support for ModSecurity rules, including OWASP CRS. It works through its Nginx, Apache, HAProxy and Traefik components. LiteSpeed is not on that list.
- **CSF/LFD** and **Fail2ban** have no WAF. Both can ban addresses that show up in ModSecurity logs.

## Firewall, brute force and challenges

| | Firewall | Brute-force sources | Challenge instead of a block |
|---|---|---|---|
| CSM | Manages nftables directly: ports, GeoIP, subnets, timed blocks, and changes that roll back unless confirmed | SSH and PAM, FTP, SMTP, IMAP and POP, cPanel and WHM, WordPress and other web logins | Proof-of-work page, with an optional CAPTCHA fallback |
| Imunify360 | iptables. Ports, countries, allow and block lists | SSH and FTP through PAM, IMAP and POP, panel and WordPress logins | JavaScript challenge for greylisted addresses |
| BitNinja | iptables and ipset, with nftables support added in 2026. Countries, port honeypots | SSH, FTP, mail, MySQL, cPanel and CMS logins | CAPTCHA that lets a visitor delist their own address |
| CSF/LFD | iptables front end. Ports, countries, connection limits, port scan tracking, blocklists | SSH, FTP, mail, cPanel and WHM, and custom log patterns | Messenger page that explains the block |
| Fail2ban | Bans only, through nftables, iptables, firewalld and others. It does not manage the rest of the firewall | Any log with a filter. Stock filters cover SSH, mail, FTP, Apache and Nginx | None |
| CrowdSec | Bans only, through the firewall component (nftables, iptables, ipset, pf) | Hub collections for SSH, web servers, mail, FTP, WordPress and cPanel | CAPTCHA and a browser challenge in its web components |

Imunify360 can run next to CSF, and turns off its own port blocking, DoS protection and SMTP traffic manager when it does.

## Mail

- **CSM** covers both directions. Outbound: it detects mailbox brute force and password sprays, PHP scripts and website forms that relay spam, and suspicious forwarders, then blocks the source, suspends the mailbox or holds the account's mail. Inbound: it configures rspamd for spam filtering and scans attachments with ClamAV and YARA-X. cPanel with Exim gets the full set. Postfix with Dovecot gets login protection and optional rspamd filtering.
- **Imunify360** protects mail logins and controls who may use the SMTP ports. Spam filtering is Imunify Email, a separate add-on that needs cPanel.
- **BitNinja** detects outbound spam from mail logs and reports it. It does not suspend or limit the account. It has no inbound spam filter.
- **CSF/LFD** blocks mail login attacks, can restrict outgoing SMTP, and alerts on scripts and accounts that send a lot of mail.
- **Fail2ban** and **CrowdSec** ban addresses that attack mail logins or that the mail server keeps rejecting. Neither looks at mail content or at which account is sending.

## Shared reputation and the central abuse database

Imunify360, BitNinja and CrowdSec each run a network where one server's attacker becomes every server's blocked address. This is where they are strongest, because the value grows with the number of servers.

CSM's answer is the central abuse database. It is running, and it is still under active development, so this section will change. The current details are in [Abuse reporting](threat-intel.md#abuse-reporting) and in the [protocol specification](protocol-v2.md).

How it works today:

- It is opt-in and off by default. A node enrolls with its own key, and the database operator approves it.
- A report carries only the attacker's address, an abuse class, a count and the times. It never carries hostnames, accounts, mailboxes or file paths.
- The classes are brute force, credential stuffing, PHP mail relays, outbound connections to bad networks, and spam sources.
- The database scores addresses and publishes a signed list. An address is listed only when independent, trusted nodes report it. Reports from one node are not enough, however many it sends, unless that node is a honeypot run by the database operator.
- Nodes verify the signature before they use a list. Format 2 of the protocol adds short-lived signing keys certified by a root key, with a second, offline root for recovery. It is published, and CSM support for it is being added in stages.
- The database never orders a block. A node acts on a listed address only after it has seen an attack from that address itself, and then it challenges or blocks, as configured. Central data alone never blocks.
- The database operator can delist an address, and it leaves the next published list.
- The protocol is published with test vectors, so anyone can review or reimplement a node. The service itself is not open source.

| | CSM central abuse database | CrowdSec | Imunify360 | BitNinja |
|---|---|---|---|---|
| Joining | Opt-in. The operator approves each node | On by default. Sharing can be turned off, which shrinks the blocklist you receive | Part of the product | Part of the product |
| What leaves the server | Attacker address, abuse class, count, times | Attacker address, scenario name and version, time, machine ID | Security events and server data, including domains, URIs and request data. Suspicious files are uploaded by default | Incident logs and server statistics. See the vendor's data policy |
| What a listing does | Challenge or block, only after a local attack from the same address | Ban or CAPTCHA through the remediation components | Block across the network | Block list or challenge list |
| Free list size | One list, no tiers | 3,000 addresses, or 15,000 for servers that share. Up to 60,000 on paid plans | Paid product | Paid product |
| Network size | Small and new | More than 300,000 engines (vendor figure) | More than 57 million domains (vendor figure) | More than 100 million listed addresses (vendor figure) |
| Service code | Closed. Protocol published | Closed | Closed | Closed |

What this means in practice: today the CSM database sees far fewer attackers than the three commercial networks. It is built so that a small or hostile group of reporters cannot turn it against legitimate addresses, and so that a node never trusts it blindly. Until it grows, CSM also reads the free public feeds (Spamhaus DROP, blocklist.de, CINS Army) and, with a key, AbuseIPDB.

## Where your data goes

- **CSM** keeps its state on the host. Nothing depends on a cloud service. Outbound connections are optional and listed in the configuration: rule and GeoIP updates, public threat feeds, AbuseIPDB lookups, alerts, and abuse reports if you turn them on.
- **CSF/LFD**, **Fail2ban**, **ClamAV** and **LMD** run locally and download signatures or blocklists.
- **CrowdSec** analyzes logs locally and sends attack metadata to its central API. It keeps detecting and banning with the central API turned off, without the community blocklist and console.
- **Imunify360** needs a license registered with the vendor, and its cloud features need the connection. Its license agreement lists the server data it may collect.
- **BitNinja** is configured from the vendor's cloud console. Settings in the console overwrite changes made on the server.

## Platforms

| | Operating systems | Control panels | CPU |
|---|---|---|---|
| CSM | AlmaLinux, Rocky, RHEL, CloudLinux, CentOS Stream 8+, Ubuntu 20.04+, Debian 11+ | Deepest on cPanel/WHM. Plesk and DirectAdmin paths are detected. No panel is a supported target | x86_64 and ARM64 |
| Imunify360 | CentOS and RHEL 7 to 9, CloudLinux 7 to 10, AlmaLinux and Rocky 8 to 10, Ubuntu, Debian | cPanel, Plesk, DirectAdmin and others, each with a plugin. Stand-alone mode needs manual integration | x86_64 only |
| BitNinja | CentOS, CloudLinux and RHEL 7+, AlmaLinux and Rocky 8+, Debian 8+, Ubuntu 16.04+ | Panel independent. Plugins for cPanel/WHM, Plesk and others | x86_64 only |
| CSF/LFD | cPanel fork: cPanel servers only. Community forks: most Linux distributions | cPanel, DirectAdmin, Webmin and others, depending on the fork | Any |
| Fail2ban, ClamAV, LMD | Packaged by most distributions | LMD detects common panel paths | Any |
| CrowdSec | Linux, FreeBSD, Windows, containers | WHM plugin, last released in 2024 | x86_64 and ARM |

## Running it

| | Interface | Many servers | Support |
|---|---|---|---|
| CSM | Built-in Web UI, CLI, HTTPS API, Prometheus metrics, audit log for a SIEM. A WHM link on cPanel | No central console. Each host has its own UI and API | Commercial support from PidginHost, optional |
| Imunify360 | Plugins inside the panel, with views for the admin and for each hosting customer. CLI | Multi-server dashboard for viewing | 24/7 vendor support in every plan |
| BitNinja | Cloud console, CLI, REST API, panel plugins | Yes, with settings per account, server group or server | Chat, tickets and email |
| CSF/LFD | Panel UI and CLI | Cluster mode shares blocks between your own servers | None. The cPanel fork ships fixes without configuration support |
| Fail2ban, ClamAV, LMD | CLI and config files | No | Community |
| CrowdSec | CLI and hosted console | Yes. Engines can share one local API, and the console shows all of them | Community forum. Paid plans add support |

## Where the others are stronger

- **Reputation network size.** Imunify360, BitNinja and CrowdSec see attacks across a very large number of servers. CSM's central database is new and small.
- **Imunify360 run-time PHP protection.** Proactive Defense analyzes what a PHP script does while it runs and can stop it. CSM's PHP Shield is narrower: it blocks PHP execution from upload and temporary directories and inspects directly executed scripts for known dangerous patterns.
- **Imunify360 kernel patching.** It offers KernelCare live kernel patching. CSM does not patch kernels. It audits the kernel, recognizes KernelCare patches and applies mitigations for specific CVEs.
- **A WAF with its own ruleset.** Imunify360, BitNinja and CrowdSec each ship one. CSM relies on ModSecurity and the ruleset you install.
- **A view for hosting customers.** Imunify360 shows each customer their own findings inside the panel. CSM's Web UI is for the server admin.
- **One console for a fleet.** BitNinja and CrowdSec manage many servers from one place. CSM exposes an API, metrics and logs per host and leaves the fleet view to your own tooling.
- **Track record and support.** Imunify360 and BitNinja have years of production use on many servers, research teams and support desks. CSM is the youngest project here and comes from one company.
- **Reach beyond Linux hosting.** CrowdSec runs on FreeBSD, Windows and Kubernetes and has a hub with hundreds of community detection scenarios. Its MIT license is also more permissive than AGPL.
- **Simplicity.** Fail2ban and CSF are small, well understood and available everywhere. If all you need is to ban addresses after failed logins, they are enough.

## Where CSM is different

- **One daemon for the whole hosting server.** Files, CMS databases, logins, web traffic, mail in both directions, processes and the firewall are correlated in one place. A hacked mailbox, the script that abused it and the address behind it land in one incident.
- **Open source and self-hosted.** The code is public under AGPL-3.0, releases and rule updates are signed, and nothing needs a vendor account. There is no license tier by number of hosting accounts.
- **Mail is part of the product.** Outbound abuse detection with account-level response and inbound spam filtering are included, not an add-on.
- **Careful by default.** Auto-response starts off, blocking starts in dry run, and observe mode detects without changing the host. Quarantine, database cleanup, virtual patches and firewall changes can be undone.
- **A reputation network that the node does not have to trust.** Reports are minimal, lists are signed, and central data alone never blocks.
- **Modern platform support.** Native nftables, ARM64, BPF telemetry where the kernel supports it, and hosts without a control panel.

## Which one to pick

- You want one supported commercial suite on cPanel, with run-time PHP protection, kernel patching and a customer-facing view: **Imunify360**.
- You want a commercial suite managed from one cloud console across many servers: **BitNinja**.
- You want an open source, self-hosted monitor that covers malware, mail, logins and the firewall on a hosting server, and you are comfortable operating it yourself or with PidginHost support: **CSM**.
- You mainly want to ban attacking addresses on many kinds of systems, with a large community blocklist: **CrowdSec**. It also runs well next to a malware scanner.
- You only need a firewall front end and login blocking: **CSF/LFD** or **Fail2ban**.

## Sources

Read on 2026-12-10.

- Imunify360: [documentation](https://docs.imunify360.com/), [installation requirements](https://docs.imunify360.com/installation/), [features](https://docs.imunify360.com/features/), [CSF integration](https://docs.imunify360.com/ids_integration/), [Imunify Email](https://docs.imunify360.com/email/), [end-user interface](https://docs.imunify360.com/user_interface/), [configuration file](https://docs.imunify360.com/config_file_description/), [pricing](https://imunify360.com/pricing/), [license agreement](https://imunify360.com/legal/eula/)
- BitNinja: [documentation](https://doc.bitninja.io/), [system requirements](https://doc.bitninja.io/docs/Installation/system_requirements), [malware detection](https://doc.bitninja.io/docs/Modules/malware-detection), [database scanner](https://doc.bitninja.io/docs/Modules/SQLCleaning), [WAF Pro](https://doc.bitninja.io/docs/Modules/waf-pro), [spam detection](https://doc.bitninja.io/docs/Modules/Spam_detection), [cloud configuration](https://doc.bitninja.io/docs/Cloudconfig), [server data policy](https://doc.bitninja.io/docs/Data%20policy/server_data), [pricing](https://bitninja.com/pricing/)
- CSF/LFD: [cPanel on the end of ConfigServer](https://www.cpanel.net/blog/products/the-end-of-configserver/), [cPanel fork](https://github.com/cpanel/cpanel-csf), [community fork](https://github.com/Aetherinox/csf-firewall)
- Fail2ban: [repository](https://github.com/fail2ban/fail2ban)
- ClamAV: [documentation](https://docs.clamav.net/), [on-access scanning](https://docs.clamav.net/manual/OnAccess.html)
- Linux Malware Detect: [repository](https://github.com/rfxn/linux-malware-detect), [project page](https://www.rfxn.com/projects/linux-malware-detect)
- CrowdSec: [documentation](https://docs.crowdsec.net/), [central API](https://docs.crowdsec.net/docs/next/central_api/intro), [community blocklist](https://docs.crowdsec.net/docs/next/central_api/community_blocklist/), [application security component](https://docs.crowdsec.net/docs/next/appsec/intro), [network data](https://www.crowdsec.net/our-data), [pricing](https://www.crowdsec.net/pricing)
