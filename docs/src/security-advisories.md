# CSM Security Advisories

This page lists fixed security problems in CSM itself. It is separate from [Vulnerability Advisories](supply-chain-advisories.md), the feed that CSM uses to check third-party software on your sites.

To report a problem, follow the [security policy](https://github.com/pidginhost/csm/blob/main/SECURITY.md). Reports stay private until a fixed release is out.

| Reference | Severity | Affected versions | Fixed in | Problem |
|-----------|----------|-------------------|----------|---------|
| [CSM-2026-002](#csm-2026-002) | High | Before 4.5.0. First affected version unknown. | 4.5.0 | Account owners could change files outside their account |
| [CSM-2026-001](#csm-2026-001) | High | 2.7.0 to 3.43.0 | 4.0.0 | Web UI settings could lead to root access |

This index starts with these two entries and is not a full history. The [changelog](https://github.com/pidginhost/csm/blob/main/CHANGELOG.md) lists every security fix by release.

References are assigned by the CSM project and do not change. The project rates severity from the access an attacker needs and what they gain. No CVE or GitHub advisory ID is recorded for an entry unless it says so.

## CSM-2026-002

**File fixes and cleaning could change files outside an account**

| | |
|---|---|
| Published in the changelog | 2026-10-22 |
| Severity | High. An attacker needs control of a hosting account and a CSM fix or cleaning action on its files. CSM runs as root, so the change could reach files that the account cannot write. |
| Affected versions | Before 4.5.0. The first affected version is unknown. Treat every earlier release as affected. |
| Fixed version | 4.5.0 |
| Other IDs | None recorded |

**Impact:** an account owner could make CSM change files outside their account while it fixed or cleaned files.

**What to do:** upgrade every host to the latest release. No workaround is documented. The release notes do not describe a way to find past misuse.

Details: [4.5.0 changelog](https://github.com/pidginhost/csm/blob/main/docs/changelog/4.0-4.9.md#450---2026-10-22).

## CSM-2026-001

**Web UI settings could run commands or write files as root**

| | |
|---|---|
| Published in the changelog | 2026-09-24 |
| Severity | High. An attacker needs a signed-in Web UI session. That session could then run commands or write files as root. |
| Affected versions | 2.7.0 to 3.43.0. The Settings page first shipped in 2.7.0 with the ModSecurity reload command and file paths. Later releases added more of the affected settings. |
| Fixed version | 4.0.0 |
| Other IDs | None recorded |

**Impact:** a Web UI session could set the ModSecurity reload command, several file paths and environment variable names. Through them it could run commands or write files as root.

**What to do:**

1. Upgrade to the latest release. Version 4.0.0 changed API responses, so read its changelog and update API clients first.
2. Check the commands, file paths, sockets and environment variable names in `csm.yaml` and its drop-ins. Correct any value you did not set.
3. If you suspect misuse, treat the host as compromised at root level.

No workaround is documented for affected versions.

Details: [4.0.0 changelog](https://github.com/pidginhost/csm/blob/main/docs/changelog/4.0-4.9.md#400---2026-09-24).
