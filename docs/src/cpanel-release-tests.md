# cPanel release tests

A version tag needs one of two things: the licensed cPanel test server, or a recorded reason for releasing without it. With the server, the integration job restores it to a clean snapshot, installs a pinned earlier release, upgrades it to the candidate and tests the result.

The gate works like this:

- `release-preflight` runs before builds.
- Integration repeats the preflight before it touches any server.
- On a tag, publication depends on integration succeeding. Package registry publication, repository publication and releases cannot proceed on a result that covers only AlmaLinux and Ubuntu, unless the missing cPanel coverage was acknowledged with a recorded reason.
- Main-branch integration remains manual and skips cPanel unless you [ask for it](#running-the-cpanel-tests-on-main).

## The test server

The cPanel licence is bound to one IPv4 address and allows one account, so the test server is a long-lived host, not a fresh server per run. Each run that includes cPanel rolls it back to a clean snapshot instead. A rollback and boot takes about half a minute.

Two protected GitLab variables point at it:

- `INTEGRATION_CPANEL_SERVER` is the server ID.
- `INTEGRATION_CPANEL_SNAPSHOT` is the name of the clean snapshot.

Preflight requires both variables together, even when skipping cPanel. Cleanup still uses the server ID to protect the licensed host. When cPanel runs, preflight also checks the server ID, destroy protection, public IPv4 address and completed disk snapshot against the cloud inventory.

The rollback timeout defaults to 600 seconds. Set `CPANEL_ROLLBACK_TIMEOUT` to a positive decimal integer in seconds. An invalid value stops the job before it requests the rollback.

When cPanel is included, the job:

1. Rolls the server back to the snapshot.
2. Waits until its uptime is shorter than the time since the rollback request and Exim, Dovecot and cPanel are active. The old system keeps answering for a few seconds after a rollback is queued; its uptime predates the request, so it is never mistaken for the restored one.
3. Refreshes the cPanel licence and requires WHM to confirm that it is valid. A snapshot holds the licence file of the day it was taken, and that file expires within days. The job uses the [WHM licence status API](https://api.docs.cpanel.net/specifications/whm.openapi/license-management).

The `cpanel-test-server` resource group keeps two integration jobs from using the server at once. A run leaves the server holding the candidate build until the next run restores it. Manual work on the server is lost at the next run; snapshot it first if it matters.

## Running the cPanel tests on main

cPanel can lock a licence after too many reboots. Only runs that include cPanel restore and boot the licensed server. Every run tests AlmaLinux and Ubuntu.

To include cPanel on `main`, open the manual `integration` job, add the variable `INTEGRATION_CPANEL` with the value `1`, and run it. Do this before a release, or after a change to the WHM plugin, mail integration, packaging or upgrades. Otherwise a cPanel-only defect shows up first on the release tag.

The earlier `release-preflight` job cannot see variables entered on the manual job. The integration job checks again. If you skip cPanel, it logs the skip and records `cpanel_coverage: "absent"` without copying a release waiver into the report.

If the licence refresh fails, the job stops before the tests and reports the command's exit status. When a single cPanel reply confirms a refusal, the log shows up to 500 characters of the reason on one line. Without a clear refusal and a text reason, it says `cPanel gave no reason`. Other reply fields stay out of the log. Errors from the command itself, such as a failed connection, are shown too.

Each activation counts toward cPanel's limit. If the licence is locked, do not restart the job to retry. Ask cPanel customer service to unlock it. cPanel may want access to the server before it unlocks the same licence again.

## Releasing without cPanel coverage

Version tags ignore `INTEGRATION_CPANEL`. To release when the test server is unavailable, unset both server and snapshot variables and set the protected variable `CSM_RELEASE_WITHOUT_CPANEL` to a sentence stating why, for example `cPanel test server is down for maintenance`.

The reason must:

- have at least 12 characters after trimming,
- contain at least two words,
- fit on one line,
- contain no address, hostname, mailbox or path.

Blank values and bare flags such as `1` are rejected. The variable has no effect while `INTEGRATION_CPANEL_SERVER` is set.

The full reason stays in the private integration report, `dist/cpanel-release.json`, next to `cpanel_coverage: "absent"`. The pipeline log records the waiver. The release page and [test summary](development.md#published-test-results) use fixed wording. They identify maintenance for the example above and lack of a licence for `no licensed cPanel server available`. Other reasons appear as `cPanel test server unavailable`.

Do not read such a release as cPanel-tested. That pipeline does not validate:

- WHM plugin installation,
- mail integration,
- cPanel platform paths,
- service confinement under a real cPanel layout,
- upgrade behavior.

## Preparing the snapshot

1. Use an AlmaLinux 8 or 9 x86_64 server with full cPanel/WHM, EA4 Apache, Exim, Dovecot and rsyslog. DNSOnly is insufficient. `/var/log/maillog` must exist.
2. Remove CSM completely: no package, no `/opt/csm`, `/etc/csm` or `/var/lib/csm`. The package test refuses a snapshot that holds any of them.
3. Keep exactly one cPanel account, created through WHM, with a made-up name and a domain under `.test`. Put no customer data, copied sites or real mail on the server.
4. Add the CI SSH key to the `phuser` account and give `phuser` passwordless sudo.
5. Reboot once and confirm that `systemctl --failed` lists nothing CSM or the mail stack depends on.
6. Take a disk snapshot with guest memory excluded. Set `INTEGRATION_CPANEL_SNAPSHOT` to its name. Keep the previous snapshot until a run against the new one passes.
7. Enable destroy protection on the server.

Refresh the snapshot at least monthly for cPanel and OS updates. An old snapshot still works, because the job refreshes the licence and cPanel updates itself, but each run then starts from older software.

## What the release job checks

### Upgrade from the pinned baseline

The restored test server starts without CSM. The job then:

1. Downloads the RPM of the earlier release pinned in `build/integration-upgrade.json` and verifies its SHA-256.
2. Installs that version, writes operator configuration and a state sentinel, and starts its daemon.
3. Upgrades to the RPM built by the current pipeline.
4. Checks that configuration, drop-ins and state survive, and that the installed binary has the exact SHA-256 of the current build artifact.

The pin must name the latest release, because that is the version hosts upgrade from. The test suite fails until it does; on a tag pipeline it must name the release before the tag. After each release, verify the RPM's `.sig` against the release key (see [Release signing](release-signing.md)), then pin its URL and SHA-256. Never resolve a moving `latest` package during this test.

### The candidate on cPanel

The job exercises the candidate's package-mode installer on that cPanel host and restarts the service using its installed unit. Dedicated tests require:

- cPanel and Exim platform detection with existing platform-derived paths.
- Working Exim and Dovecot services and configuration commands.
- Executable WHM CGI, registration reported by the read-only [WHM application-list API](https://api.docs.cpanel.net/specifications/whm.openapi/applications/sys-get_appconfig_application_list), and the expected redirect.
- A running notify service with strict filesystem protection, healthy state, and an attached mail-log watcher.

The candidate daemon also enables and removes the forward guard through a test drop-in and service restart. This runs the actual cPanel rebuild through the packaged service sandbox and checks that removal preserves operator configuration.

### The real-system suite

The ordinary real-system integration suite then runs on that same host and on the AlmaLinux and Ubuntu hosts.

No test sends customer mail. Alert delivery and automatic response are disabled in the integration drop-in.

The cPanel package test only runs with an explicit test-server marker. It refuses a snapshot with CSM or its state already present.

## Evidence and cleanup

Integration retains these for one year:

- cPanel package output,
- service and journal diagnostics,
- baseline and candidate status snapshots,
- integration test output per host, with the host's platform and kernel,
- `cpanel-release.json`.

The test server faces the internet, so its journal and logs record third-party addresses. Remote output is written outside the retained paths first, and only copies with every public IP address replaced reach the artifacts and the job log. The preflight log uses the same filter. Reverse DNS names are checked against the address they represent. Documentation, private and loopback addresses stay readable.

Package uploads and diagnostics use a private directory on the test server. Coverage downloads are scrubbed before retention. A failed diagnostic command or coverage transfer fails the job. The scrubber allows 4 MiB per line. If a line exceeds its buffer, the job fails before publishing that report.

The JSON identifies the candidate commit, binary and package hashes, test server, snapshot and upgrade baseline. Its `package_checks` field covers the package phase only. Before publication is allowed, the integration job must also pass the later real-system tests and verified server cleanup.

Cleanup reads the AlmaLinux and Ubuntu creation receipts and rejects the licensed server ID. For each receipt, the cloud inventory must confirm the ID, the name assigned by this job and that destroy protection is off. Verified cleanup deletes them before successful completion, with an `after_script` retry for errors or cancellation. A failed package check retains diagnostics and still reaches that cleanup. The cPanel test server is never deleted.

Preparing the snapshot and a successful live cPanel job are required operational steps. Compiling the integration binary locally does not replace them.
