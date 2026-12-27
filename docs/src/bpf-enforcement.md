# BPF cgroup-deny enforcement

CSM can deny outbound TCP connections to protected SMTP ports for users and destinations outside the configured exemptions. The feature is optional and off by default. Direct SMTP egress is currently the only enforcement gate.

Every layer starts in dry run, so you can review telemetry before you allow live denial.

## Rollout recipe

1. Enable the direct SMTP detector and confirm the connection tracker uses BPF. Leave enforcement off. Watch `csm_direct_smtp_egress_findings_total` for a week.
2. Enable `bpf_enforcement.enabled` and `bpf_enforcement.direct_smtp_egress` with `bpf_enforcement.dry_run: true`. Reload CSM to install the kernel policy. Watch `csm_bpf_enforcement_decisions_total{decision="dry_run"}` and confirm dry-run denials track expected hosted-account egress.
3. On one canary host, review the automatic responses that share `auto_response.dry_run`. Set all three [dry-run settings](#dry-run-precedence) to false and reload CSM. Check the deny counter and review incidents.
4. Roll out to fleet.

A reload or a save in Settings applies a changed policy to the kernel at once. To stop denials, set `bpf_enforcement.enabled: false` or any dry-run setting to true and run `systemctl reload csm`. If the journal shows `bpf enforcement policy install failed`, CSM could not install the ports, the exempt users, the exempt destinations or the policy, so it turned denial off instead of enforcing part of it. `kernel_enforcing=true` on that line means the kernel also refused to drop the old policy. Fix the reported error and reload CSM, or restart it if the error remains.

## Configuration

```yaml
bpf_enforcement:
  enabled: false              # master switch; default off
  dry_run: true               # safety default; flip after telemetry review
  direct_smtp_egress: false   # gate enforcement on the direct SMTP detector
  verdict_callback: false     # userspace post-decision callback
```

`bpf_enforcement.enabled=true` has these requirements:

- At least one feature gate is on. Today the only gate is `direct_smtp_egress`.
- `direct_smtp_egress` itself requires `detection.direct_smtp_egress.enabled=true`.
- `detection.connection_tracker_backend` is `auto` or `bpf`.
- `detection.direct_smtp_egress.backend` is `auto` or `bpf`.

The kernel denies the first 16 distinct ports in `detection.direct_smtp_egress.ports`. Connections to any further port are still reported, but not denied. CSM names those ports in a warning at startup and in `csm validate`.

## Dry-run precedence

Three independent dry_run knobs interact:

1. `auto_response.dry_run` keeps automatic network response in observe-only mode.
2. `detection.direct_smtp_egress.dry_run` is the detector-scoped action knob.
3. `bpf_enforcement.dry_run` is the kernel-side denial knob.

Rule: any dry_run=true wins. Live denial requires all three knobs to be false, and a BPF runtime backend. Defaults are dry_run=true everywhere on first install.

## What it does

Live denial runs when all of these hold:

- `bpf_enforcement.enabled=true`.
- `direct_smtp_egress=true`.
- The connection tracker is running on BPF.
- All dry-run layers are false.

In that state:

1. The cgroup/connect4 + cgroup/connect6 BPF program inspects each outbound TCP connect.
2. For a protected port, a nonexempt UID and a nonexempt destination, the kernel denies the connection if it can record the event. The userspace detector evaluates findings separately.
3. Userspace counts the decision from the event.

When any dry-run layer is true (the default), the program emits the decision but always returns 1 (allow). You can stay in dry run for as long as you need to gather telemetry before you switch to live denial.

### Exempt accounts

The safe-UID map lists the accounts the program never denies. It includes:

- System UIDs below 1000.
- Traditional MTA accounts.
- Accounts listed in `firewall.smtp_allow_users`.

Stalwart usernames are exempt only as system UIDs. A hosted account cannot gain an exemption by choosing a Stalwart name.

CSM rereads `/etc/passwd` every 5 minutes and drops the exemption of hosted accounts that were deleted or renamed. If a new account reuses an exempt UID, its exemption lasts until the next successful refresh.

### Exempt destinations

The program never denies a connection to:

- A loopback address, such as `127.0.0.1` or `::1`. Sites that use `localhost` as their SMTP host can keep sending through the mail server on the same host.
- The unspecified address, `0.0.0.0` or `::`. Linux connects it to the local host.
- An address or CIDR in the top-level `infra_ips`, for example a mail relay.

An IPv4-mapped IPv6 address, such as `::ffff:192.0.2.7`, is treated as its IPv4 address, also when `infra_ips` holds a wide IPv6 range. Direct SMTP findings skip the same destinations, and dry run does not count them as would-be denials.

The server's own public and private addresses are not exempt. A site whose SMTP host is a name such as `mail.example.com` that resolves to this server is denied, and dry run counts it as a would-be denial. Before you allow live denial, check the direct SMTP findings for the server's own addresses. Then set those sites to `localhost`, or list the address in `infra_ips`. That list also protects the address from blocking and grants it full firewall access.

Hostnames, entries only in `firewall.infra_ips` and cached Cloudflare ranges do not grant SMTP exemptions. List the relay's address in the top-level `infra_ips`. Restart CSM to change that list. A reload keeps the running list and retries any failed installation.

The [firewall's outbound mail restriction](firewall.md#outbound-mail-restriction) applies separately. If `firewall.smtp_block` is on, a hosted account still needs permission to send to a remote relay even when BPF exempts its address.

## What it does NOT do

- It does NOT wait on remote verdict callbacks in-kernel. That would add HTTP latency to every connect. The verdict callback, if enabled, runs in userspace after the BPF decision and enriches the emitted finding. It cannot undo a kernel denial.
- It does NOT enforce on UDP, ICMP, or non-cgroup paths.
- It does NOT replace detection. Findings still emit regardless. Enforcement is a separate, layered control.

## Kernel requirements

- A cgroup v2 mount, cgroup BPF support and BPF ring buffer support. CSM probes the running kernel for these features.
- `cgroup/connect4` and `cgroup/connect6` BPF program types.

### Checking feature presence and runtime state

CSM advertises `bpf_enforcement.available.v1` even in builds without BPF. In the health snapshot, `bpf_enforcement_active` means the kernel holds an enforcement policy together with its ports and exemptions. It can be true in dry run. Check the decision counters for observed denials.

### Without BPF

On older kernels, or default builds without the BPF tag, `detection.connection_tracker_backend: auto` falls back to the legacy `/proc/net/tcp[6]` poller. In that state direct SMTP findings still work when `detection.direct_smtp_egress.backend` is `auto` or `legacy`, but BPF enforcement is inactive.

When CSM attempts BPF and cannot start it, it emits a `bpf_unavailable` finding. The message reports whether the daemon is running on a fallback backend or has no live fallback active.

## Metrics

- `csm_bpf_enforcement_decisions_total{decision="allow|dry_run|deny"}` counts decisions by outcome.
- `csm_bpf_enforcement_uid_map_refresh_total` counts successful periodic refreshes of the safe-UID BPF map.
- `csm_bpf_enforcement_uid_map_refresh_failures_total` counts failed refreshes, for example when /etc/passwd is unreadable.
