package checks

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/sshdconf"
	"github.com/pidginhost/csm/internal/store"
)

// auditCmdTimeout is the per-subprocess timeout for audit checks.
// Audit checks are fast config reads, not heavy scans.
const auditCmdTimeout = 10 * time.Second

// RunHardeningAudit runs all hardening checks and returns a report.
// Pure function — reads system state only, no store access.
func RunHardeningAudit(cfg *config.Config) *store.AuditReport {
	serverType := detectServerType()

	var results []store.AuditResult
	results = append(results, auditSSH()...)
	phpInstalls := discoverPHPInstalls(serverType)
	results = append(results, auditPHPInstalls(phpInstalls)...)
	results = append(results, auditWebServer()...)
	results = append(results, auditMail()...)
	if serverType != "bare" {
		results = append(results, auditCPanel(serverType)...)
	}
	results = append(results, auditOS()...)
	results = append(results, auditFirewall()...)

	annotateAutoFixes(results, phpInstalls)

	score := 0
	for _, r := range results {
		if !r.NotChecked && r.Status == "pass" {
			score++
		}
	}

	return &store.AuditReport{
		Timestamp:  time.Now(),
		ServerType: serverType,
		Results:    results,
		Score:      score,
		Total:      len(results),
	}
}

func detectServerType() string {
	info := platform.Detect()
	if info.IsCPanel() {
		if info.OS == platform.OSCloudLinux {
			return "cloudlinux"
		}
		return "cpanel"
	}
	return "bare"
}

// auditRunCmd executes a command with the audit-specific timeout via the
// cmdExec injector so tests can mock systemctl/cagefsctl/etc. without
// invoking real binaries on the host.
func auditRunCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), auditCmdTimeout)
	defer cancel()
	out, err := cmdExec.RunContext(ctx, name, args...)
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("command timed out: %s", name)
	}
	return out, err
}

// --- SSH checks ---

var sshdConfigPath = sshdconf.DefaultPath

type sshdSettings struct {
	PasswordAuthentication string
	PermitRootLogin        string
	X11Forwarding          string
}

func parseSSHDConfig() *sshdconf.Config {
	return sshdconf.Parse(osFS, sshdConfigPath)
}

func settingsFromSSHDConfig(parsed *sshdconf.Config) sshdSettings {
	return sshdSettings{
		PasswordAuthentication: parsed.Value("passwordauthentication"),
		PermitRootLogin:        parsed.Value("permitrootlogin"),
		X11Forwarding:          parsed.Value("x11forwarding"),
	}
}

// portsLabel renders a port list for operator-facing audit messages.
func portsLabel(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	if len(parts) == 1 {
		return "port " + parts[0]
	}
	return "ports " + strings.Join(parts, ", ")
}

func auditSSH() []store.AuditResult {
	parsed := parseSSHDConfig()
	var results []store.AuditResult

	// ssh_port. sshd binds every Port directive, so exposure on 22 counts
	// even when the config also names an alternate port.
	ports := parsed.ListenPorts()
	if slices.Contains(ports, 22) {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_port", Title: "SSH Port",
			Status: "warn", Message: "SSH is running on default port 22",
			Fix: "Change to a non-standard port in /etc/ssh/sshd_config to reduce automated scan noise. Update firewall rules before changing.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_port", Title: "SSH Port",
			Status: "pass", Message: fmt.Sprintf("SSH on non-standard %s", portsLabel(ports)),
		})
	}

	// ssh_protocol
	proto := parsed.Value("protocol")
	if strings.Contains(proto, "1") {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_protocol", Title: "SSH Protocol",
			Status: "fail", Message: "SSHv1 protocol is enabled",
			Fix: "Set 'Protocol 2' in /etc/ssh/sshd_config. SSHv1 has known cryptographic weaknesses.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_protocol", Title: "SSH Protocol",
			Status: "pass", Message: "SSHv1 disabled",
		})
	}

	// ssh_password_auth
	passAuth := parsed.Value("passwordauthentication")
	if passAuth != "no" {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_password_auth", Title: "SSH PasswordAuthentication",
			Status: "fail", Message: "Password authentication is enabled",
			Fix: "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and use SSH key authentication only.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_password_auth", Title: "SSH PasswordAuthentication",
			Status: "pass", Message: "Password authentication disabled",
		})
	}

	// ssh_root_login
	rootLogin := parsed.Value("permitrootlogin")
	if rootLogin == "yes" {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_root_login", Title: "SSH PermitRootLogin",
			Status: "fail", Message: "Direct root login is permitted",
			Fix: "Set 'PermitRootLogin no' or 'PermitRootLogin prohibit-password' in /etc/ssh/sshd_config.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_root_login", Title: "SSH PermitRootLogin",
			Status: "pass", Message: fmt.Sprintf("PermitRootLogin set to %s", rootLogin),
		})
	}

	// ssh_max_auth_tries
	maxTries := parsed.Value("maxauthtries")
	n, _ := strconv.Atoi(maxTries)
	if n == 0 {
		n = 6 // default
	}
	if n > 4 {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_max_auth_tries", Title: "SSH MaxAuthTries",
			Status: "warn", Message: fmt.Sprintf("MaxAuthTries is %d (recommended: 4 or less)", n),
			Fix: "Set 'MaxAuthTries 4' in /etc/ssh/sshd_config to limit brute-force attempts per connection.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_max_auth_tries", Title: "SSH MaxAuthTries",
			Status: "pass", Message: fmt.Sprintf("MaxAuthTries set to %d", n),
		})
	}

	// ssh_x11_forwarding
	x11 := parsed.Value("x11forwarding")
	if x11 != "no" {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_x11_forwarding", Title: "SSH X11Forwarding",
			Status: "warn", Message: "X11 forwarding is enabled",
			Fix: "Set 'X11Forwarding no' in /etc/ssh/sshd_config unless X11 forwarding is actively needed.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_x11_forwarding", Title: "SSH X11Forwarding",
			Status: "pass", Message: "X11 forwarding disabled",
		})
	}

	// ssh_use_dns
	useDNS := parsed.Value("usedns")
	if useDNS != "no" {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_use_dns", Title: "SSH UseDNS",
			Status: "warn", Message: "UseDNS is enabled",
			Fix: "Set 'UseDNS no' in /etc/ssh/sshd_config. Otherwise lfd may not track SSH login failures by IP.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "ssh", Name: "ssh_use_dns", Title: "SSH UseDNS",
			Status: "pass", Message: "UseDNS disabled",
		})
	}

	if !parsed.Present() || parsed.Partial() {
		for i := range results {
			results[i].NotChecked = true
		}
	}
	return results
}

// --- OS hardening checks ---

func auditShadowPermissions() store.AuditResult {
	r := store.AuditResult{Category: "os", Name: "os_shadow_permissions", Title: "/etc/shadow Permissions", Status: "warn"}
	info, err := osFS.Stat("/etc/shadow")
	if err != nil {
		r.Message, r.NotChecked = "Cannot stat /etc/shadow", true
		return r
	}
	perm := info.Mode().Perm()
	r.Message = fmt.Sprintf("/etc/shadow has mode %04o", perm)
	safe := perm == 0 || perm == 0o600
	if perm == 0o640 {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			r.Message, r.NotChecked = "Cannot determine the group owning /etc/shadow", true
			return r
		}
		mode, err := shadowFixMode(st.Gid, user.LookupGroup)
		if err != nil {
			r.Message, r.NotChecked = err.Error(), true
			return r
		}
		safe = st.Gid == 0 || mode == 0o640
		if !safe {
			r.Message += " and is readable by an unrelated group"
		}
	}
	if safe {
		r.Status = "pass"
	} else {
		r.Status = "fail"
		r.Fix = "chmod 0600 /etc/shadow"
	}
	return r
}

func auditOS() []store.AuditResult {
	var results []store.AuditResult

	// /tmp and /var/tmp permissions
	for _, dir := range []struct {
		path, id, title string
	}{
		{"/tmp", "os_tmp_permissions", "/tmp Permissions"},
		{"/var/tmp", "os_var_tmp_permissions", "/var/tmp Permissions"},
	} {
		info, err := osFS.Stat(dir.path)
		if err != nil {
			results = append(results, store.AuditResult{
				Category: "os", Name: dir.id, Title: dir.title,
				Status: "warn", Message: fmt.Sprintf("Cannot stat %s: %v", dir.path, err), NotChecked: true,
			})
			continue
		}
		// Use the raw Unix mode bits from syscall to get the traditional
		// permission representation (sticky=01000, setuid=04000, etc.).
		// Go's os.ModeSticky uses high bits that don't map to Unix octal,
		// so os.FileMode math produces wrong values for comparison.
		// Only check the lower 12 bits (sticky + rwx) — ignore setuid/setgid
		// which CloudLinux/CageFS may set on virtmp mounts.
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			results = append(results, store.AuditResult{
				Category: "os", Name: dir.id, Title: dir.title,
				Status: "warn", Message: fmt.Sprintf("Cannot read ownership of %s", dir.path), NotChecked: true,
			})
			continue
		}
		mode := stat.Mode & 01777 // sticky + rwxrwxrwx, ignore setuid/setgid
		if mode != 01777 || stat.Uid != 0 || stat.Gid != 0 {
			results = append(results, store.AuditResult{
				Category: "os", Name: dir.id, Title: dir.title,
				Status:  "fail",
				Message: fmt.Sprintf("%s has mode %04o uid=%d gid=%d (expected 1777 root:root)", dir.path, mode, stat.Uid, stat.Gid),
				Fix:     fmt.Sprintf("chmod 1777 %s && chown root:root %s", dir.path, dir.path),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "os", Name: dir.id, Title: dir.title,
				Status: "pass", Message: fmt.Sprintf("%s is 1777 root:root", dir.path),
			})
		}
	}

	results = append(results, auditShadowPermissions())

	// Swap
	if data, err := osFS.ReadFile("/proc/swaps"); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 1 {
			results = append(results, store.AuditResult{
				Category: "os", Name: "os_swap", Title: "Swap Configured",
				Status: "pass", Message: fmt.Sprintf("%d swap device(s) active", len(lines)-1),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "os", Name: "os_swap", Title: "Swap Configured",
				Status: "warn", Message: "No swap configured",
				Fix: "Configure swap space to prevent OOM kills: fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile",
			})
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		results = append(results, store.AuditResult{
			Category: "os", Name: "os_swap", Title: "Swap Configured",
			Status: "warn", Message: "Cannot read the setting", NotChecked: true,
		})
	}

	// Distro EOL
	results = append(results, checkDistroEOL()...)

	// Web-server user crontab: the web server's account (cPanel nobody,
	// Debian www-data, RHEL apache/nginx) never needs a crontab; one with
	// content is a persistence mechanism planted through the web tier.
	// nobody is always included: it is the suEXEC/CGI fallback everywhere.
	results = append(results, auditWebUserCrontab(cronSpoolDir(), webUsersWithNobody(webServerUsers())))

	// Unnecessary services
	results = append(results, checkUnnecessaryServices()...)

	// CVE-2026-31431 "Copy Fail" — algif_aead is the AF_ALG submodule the
	// exploit chains through. Blacklisting it neutralises the attack on
	// unpatched kernels.
	results = append(results, auditAlgifAEAD())
	results = append(results, auditSCTP())
	// Many kernel root exploits start inside an unprivileged user namespace.
	results = append(results, auditUserNamespaces())

	// Sysctl checks (table-driven)
	sysctlChecks := []struct {
		id, title, path, expected string
	}{
		{"os_sysctl_syncookies", "TCP SYN Cookies", "/proc/sys/net/ipv4/tcp_syncookies", "1"},
		{"os_sysctl_aslr", "Address Space Layout Randomization", "/proc/sys/kernel/randomize_va_space", "2"},
		{"os_sysctl_rp_filter", "Reverse Path Filtering", "/proc/sys/net/ipv4/conf/all/rp_filter", "1"},
		{"os_sysctl_icmp_broadcast", "ICMP Broadcast Ignore", "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "1"},
		{"os_sysctl_symlinks", "Protected Symlinks", "/proc/sys/fs/protected_symlinks", "1"},
		{"os_sysctl_hardlinks", "Protected Hardlinks", "/proc/sys/fs/protected_hardlinks", "1"},
	}
	for _, sc := range sysctlChecks {
		data, err := osFS.ReadFile(sc.path)
		val := strings.TrimSpace(string(data))
		if _, parseErr := strconv.Atoi(val); err != nil || parseErr != nil {
			results = append(results, store.AuditResult{
				Category: "os", Name: sc.id, Title: sc.title,
				Status: "warn", Message: fmt.Sprintf("Cannot read %s", sc.path), NotChecked: true,
			})
			continue
		}
		// Convert /proc/sys path to sysctl dotted notation for fix command
		sysctlKey := strings.TrimPrefix(sc.path, "/proc/sys/")
		sysctlKey = strings.ReplaceAll(sysctlKey, "/", ".")
		if val == sc.expected {
			results = append(results, store.AuditResult{
				Category: "os", Name: sc.id, Title: sc.title,
				Status: "pass", Message: fmt.Sprintf("%s = %s", sysctlKey, val),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "os", Name: sc.id, Title: sc.title,
				Status: "fail", Message: fmt.Sprintf("%s = %s (expected %s)", sysctlKey, val, sc.expected),
				Fix: fmt.Sprintf("sysctl -w %s=%s && echo '%s = %s' >> /etc/sysctl.d/99-zz-csm-hardening.conf", sysctlKey, sc.expected, sysctlKey, sc.expected),
			})
		}
	}

	return results
}

// modprobeBlocks reports whether any of the supplied modprobe.d files
// contain a non-comment directive that prevents one of modules from loading.
// Either of the following blocks is sufficient:
//
//	blacklist <module>
//	install <module> /bin/false
//
// For Copy Fail the caller passes the parent `af_alg` too: a sysadmin who
// blocked only the parent has correctly mitigated it without also blocking
// the AEAD submodule, and reporting "no blacklist exists" on such hosts
// would be a false-fail alert.
//
// `install <module> /sbin/modprobe --ignore-install <module>` is the
// idiomatic re-load form and explicitly does NOT block the module — we
// detect that by skipping any install replacement whose first token's
// basename is "modprobe".
func modprobeBlocks(confs map[string]string, modules ...string) bool {
	for _, body := range confs {
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			if !slices.Contains(modules, fields[1]) {
				continue
			}
			switch fields[0] {
			case "blacklist":
				return true
			case "install":
				if len(fields) < 3 {
					// Malformed (no replacement command). Don't claim a
					// pass on a half-written directive.
					continue
				}
				// Match on the basename of the first token, not a substring
				// anywhere in the line. That correctly classifies
				//   /sbin/modprobe --ignore-install <module>   → re-load
				//   /bin/false                                 → block
				//   /usr/local/bin/my-modprobe-wrapper         → block (wrapper, not modprobe itself)
				// Substring matching would have lumped the wrapper case in
				// with the re-load case, producing a false-fail alert.
				if filepath.Base(fields[2]) == "modprobe" {
					continue
				}
				return true
			}
		}
	}
	return false
}

// algifAEAD identifiers shared by the pure helper and the impure wrapper —
// hoisted to package scope so a future edit cannot drift the two copies out
// of sync (which would silently mismatch Name fields between the pass/fail
// path and the warn path).
const (
	algifAEADAuditID    = "os_algif_aead_blocked"
	algifAEADAuditTitle = "AF_ALG (algif_aead) Blocked — CVE-2026-31431"
)

// evaluateAlgifAEAD is the pure, testable core of the algif_aead hardening
// check. `loaded` reports whether algif_aead currently shows up in
// /proc/modules; `confs` is a map of modprobe.d file path → contents.
func evaluateAlgifAEAD(loaded bool, confs map[string]string) store.AuditResult {
	blocked := modprobeBlocks(confs, "algif_aead", "af_alg")
	switch {
	case !loaded && blocked:
		msg := "algif_aead is blacklisted and not loaded"
		if content, ok := confs[afAlgMarkerPath]; ok && validateMarkerContent([]byte(content)) {
			msg = "algif_aead is blocked by CSM-managed enforcement (csm harden --copy-fail)"
		}
		return store.AuditResult{
			Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
			Status: "pass", Message: msg,
		}
	case loaded:
		return store.AuditResult{
			Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
			Status:  "fail",
			Message: "algif_aead is currently loaded — Copy Fail (CVE-2026-31431) exploitable",
			Fix:     "echo 'install algif_aead /bin/false' > /etc/modprobe.d/csm-disable-algif.conf && modprobe -r algif_aead af_alg",
		}
	default:
		return store.AuditResult{
			Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
			Status:  "fail",
			Message: "algif_aead is not loaded but no modprobe.d blacklist exists — module can be loaded on demand",
			Fix:     "echo 'install algif_aead /bin/false' > /etc/modprobe.d/csm-disable-algif.conf",
		}
	}
}

// auditAlgifAEAD is the impure wrapper: it reads the running kernel's
// build configuration, KernelCare/livepatch state, /proc/modules, and
// /etc/modprobe.d/*.conf via osFS/cmdExec, then produces an AuditResult.
//
// Decision order:
//  1. KernelCare has applied a Copy Fail livepatch  -> pass.
//  2. Kernel has CONFIG_CRYPTO_USER_API_AEAD=y      -> fail with a
//     truthful message; the modprobe blacklist is ineffective on this
//     kernel because the AEAD code is statically linked.
//  3. Otherwise, fall through to the modprobe-state evaluator (the
//     existing logic for hosts where AF_ALG is a loadable module).
//
// If any modprobe.d file is unreadable, return a "warn" AuditResult
// naming the offending file rather than silently misreporting.
func auditAlgifAEAD() store.AuditResult {
	configText, configReadable := readKernelConfigText()
	patchInfo, patchKnown := kernelCarePatchInfo()
	kernelState := AFAlgKernelStateFrom(configText, configReadable, patchInfo)
	r := auditAlgifAEADState(kernelState)
	// A livepatch CSM could not ask about would only turn a failure around.
	if !kernelState.LivepatchActive && (!configReadable || (!patchKnown && r.Status != "pass")) {
		r.NotChecked = true
	}
	return r
}

func auditAlgifAEADState(kernelState AFAlgKernelState) store.AuditResult {
	if kernelState.LivepatchActive {
		return store.AuditResult{
			Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
			Status:  "pass",
			Message: kernelState.String(),
		}
	}
	if kernelState.BuiltIn {
		// On built-in kernels the modprobe blacklist is ineffective. Two
		// interim options exist: KernelCare livepatch (handled above) or
		// per-service seccomp drop-ins. Recognize the seccomp coverage
		// here so an operator who ran `csm harden --copy-fail-seccomp`
		// gets a truthful pass.
		seccomp := SummarizeAFAlgSeccompCoverage()
		unanswered := ""
		if len(seccomp.Unknown) > 0 {
			unanswered = fmt.Sprintf("; systemctl could not confirm installation of %s, which may be unprotected", strings.Join(seccomp.Unknown, ", "))
		}
		if len(seccomp.Covered) > 0 && len(seccomp.Uncovered) == 0 {
			if unanswered != "" {
				return store.AuditResult{
					Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
					Status:     "warn",
					Message:    fmt.Sprintf("seccomp drop-ins present on %d units%s", len(seccomp.Covered), unanswered),
					NotChecked: true,
				}
			}
			return store.AuditResult{
				Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
				Status: "pass",
				Message: fmt.Sprintf(
					"kernel built-in but Copy Fail blocked by seccomp drop-ins on %d units (%s)",
					len(seccomp.Covered), strings.Join(seccomp.Covered, ", "),
				),
			}
		}

		fixMsg := "Apply KernelCare/kpatch when the CVE-2026-31431 patch ships (kcarectl --update); " +
			"or run `csm harden --copy-fail-seccomp` to apply per-service seccomp drop-ins now. " +
			"The modprobe blacklist file is harmless but does not protect this kernel."
		messageDetail := "modprobe blacklist is ineffective on this kernel and Copy Fail (CVE-2026-31431) is exploitable"
		if len(seccomp.Covered) > 0 {
			messageDetail = fmt.Sprintf(
				"seccomp drop-ins present on %d units but %d candidate units still uncovered (%s)",
				len(seccomp.Covered), len(seccomp.Uncovered), strings.Join(seccomp.Uncovered, ", "),
			)
		}
		return store.AuditResult{
			Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
			Status: "fail",
			Message: "AF_ALG aead is built into the kernel (CONFIG_CRYPTO_USER_API_AEAD=y); " +
				messageDetail + unanswered,
			Fix: fixMsg,
		}
	}

	modules, modulesErr := readModuleList()
	confs, err := readModprobeConfs()
	if err != nil {
		return store.AuditResult{
			Category: "os", Name: algifAEADAuditID, Title: algifAEADAuditTitle,
			Status:     "warn",
			Message:    "Cannot " + err.Error() + " — blacklist state undetermined",
			NotChecked: true,
		}
	}

	r := evaluateAlgifAEAD(slices.Contains(modules, "algif_aead"), confs)
	r.NotChecked = modulesErr != nil
	return r
}

// readModprobeConfs returns /etc/modprobe.d/*.conf keyed by path. An
// unreadable file is an error naming it, so a caller never reports a module
// as loadable or blocked from a partial view.
func readModprobeConfs() (map[string]string, error) {
	confs := make(map[string]string)
	// Glob fails only on a malformed pattern, and this one is constant.
	matches, _ := osFS.Glob("/etc/modprobe.d/*.conf")
	for _, p := range matches {
		data, err := osFS.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		confs[p] = string(data)
	}
	return confs, nil
}

// distroSupport is how long one release gets security updates.
type distroSupport struct {
	ends time.Time // last day everyone gets them
	// Debian hands a release to its free LTS team after this day.
	regularEnds time.Time
	extended    string // coverage after ends that needs a subscription
}

func supportDay(year int, month time.Month, day int) time.Time {
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

var (
	rhelFamilySupport = map[string]distroSupport{
		"8":  {ends: supportDay(2029, 5, 31)},
		"9":  {ends: supportDay(2032, 5, 31)},
		"10": {ends: supportDay(2035, 5, 31)},
	}

	// distroSupportEnds holds the vendors' published dates, checked 2026-12-26:
	// access.redhat.com/support/policy/updates/errata,
	// wiki.almalinux.org/release-notes, docs.rockylinux.org/10/releases,
	// docs.cloudlinux.com/introduction/cloudlinux-os-editions,
	// ubuntu.com/about/release-cycle and debian.org/releases. A release older
	// than every entry is long past its end; a newer one is supported.
	distroSupportEnds = map[platform.OSFamily]map[string]distroSupport{
		platform.OSAlma:  rhelFamilySupport,
		platform.OSRocky: rhelFamilySupport,
		platform.OSRHEL:  rhelFamilySupport,
		platform.OSCloudLinux: {
			"7":  {ends: supportDay(2024, 6, 30), extended: "CloudLinux ELS until 2027-06-30"},
			"8":  rhelFamilySupport["8"],
			"9":  rhelFamilySupport["9"],
			"10": rhelFamilySupport["10"],
		},
		platform.OSUbuntu: {
			"18.04": {ends: supportDay(2023, 5, 31), extended: "Ubuntu Pro until May 2028"},
			"20.04": {ends: supportDay(2025, 5, 31), extended: "Ubuntu Pro until May 2030"},
			"22.04": {ends: supportDay(2027, 5, 31), extended: "Ubuntu Pro until May 2032"},
			"24.04": {ends: supportDay(2029, 5, 31), extended: "Ubuntu Pro until May 2034"},
			"26.04": {ends: supportDay(2031, 5, 31), extended: "Ubuntu Pro until May 2036"},
		},
		platform.OSDebian: {
			"11": {ends: supportDay(2026, 8, 31), regularEnds: supportDay(2024, 8, 14)},
			"12": {ends: supportDay(2028, 6, 30), regularEnds: supportDay(2026, 7, 11)},
			"13": {ends: supportDay(2030, 6, 30), regularEnds: supportDay(2028, 8, 9)},
		},
	}
)

// ubuntuInterimSupport returns the nine months an Ubuntu release between two
// LTS releases gets, counted from the year and month in its version.
func ubuntuInterimSupport(version string) (distroSupport, bool) {
	released, err := time.Parse("06.01", version)
	if err != nil || released.Year()%2 == 0 && released.Month() == time.April {
		return distroSupport{}, false
	}
	return distroSupport{ends: released.AddDate(0, 10, -1)}, true
}

func checkDistroEOL() []store.AuditResult {
	return evaluateDistroEOL(platform.Detect(), readOSReleasePretty(), time.Now())
}

// evaluateDistroEOL is the pure, testable core of checkDistroEOL. It returns
// an AuditResult based purely on the supplied platform info, PRETTY_NAME
// string (either may be empty) and day.
func evaluateDistroEOL(info platform.Info, prettyName string, now time.Time) []store.AuditResult {
	if prettyName == "" && info.OSVersion != "" {
		prettyName = fmt.Sprintf("%s %s", info.OS, info.OSVersion)
	}

	if info.OS == platform.OSUnknown || info.OSVersion == "" {
		return []store.AuditResult{{
			Category: "os", Name: "os_distro_eol", Title: "Distribution End of Life",
			Status: "warn", Message: "Unable to determine distribution version", NotChecked: true,
		}}
	}

	if info.OS == platform.OSCentOS {
		return []store.AuditResult{{
			Category: "os", Name: "os_distro_eol", Title: "Distribution End of Life",
			Status:  "fail",
			Message: fmt.Sprintf("%s — CentOS is end-of-life", prettyName),
			Fix:     "Migrate to a supported replacement such as AlmaLinux, Rocky Linux, or RHEL. CentOS no longer receives security patches.",
		}}
	}

	// Extract the major version. Ubuntu/Debian use "24.04" / "12", RHEL
	// family uses "8.6" / "10", etc. Taking the integer prefix handles both.
	majorStr, _, _ := strings.Cut(info.OSVersion, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil {
		return []store.AuditResult{{
			Category: "os", Name: "os_distro_eol", Title: "Distribution End of Life",
			Status: "warn", Message: fmt.Sprintf("%s — unable to parse version %q", prettyName, info.OSVersion), NotChecked: true,
		}}
	}

	releases, known := distroSupportEnds[info.OS]
	if !known {
		// Fedora and derivatives publish their own support window. Never
		// compare their version numbers with those of a parent distribution.
		end, err := time.Parse(time.DateOnly, info.SupportEnd)
		if err != nil {
			return []store.AuditResult{{
				Category: "os", Name: "os_distro_eol", Title: "Distribution End of Life",
				Status: "warn", Message: fmt.Sprintf("%s — no valid support end date for this distro", prettyName), NotChecked: true,
			}}
		}
		releases = map[string]distroSupport{majorStr: {ends: end}}
	}

	release := majorStr
	if info.OS == platform.OSUbuntu {
		release = info.OSVersion
	}
	support, dated := releases[release]
	if !dated && info.OS == platform.OSUbuntu {
		support, dated = ubuntuInterimSupport(release)
	}
	eol, message := false, prettyName
	past := func(end time.Time) bool { return !now.Before(end.AddDate(0, 0, 1)) }
	switch {
	case !dated:
		eol = true
		for known := range releases {
			oldest, _, _ := strings.Cut(known, ".")
			if n, _ := strconv.Atoi(oldest); major >= n {
				eol = false
			}
		}
		if eol {
			message += fmt.Sprintf(" — major version %d is EOL", major)
		}
	case past(support.ends):
		eol = true
		message += fmt.Sprintf(" — major version %d is EOL: support ended on %s", major, support.ends.Format(time.DateOnly))
		if support.extended != "" {
			message += ". Later updates need a subscription: " + support.extended
		}
	case !support.regularEnds.IsZero() && past(support.regularEnds):
		message += " — updates come from Debian LTS until " + support.ends.Format(time.DateOnly)
	}

	if eol {
		target := string(info.OS)
		if info.IsDebianFamily() {
			target += " LTS"
		}
		return []store.AuditResult{{
			Category: "os", Name: "os_distro_eol", Title: "Distribution End of Life",
			Status:  "fail",
			Message: message,
			Fix:     fmt.Sprintf("Upgrade to a supported %s release. EOL distributions receive no public security patches.", target),
		}}
	}

	return []store.AuditResult{{
		Category: "os", Name: "os_distro_eol", Title: "Distribution End of Life",
		Status: "pass", Message: message,
	}}
}

// readOSReleasePretty returns the PRETTY_NAME from /etc/os-release or "".
func readOSReleasePretty() string {
	data, err := osFS.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
		}
	}
	return ""
}

func checkUnnecessaryServices() []store.AuditResult {
	badServices := []string{
		"avahi-daemon", "bluetooth", "cups", "cupsd", "gdm",
		"ModemManager", "packagekit", "rpcbind", "wpa_supplicant",
	}

	out, err := auditRunCmd("systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--no-legend")
	if err != nil {
		return []store.AuditResult{{
			Category: "os", Name: "os_services", Title: "Unnecessary Services",
			Status: "warn", Message: "Cannot query systemd unit files", NotChecked: true,
		}}
	}

	var found []string
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := strings.TrimSuffix(fields[0], ".service")
		for _, bad := range badServices {
			if unit == bad {
				found = append(found, bad)
			}
		}
	}

	if len(found) == 0 {
		return []store.AuditResult{{
			Category: "os", Name: "os_services", Title: "Unnecessary Services",
			Status: "pass", Message: "No unnecessary services enabled",
		}}
	}
	return []store.AuditResult{{
		Category: "os", Name: "os_services", Title: "Unnecessary Services",
		Status:  "warn",
		Message: fmt.Sprintf("Unnecessary services enabled: %s", strings.Join(found, ", ")),
		Fix:     fmt.Sprintf("systemctl disable --now %s", strings.Join(found, " ")),
	}}
}

// --- Firewall checks ---

func auditFirewall() []store.AuditResult {
	var results []store.AuditResult

	// Gather nft and iptables state
	nftOut, nftErr := auditRunCmd("nft", "list", "ruleset")
	nftRules := string(nftOut)
	hasNft := nftErr == nil && strings.TrimSpace(nftRules) != ""

	iptOut, iptErr := auditRunCmd("iptables", "-L", "INPUT", "-n")
	iptRules := string(iptOut)
	hasIpt := iptErr == nil && strings.TrimSpace(iptRules) != ""

	// Rules CSM could not list are no evidence that they are gone.
	unread := firewallListingFailed(nftErr, iptErr, iptRules)

	// fw_active
	if hasNft || hasIpt {
		results = append(results, store.AuditResult{
			Category: "firewall", Name: "fw_active", Title: "Firewall Active",
			Status: "pass", Message: "Firewall has active rules",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "firewall", Name: "fw_active", Title: "Firewall Active",
			Status: "fail", Message: "No active firewall rules detected",
			Fix:        "Install and configure nftables or iptables with a default-deny policy.",
			NotChecked: unread,
		})
	}

	policy := checkFirewallDefaultPolicy(hasNft, nftRules, hasIpt, iptRules)
	policy.NotChecked = policy.Status != "pass" && unread
	results = append(results, policy)

	sockets := readListeningSockets()

	// fw_mysql_exposed
	for _, r := range sockets.checkMySQLExposed(hasNft, nftRules, hasIpt, iptRules) {
		r.NotChecked = (r.Status == "pass" && sockets.unread) || (r.Status == "fail" && unread)
		results = append(results, r)
	}

	// fw_telnet
	if sockets.isPortListening(23) {
		results = append(results, store.AuditResult{
			Category: "firewall", Name: "fw_telnet", Title: "Telnet Service",
			Status: "fail", Message: "Something is listening on port 23 (telnet)",
			Fix: "Disable telnet: systemctl disable --now telnet.socket xinetd; use SSH instead.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "firewall", Name: "fw_telnet", Title: "Telnet Service",
			Status: "pass", Message: "Nothing listening on port 23", NotChecked: sockets.unread,
		})
	}

	// fw_ipv6
	results = append(results, checkIPv6Firewall()...)

	return results
}

// firewallListingFailed reports whether the firewall commands left it open
// which rules are loaded: one failed to list them, or neither is installed. A
// host with only one of the two tools is read in full by that one. iptables
// also refuses a table nft owns, and nft lists that table itself.
func firewallListingFailed(nftErr, iptErr error, iptOut string) bool {
	nftMissing, iptMissing := errors.Is(nftErr, exec.ErrNotFound), errors.Is(iptErr, exec.ErrNotFound)
	if nftMissing && iptMissing {
		return true
	}
	iptRefused := nftErr == nil && strings.Contains(iptOut, "use 'nft' tool")
	return (nftErr != nil && !nftMissing) || (iptErr != nil && !iptMissing && !iptRefused)
}

// Use the same socket tables for the verdicts and the read errors.
// A second read can fail after a successful first one.
type listeningSockets struct {
	// addrs maps a port to one address it listens on: an exposed one when
	// there is any, so a loopback socket never hides a public one.
	addrs  map[string]string
	unread bool
}

func readListeningSockets() listeningSockets {
	sockets := listeningSockets{addrs: make(map[string]string)}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := osFS.ReadFile(path)
		if err != nil {
			// A kernel without IPv6 has no tcp6 table.
			if path != "/proc/net/tcp6" || !errors.Is(err, os.ErrNotExist) {
				sockets.unread = true
			}
			continue
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "0A" { // LISTEN
				continue
			}
			addr, port, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			if known := sockets.addrs[port]; known == "" || isLocalBindAddress(procSocketIP(known)) {
				sockets.addrs[port] = addr
			}
		}
	}
	return sockets
}

func (s listeningSockets) getListeningAddr(port int) string {
	return s.addrs[fmt.Sprintf("%04X", port)]
}

func (s listeningSockets) isPortListening(port int) bool {
	return s.getListeningAddr(port) != ""
}

// hexToIPv4 converts a /proc/net/tcp hex IP (little-endian 32-bit) to dotted notation.
func hexToIPv4(h string) string {
	if len(h) != 8 {
		return h
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return h
	}
	// /proc/net/tcp stores IPs in little-endian byte order
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

// procSocketIP converts a /proc/net/tcp or /proc/net/tcp6 address to its usual
// notation, or "" when it is not one.
func procSocketIP(hexAddr string) string {
	if len(hexAddr) == 8 {
		return hexToIPv4(hexAddr)
	}
	b, err := hex.DecodeString(hexAddr)
	if err != nil {
		return ""
	}
	ip := make(net.IP, len(b))
	// Reverse each 4-byte group for /proc/net/tcp6 little-endian encoding
	for i := 0; i+4 <= len(b); i += 4 {
		ip[i] = b[i+3]
		ip[i+1] = b[i+2]
		ip[i+2] = b[i+1]
		ip[i+3] = b[i]
	}
	return ip.String()
}

// isLocalBindAddress reports whether a service bound to ip is reachable only
// from this host or a private network. An address that does not parse counts
// as exposed.
func isLocalBindAddress(ip string) bool {
	private, valid := netutil.PrivateOrLoopback(ip)
	return valid && private
}

func (s listeningSockets) checkMySQLExposed(hasNft bool, nftRules string, hasIpt bool, iptRules string) []store.AuditResult {
	hexAddr := s.getListeningAddr(3306)
	if hexAddr == "" {
		return []store.AuditResult{{
			Category: "firewall", Name: "fw_mysql_exposed", Title: "MySQL Exposure",
			Status: "pass", Message: "MySQL is not listening on any port",
		}}
	}

	ip := procSocketIP(hexAddr)

	// All zeros = wildcard bind
	allZero := true
	for _, c := range hexAddr {
		if c != '0' {
			allZero = false
			break
		}
	}

	if !allZero && ip != "" && isLocalBindAddress(ip) {
		return []store.AuditResult{{
			Category: "firewall", Name: "fw_mysql_exposed", Title: "MySQL Exposure",
			Status: "pass", Message: fmt.Sprintf("MySQL bound to private/loopback address %s", ip),
		}}
	}

	// Wildcard or public bind — check if firewall blocks 3306
	// nft has rules, none mention 3306, and the input hook denies by
	// default: the port is blocked.
	fwBlocks3306 := hasNft && !strings.Contains(nftRules, "3306") && nftInputDefaultDeny(nftRules)
	if !fwBlocks3306 && hasIpt && !strings.Contains(iptRules, "3306") {
		for _, line := range strings.Split(iptRules, "\n") {
			if strings.HasPrefix(line, "Chain INPUT") {
				upper := strings.ToUpper(line)
				if strings.Contains(upper, "POLICY DROP") || strings.Contains(upper, "POLICY REJECT") {
					fwBlocks3306 = true
				}
				break
			}
		}
	}

	bindDesc := "wildcard (0.0.0.0)"
	if !allZero && ip != "" {
		bindDesc = ip
	}

	if fwBlocks3306 {
		return []store.AuditResult{{
			Category: "firewall", Name: "fw_mysql_exposed", Title: "MySQL Exposure",
			Status:  "warn",
			Message: fmt.Sprintf("MySQL bound to %s but firewall blocks port 3306", bindDesc),
			Fix:     "Bind MySQL to 127.0.0.1 in /etc/my.cnf: bind-address = 127.0.0.1",
		}}
	}

	return []store.AuditResult{{
		Category: "firewall", Name: "fw_mysql_exposed", Title: "MySQL Exposure",
		Status:  "fail",
		Message: fmt.Sprintf("MySQL bound to %s and port 3306 appears accessible", bindDesc),
		Fix:     "Bind MySQL to 127.0.0.1 in /etc/my.cnf and/or block port 3306 in firewall.",
	}}
}

func checkIPv6Firewall() []store.AuditResult {
	// Check if any non-loopback, non-link-local IPv6 addresses exist
	data, err := osFS.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return []store.AuditResult{{
			Category: "firewall", Name: "fw_ipv6", Title: "IPv6 Firewall",
			Status: "pass", Message: "IPv6 not active (cannot read /proc/net/if_inet6)",
			NotChecked: !errors.Is(err, os.ErrNotExist),
		}}
	}

	hasIPv6 := false
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		addr := fields[0]
		iface := fields[5]
		// Skip loopback
		if iface == "lo" {
			continue
		}
		// Skip link-local (fe80::/10)
		if strings.HasPrefix(strings.ToLower(addr), "fe80") {
			continue
		}
		hasIPv6 = true
		break
	}

	if !hasIPv6 {
		return []store.AuditResult{{
			Category: "firewall", Name: "fw_ipv6", Title: "IPv6 Firewall",
			Status: "pass", Message: "No non-link-local IPv6 addresses found",
		}}
	}

	// Check nftables for inet/ip6 family chain with input hook and default deny
	nftChains, nftErr := auditRunCmd("nft", "list", "chains")
	if nftErr == nil {
		chainsStr := strings.ToLower(string(nftChains))
		// Look for chains in inet or ip6 family with filter hook input
		// nft list chains output looks like:
		// table inet filter {
		//   chain input {
		//     type filter hook input priority filter; policy drop;
		//   }
		// }
		var currentFamily string
		for _, line := range strings.Split(chainsStr, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "table ") {
				parts := strings.Fields(trimmed)
				if len(parts) >= 3 {
					currentFamily = parts[1]
				}
			}
			if (currentFamily == "inet" || currentFamily == "ip6") &&
				strings.Contains(trimmed, "hook input") {
				if strings.Contains(trimmed, "policy drop") || strings.Contains(trimmed, "policy reject") {
					return []store.AuditResult{{
						Category: "firewall", Name: "fw_ipv6", Title: "IPv6 Firewall",
						Status: "pass", Message: fmt.Sprintf("IPv6 active; nftables %s family has default-deny input chain", currentFamily),
					}}
				}
			}
		}
	}

	// Fallback: check ip6tables
	ip6Out, err := auditRunCmd("ip6tables", "-L", "INPUT", "-n")
	if err == nil {
		for _, line := range strings.Split(string(ip6Out), "\n") {
			if strings.HasPrefix(line, "Chain INPUT") {
				upper := strings.ToUpper(line)
				if strings.Contains(upper, "POLICY DROP") || strings.Contains(upper, "POLICY REJECT") {
					return []store.AuditResult{{
						Category: "firewall", Name: "fw_ipv6", Title: "IPv6 Firewall",
						Status: "pass", Message: "IPv6 active; ip6tables INPUT chain has default-deny policy",
					}}
				}
				break
			}
		}
	}

	return []store.AuditResult{{
		Category: "firewall", Name: "fw_ipv6", Title: "IPv6 Firewall",
		Status: "fail", Message: "IPv6 is active but no default-deny input policy found",
		Fix:        "Configure ip6tables or nftables inet family with a default DROP policy for INPUT.",
		NotChecked: firewallListingFailed(nftErr, err, string(ip6Out)),
	}}
}

// --- cPanel/WHM and CloudLinux checks ---

func auditCPanel(serverType string) []store.AuditResult {
	var results []store.AuditResult

	cpConf, cpConfErr := parseCpanelConfig("/var/cpanel/cpanel.config")

	// Table-driven boolean checks on cpanel.config.
	// fix is the human-readable remediation shown in the UI.
	type cpCheck struct {
		id, title, key, wantVal string
		invert                  bool // true = fail when value matches wantVal
		fix                     string
	}
	checks := []cpCheck{
		{"cp_ssl_only", "Always Redirect to SSL", "alwaysredirecttossl", "1", false,
			"In WHM > Tweak Settings > Redirection, set 'Always redirect to SSL/TLS' to On."},
		{"cp_boxtrapper", "BoxTrapper Disabled", "skipboxtrapper", "1", false,
			"In WHM > Tweak Settings > Mail, set 'Enable BoxTrapper spam trap' to Off."},
		{"cp_password_reset", "Password Reset Disabled", "resetpass", "1", true,
			"In WHM > Tweak Settings > System, set 'Reset Password for cPanel accounts' to Off."},
		{"cp_password_reset_sub", "Subaccount Password Reset Disabled", "resetpass_sub", "1", true,
			"In WHM > Tweak Settings > System, set 'Reset Password for Subaccounts' to Off."},
		{"cp_email_passwords", "Email Passwords Disabled", "emailpasswords", "1", true,
			"In WHM > Tweak Settings > Security, set 'Send passwords when creating a new account' to Off."},
		{"cp_cookie_validation", "Cookie IP Validation", "cookieipvalidation", "strict", false,
			"In WHM > Tweak Settings > Security, set 'Cookie IP validation' to strict."},
		{"cp_remote_domains", "Remote Domains Disabled", "allowremotedomains", "1", true,
			"In WHM > Tweak Settings > Domains, set 'Allow Remote Domains' to Off."},
		{"cp_core_dumps", "Core Dumps Disabled", "coredump", "1", true,
			"In WHM > Tweak Settings > Security, set 'Generate core dumps' to Off."},
		{"cp_nobodyspam", "Nobody Spam Prevention", "nobodyspam", "1", false,
			"In WHM > Tweak Settings > Mail, set 'Prevent nobody from sending mail' to On."},
	}

	for _, c := range checks {
		val := cpConf[c.key]
		var pass bool
		if c.invert {
			pass = val != c.wantVal
		} else {
			pass = val == c.wantVal
		}
		if pass {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: c.id, Title: c.title,
				Status: "pass", Message: fmt.Sprintf("%s = %s", c.key, val),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: c.id, Title: c.title,
				Status: "fail", Message: fmt.Sprintf("%s = %s", c.key, val),
				Fix: c.fix,
			})
		}
	}

	// cp_max_emails_hour
	maxEmail := cpConf["maxemailsperhour"]
	if maxEmail != "" && maxEmail != "0" {
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cp_max_emails_hour", Title: "Max Emails Per Hour",
			Status: "pass", Message: fmt.Sprintf("maxemailsperhour = %s", maxEmail),
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cp_max_emails_hour", Title: "Max Emails Per Hour",
			Status: "fail", Message: "maxemailsperhour is not set or is 0",
			Fix: "In WHM > Tweak Settings, set 'Max emails per hour per domain' to a reasonable limit (e.g., 200).",
		})
	}
	if cpConfErr != nil {
		for i := range results {
			results[i].NotChecked = true
		}
	}

	// cp_compilers: check /usr/bin/cc permissions
	if info, err := osFS.Stat("/usr/bin/cc"); err == nil {
		perm := info.Mode().Perm()
		if perm <= 0o750 {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: "cp_compilers", Title: "Compiler Access Restricted",
				Status: "pass", Message: fmt.Sprintf("/usr/bin/cc has mode %04o", perm),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: "cp_compilers", Title: "Compiler Access Restricted",
				Status: "fail", Message: fmt.Sprintf("/usr/bin/cc has mode %04o (should be <= 0750)", perm),
				Fix: "WHM > Security Center > Compiler Access, or: chmod 750 /usr/bin/cc",
			})
		}
	} else {
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cp_compilers", Title: "Compiler Access Restricted",
			Status: "pass", Message: "No compiler found at /usr/bin/cc",
			NotChecked: !errors.Is(err, os.ErrNotExist),
		})
	}

	// cp_ftp_anonymous: parse /etc/pure-ftpd.conf
	if data, err := osFS.ReadFile("/etc/pure-ftpd.conf"); err == nil {
		noAnon := false
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.HasPrefix(trimmed, "NoAnonymous") {
				parts := strings.Fields(trimmed)
				if len(parts) >= 2 && strings.EqualFold(parts[1], "yes") {
					noAnon = true
				}
			}
		}
		if noAnon {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: "cp_ftp_anonymous", Title: "Anonymous FTP Disabled",
				Status: "pass", Message: "NoAnonymous is enabled in pure-ftpd",
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: "cp_ftp_anonymous", Title: "Anonymous FTP Disabled",
				Status: "fail", Message: "Anonymous FTP may be enabled",
				Fix: "Set 'NoAnonymous yes' in /etc/pure-ftpd.conf and restart pure-ftpd.",
			})
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cp_ftp_anonymous", Title: "Anonymous FTP Disabled",
			Status: "warn", Message: "Cannot read the setting", NotChecked: true,
		})
	}

	// cp_updates: parse /etc/cpupdate.conf
	if data, err := osFS.ReadFile("/etc/cpupdate.conf"); err == nil {
		updatesDaily := false
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.HasPrefix(strings.ToUpper(trimmed), "UPDATES=") {
				val := strings.TrimPrefix(trimmed, trimmed[:strings.Index(trimmed, "=")+1])
				if strings.EqualFold(strings.TrimSpace(val), "daily") {
					updatesDaily = true
				}
			}
		}
		if updatesDaily {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: "cp_updates", Title: "cPanel Auto-Updates",
				Status: "pass", Message: "UPDATES=daily in cpupdate.conf",
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "cpanel", Name: "cp_updates", Title: "cPanel Auto-Updates",
				Status: "warn", Message: "cPanel auto-updates not set to daily",
				Fix: "Set UPDATES=daily in /etc/cpupdate.conf or WHM > Update Preferences.",
			})
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cp_updates", Title: "cPanel Auto-Updates",
			Status: "warn", Message: "Cannot read the setting", NotChecked: true,
		})
	}

	// CloudLinux-specific checks
	if serverType == "cloudlinux" {
		results = append(results, auditCloudLinux()...)
	}

	return results
}

func parseCpanelConfig(path string) (map[string]string, error) {
	conf := make(map[string]string)
	data, err := osFS.ReadFile(path)
	if err != nil {
		return conf, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "="); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			val := strings.TrimSpace(line[idx+1:])
			conf[key] = val
		}
	}
	return conf, nil
}

func auditCloudLinux() []store.AuditResult {
	var results []store.AuditResult

	// cl_cagefs
	out, err := auditRunCmd("cagefsctl", "--cagefs-status")
	switch {
	case err != nil:
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cl_cagefs", Title: "CageFS Enabled",
			Status: "warn", Message: "Cannot check CageFS status", NotChecked: true,
		})
	case strings.Contains(string(out), "Enabled"):
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cl_cagefs", Title: "CageFS Enabled",
			Status: "pass", Message: "CageFS is enabled",
		})
	default:
		results = append(results, store.AuditResult{
			Category: "cpanel", Name: "cl_cagefs", Title: "CageFS Enabled",
			Status: "fail", Message: "CageFS is not enabled",
			Fix: "Enable CageFS: cagefsctl --enable-all",
		})
	}

	for _, sc := range []struct {
		name, title, key, expected string
		passes                     func(int) bool
	}{
		{"cl_symlink_protection", "CloudLinux Symlink Protection", "enforce_symlinksifowner", ">= 1", func(n int) bool { return n >= 1 }},
		{"cl_proc_virtualization", "CloudLinux /proc Virtualization", "proc_can_see_other_uid", "0", func(n int) bool { return n == 0 }},
	} {
		data, err := osFS.ReadFile("/proc/sys/fs/" + sc.key)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		r := store.AuditResult{Category: "cpanel", Name: sc.name, Title: sc.title}
		val := strings.TrimSpace(string(data))
		n, parseErr := strconv.Atoi(val)
		switch {
		case err != nil || parseErr != nil:
			r.Status, r.Message, r.NotChecked = "warn", "Cannot read "+sc.key, true
		case sc.passes(n):
			r.Status, r.Message = "pass", sc.key+" = "+val
		default:
			r.Status = "fail"
			r.Message = fmt.Sprintf("%s = %s (expected %s)", sc.key, val, sc.expected)
			fix := sysctlFixes[sc.name]
			r.Fix = "sysctl -w " + fix.key + "=" + fix.value
		}
		results = append(results, r)
	}

	return results
}

// --- PHP checks ---

var phpAuditNow = time.Now

// phpSecuritySupportEnds is the last day each PHP branch gets upstream
// security fixes (php.net/supported-versions.php). Branches older than the
// oldest entry are long past end of life; newer ones are still supported.
var phpSecuritySupportEnds = map[string]time.Time{
	"8.1": time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC),
	"8.2": time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
	"8.3": time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC),
	"8.4": time.Date(2028, 12, 31, 0, 0, 0, 0, time.UTC),
	"8.5": time.Date(2029, 12, 31, 0, 0, 0, 0, time.UTC),
}

func phpBranchEOL(major, minor int, now time.Time) bool {
	end, ok := phpSecuritySupportEnds[fmt.Sprintf("%d.%d", major, minor)]
	if !ok {
		return major < 8 || (major == 8 && minor < 1)
	}
	return !now.Before(end.AddDate(0, 0, 1))
}

// phpInstall is one PHP build the audit inspects and the hardening fixer
// can write a drop-in for.
type phpInstall struct {
	version        string // e.g. "8.1"
	shortID        string // e.g. "81"
	iniPath        string
	scanDir        string // additional .ini files PHP parses after iniPath
	scanFiles      []string
	scanFilesKnown bool
	fpmDir         string // for FPM pool override merging
}

// discoverPHPInstalls lists the PHP builds on the host: cPanel EA4,
// CloudLinux alt-php, or the system php binary as a fallback.
func discoverPHPInstalls(serverType string) []phpInstall {
	var installs []phpInstall

	// cPanel EA4 PHP installs
	eaInis, _ := osFS.Glob("/opt/cpanel/ea-php*/root/etc/php.ini")
	for _, ini := range eaInis {
		// Extract version from path: /opt/cpanel/ea-php81/root/etc/php.ini -> "81"
		dir := filepath.Dir(filepath.Dir(filepath.Dir(ini))) // /opt/cpanel/ea-php81/root -> /opt/cpanel/ea-php81
		base := filepath.Base(dir)                           // ea-php81
		shortID := strings.TrimPrefix(base, "ea-php")
		if len(shortID) >= 2 {
			ver := shortID[:len(shortID)-1] + "." + shortID[len(shortID)-1:]
			fpmDir := filepath.Join(dir, "root", "etc", "php-fpm.d")
			installs = append(installs, phpInstall{
				version: ver,
				shortID: shortID,
				iniPath: ini,
				scanDir: filepath.Join(dir, "root", "etc", "php.d"),
				fpmDir:  fpmDir,
			})
		}
	}

	// CloudLinux alt-php installs (skip Imunify360's internal PHP builds)
	if serverType == "cloudlinux" {
		altInis, _ := osFS.Glob("/opt/alt/php*/etc/php.ini")
		for _, ini := range altInis {
			dir := filepath.Dir(filepath.Dir(ini)) // /opt/alt/php81
			base := filepath.Base(dir)             // php81
			if strings.Contains(base, "-") {
				continue // skip php74-imunify, php81-hardened, etc.
			}
			shortID := strings.TrimPrefix(base, "php")
			if len(shortID) >= 2 {
				ver := shortID[:len(shortID)-1] + "." + shortID[len(shortID)-1:]
				// No scanDir: alt-php scans a per-user CageFS link, and the
				// PHP Selector writes global settings into php.ini itself.
				installs = append(installs, phpInstall{
					version: ver,
					// EA4 and alt-php can ship the same version. Only EA4
					// has a writable scan directory and an automatic fix.
					shortID: "alt_" + shortID,
					iniPath: ini,
				})
			}
		}
	}

	// Bare server fallback
	if len(installs) == 0 {
		out, err := auditRunCmd("php", "-i")
		if err == nil {
			scanDir := ""
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "Scan this dir for additional .ini files") {
					if parts := strings.SplitN(line, "=>", 2); len(parts) == 2 {
						if dir := strings.TrimSpace(parts[1]); dir != "(none)" {
							scanDir = dir
						}
					}
				}
				if strings.HasPrefix(line, "Loaded Configuration File") {
					parts := strings.SplitN(line, "=>", 2)
					if len(parts) == 2 {
						iniPath := strings.TrimSpace(parts[1])
						if iniPath != "(none)" && iniPath != "" {
							installs = append(installs, phpInstall{
								version: "unknown",
								shortID: "system",
								iniPath: iniPath,
							})
						}
					}
				}
			}
			if len(installs) > 0 {
				installs[0].scanDir = scanDir
				installs[0].scanFiles, installs[0].scanFilesKnown = phpAuditScannedFiles(string(out))
			}
		}
		// Try to get version for bare
		if len(installs) > 0 && installs[0].version == "unknown" {
			vout, verr := auditRunCmd("php", "-v")
			if verr == nil {
				first := strings.SplitN(string(vout), "\n", 2)[0]
				// "PHP 8.2.15 (cli) ..."
				fields := strings.Fields(first)
				if len(fields) >= 2 {
					verParts := strings.SplitN(fields[1], ".", 3)
					if len(verParts) >= 2 {
						installs[0].version = verParts[0] + "." + verParts[1]
						installs[0].shortID = verParts[0] + verParts[1]
					}
				}
			}
		}
	}
	return installs
}

func auditPHP(serverType string) []store.AuditResult {
	return auditPHPInstalls(discoverPHPInstalls(serverType))
}

// auditPHPInstalls audits the given PHP builds.
func auditPHPInstalls(installs []phpInstall) []store.AuditResult {
	var results []store.AuditResult
	for _, inst := range installs {
		data, err := osFS.ReadFile(inst.iniPath)
		complete := err == nil
		settings := phpAuditINI{"": {}}
		settings.merge(string(data), false)

		// PHP reads the scan dir in name order after php.ini, so a later
		// file overrides an earlier one.
		extra := inst.scanFiles
		if !inst.scanFilesKnown && inst.scanDir != "" {
			for _, dir := range filepath.SplitList(inst.scanDir) {
				if dir == "" {
					complete = false
					continue
				}
				files, err := osFS.Glob(filepath.Join(dir, "*.ini"))
				if err != nil {
					complete = false
				}
				slices.Sort(files)
				extra = append(extra, files...)
			}
		}
		for _, f := range extra {
			edata, eerr := osFS.ReadFile(f)
			if eerr != nil {
				complete = false
				continue
			}
			settings.merge(string(edata), false)
		}
		// Existing checks merge pool values below. Preserve the global and
		// conditional settings for the upload-progress audit.
		ini := make(map[string]string, len(settings[""]))
		for k, v := range settings[""] {
			ini[k] = v
		}
		pools := phpAuditINI{}

		// Merge FPM pool overrides if available
		if inst.fpmDir != "" {
			poolConfs, err := osFS.Glob(filepath.Join(inst.fpmDir, "*.conf"))
			if err != nil {
				complete = false
			}
			slices.Sort(poolConfs)
			for _, pc := range poolConfs {
				pdata, perr := osFS.ReadFile(pc)
				if perr != nil {
					complete = false
					continue
				}
				pools.merge(string(pdata), true)
				for _, line := range strings.Split(string(pdata), "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, ";") {
						continue
					}
					// php_admin_value[key] = val or php_value[key] = val
					for _, prefix := range []string{"php_admin_value[", "php_value["} {
						if strings.HasPrefix(line, prefix) {
							rest := strings.TrimPrefix(line, prefix)
							if idx := strings.Index(rest, "]"); idx > 0 {
								key := rest[:idx]
								valPart := rest[idx+1:]
								if eqIdx := strings.Index(valPart, "="); eqIdx >= 0 {
									val := strings.TrimSpace(valPart[eqIdx+1:])
									ini[key] = val
								}
							}
						}
					}
				}
			}
		}

		suffix := inst.shortID
		first := len(results)

		// php_version check
		major, minor := parsePHPVersion(inst.version)
		if major > 0 {
			if phpBranchEOL(major, minor, phpAuditNow()) {
				results = append(results, store.AuditResult{
					Category: "php", Name: "php_version_" + suffix, Title: fmt.Sprintf("PHP %s Version", inst.version),
					Status: "fail", Message: fmt.Sprintf("PHP %s is end-of-life", inst.version),
					Fix: fmt.Sprintf("Upgrade PHP %s to a supported branch. Upstream no longer releases fixes for it; confirm any vendor backport in the package changelog.", inst.version),
				})
			} else {
				results = append(results, store.AuditResult{
					Category: "php", Name: "php_version_" + suffix, Title: fmt.Sprintf("PHP %s Version", inst.version),
					Status: "pass", Message: fmt.Sprintf("PHP %s is supported", inst.version),
				})
			}
		}

		// php_disable_functions
		df := strings.TrimSpace(ini["disable_functions"])
		if df == "" || strings.EqualFold(df, "none") {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_disable_functions_" + suffix, Title: fmt.Sprintf("PHP %s disable_functions", inst.version),
				Status: "fail", Message: "disable_functions is empty",
				Fix: fmt.Sprintf("Set disable_functions in %s to include dangerous functions like exec, system, passthru, shell_exec, popen, proc_open.", inst.iniPath),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_disable_functions_" + suffix, Title: fmt.Sprintf("PHP %s disable_functions", inst.version),
				Status: "pass", Message: "disable_functions is configured",
			})
		}

		// php_expose
		expose := strings.TrimSpace(strings.ToLower(ini["expose_php"]))
		if expose == "off" || expose == "0" {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_expose_" + suffix, Title: fmt.Sprintf("PHP %s expose_php", inst.version),
				Status: "pass", Message: "expose_php is off",
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_expose_" + suffix, Title: fmt.Sprintf("PHP %s expose_php", inst.version),
				Status: "warn", Message: "expose_php is on — PHP version disclosed in headers",
				Fix: fmt.Sprintf("Set expose_php = Off in %s", inst.iniPath),
			})
		}

		// php_allow_url_fopen
		auf := strings.TrimSpace(strings.ToLower(ini["allow_url_fopen"]))
		if auf == "off" || auf == "0" {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_allow_url_fopen_" + suffix, Title: fmt.Sprintf("PHP %s allow_url_fopen", inst.version),
				Status: "pass", Message: "allow_url_fopen is off",
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_allow_url_fopen_" + suffix, Title: fmt.Sprintf("PHP %s allow_url_fopen", inst.version),
				Status: "warn", Message: "allow_url_fopen is on — remote file inclusion risk",
				Fix: fmt.Sprintf("Set allow_url_fopen = Off in %s", inst.iniPath),
			})
		}

		// php_enable_dl
		edl := strings.TrimSpace(strings.ToLower(ini["enable_dl"]))
		if edl == "on" || edl == "1" {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_enable_dl_" + suffix, Title: fmt.Sprintf("PHP %s enable_dl", inst.version),
				Status: "fail", Message: "enable_dl is on — allows loading arbitrary shared objects",
				Fix: fmt.Sprintf("Set enable_dl = Off in %s", inst.iniPath),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_enable_dl_" + suffix, Title: fmt.Sprintf("PHP %s enable_dl", inst.version),
				Status: "pass", Message: "enable_dl is off",
			})
		}

		offFix := func(setting string) string {
			if inst.scanDir != "" && !strings.Contains(inst.scanDir, string(filepath.ListSeparator)) {
				return fmt.Sprintf("Add %s = Off to an .ini file in %s", setting, inst.scanDir)
			}
			return fmt.Sprintf("Set %s = Off in %s", setting, inst.iniPath)
		}

		// php_upload_progress: on by default, and its handler runs on any
		// multipart POST during request startup, before any script or
		// auto_prepend file, so only this switch removes that code path.
		if !complete || !settings.settingDisabled(phpUploadProgressKey, pools) {
			fix := offFix(phpUploadProgressKey)
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_upload_progress_" + suffix, Title: fmt.Sprintf("PHP %s session upload progress", inst.version),
				Status: "warn", Message: "session.upload_progress.enabled is on or could not be confirmed off in all inspected settings",
				Fix: fix + ", check site and FPM pool overrides, then restart PHP and verify the web configuration.",
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "php", Name: "php_upload_progress_" + suffix, Title: fmt.Sprintf("PHP %s session upload progress", inst.version),
				Status: "pass", Message: "session.upload_progress.enabled is off in all inspected settings",
			})
		}

		// php_fatal_error_backtraces: PHP 8.5 added the setting, on by
		// default. The CVE-2026-109619 advisory names turning it off as the
		// mitigation for unpatched builds. Scripts can still enable it at
		// runtime, so a pass means the configured default is off.
		if major > 8 || (major == 8 && minor >= 5) {
			name := "php_fatal_error_backtraces_" + suffix
			title := fmt.Sprintf("PHP %s fatal error backtraces", inst.version)
			if !complete || !settings.settingDisabled(phpFatalErrorBacktracesKey, pools) {
				results = append(results, store.AuditResult{
					Category: "php", Name: name, Title: title,
					Status: "warn", Message: "fatal_error_backtraces is on or could not be confirmed off in all inspected settings",
					Fix: offFix(phpFatalErrorBacktracesKey) + ", check site and FPM pool overrides, then restart PHP.",
				})
			} else {
				results = append(results, store.AuditResult{
					Category: "php", Name: name, Title: title,
					Status: "pass", Message: "fatal_error_backtraces is off in all inspected settings; scripts can still enable it at runtime",
				})
			}
		}

		// A file that could not be read can set any of these either way.
		if !complete {
			for i := first; i < len(results); i++ {
				results[i].NotChecked = !strings.HasPrefix(results[i].Name, "php_version_")
			}
		}
	}

	return results
}

func parsePHPIni(content string) map[string]string {
	ini := phpAuditINI{"": {}}
	ini.merge(content, false)
	return ini[""]
}

func parsePHPVersion(ver string) (int, int) {
	parts := strings.SplitN(ver, ".", 3)
	if len(parts) < 2 {
		return 0, 0
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	return major, minor
}

// --- Web server checks ---

func auditWebServer() []store.AuditResult {
	var results []store.AuditResult
	if configPath := findWebServerConfigPath(platform.Detect()); configPath != "" {
		results = append(results, auditApacheDirectives(configPath)...)
	}
	return append(results, auditWebTLS()...)
}

// findWebServerConfigPath returns the active Apache-compatible main file.
// Native LiteSpeed XML uses different syntax; cPanel LiteSpeed consumes the
// EA4 Apache tree and is the only LiteSpeed case this audit can inspect.
func findWebServerConfigPath(info platform.Info) string {
	if info.WebServer == platform.WSLiteSpeed && !info.IsCPanel() {
		return ""
	}

	// A selected root is authoritative even when its main file is missing.
	// Falling back could report another server's direct logs as this one's.
	if root := info.ApacheConfigDir; root != "" {
		var main string
		switch {
		case info.IsCPanel() && filepath.Base(filepath.Clean(root)) == "conf":
			// Older cPanel detection supplies the conf directory itself.
			main = filepath.Join(root, "httpd.conf")
		case info.IsCPanel(), info.IsRHELFamily():
			main = filepath.Join(root, "conf", "httpd.conf")
		case info.IsDebianFamily():
			main = filepath.Join(root, "apache2.conf")
		default:
			main = filepath.Join(root, "httpd.conf")
		}
		// Packages such as php-fpm leave Apache snippet directories on
		// hosts another web server runs; no main file there means no Apache.
		if info.WebServer != platform.WSApache && !info.IsCPanel() {
			if _, err := osFS.Stat(main); errors.Is(err, os.ErrNotExist) {
				return ""
			}
		}
		return main
	}
	if info.IsCPanel() {
		return "/etc/apache2/conf/httpd.conf"
	}
	var candidates []string
	switch {
	case info.IsDebianFamily():
		candidates = append(candidates, "/etc/apache2/apache2.conf")
	case info.IsRHELFamily():
		candidates = append(candidates, "/etc/httpd/conf/httpd.conf")
	case len(candidates) == 0:
		candidates = append(candidates, "/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf")
	}

	seen := make(map[string]bool)
	for _, p := range candidates {
		if seen[p] {
			continue
		}
		seen[p] = true
		if _, err := osFS.Stat(p); err == nil {
			return p
		} else if !errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
	return ""
}

// auditApacheDirectivesMaxScopes caps how many indexing scopes a single
// finding names, so a host with hundreds of vhosts still gets a readable
// message.
const auditApacheDirectivesMaxScopes = 5

// auditApacheDirectives checks the effective Apache configuration after
// Include and IncludeOptional targets have been spliced into place.
func auditApacheDirectives(configPath string) []store.AuditResult {
	var results []store.AuditResult

	lines, assemblyComplete := assembleApacheConfigWithStatus(configPath)

	type directiveCheck struct {
		id, title, directive string
		goodValues           []string
		allowScoped          bool
	}
	dirChecks := []directiveCheck{
		{"web_server_tokens", "ServerTokens", "ServerTokens", []string{"prod", "productonly"}, false},
		{"web_server_signature", "ServerSignature", "ServerSignature", []string{"off"}, true},
		{"web_trace_enable", "TraceEnable", "TraceEnable", []string{"off"}, false},
		{"web_file_etag", "FileETag", "FileETag", []string{"none"}, true},
	}

	for _, dc := range dirChecks {
		values, configValid := apacheDirectiveValues(lines, dc.directive)
		var serverValue *apacheDirectiveValue
		var unsafeValue *apacheDirectiveValue
		var unsafeConditional *apacheDirectiveValue
		for i := range values {
			value := &values[i]
			if value.Scope == "server config" && !value.Conditional {
				serverValue = value
			}
			if value.Scope != "server config" && !dc.allowScoped {
				configValid = false
				continue
			}
			if apacheDirectiveValueIsGood(value.Value, dc.goodValues) {
				continue
			}
			if value.Conditional {
				unsafeConditional = value
			} else {
				unsafeValue = value
				break
			}
		}

		if unsafeValue != nil {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: dc.id, Title: dc.title,
				Status: "fail", Message: fmt.Sprintf("%s = %s in %s (%s)", dc.directive, unsafeValue.Value, unsafeValue.Scope, unsafeValue.File),
				Fix: fmt.Sprintf("Set '%s %s' in %s", dc.directive, dc.goodValues[0], unsafeValue.File),
			})
			continue
		}
		if unsafeConditional != nil {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: dc.id, Title: dc.title,
				Status: "warn", Message: fmt.Sprintf("%s may be %s in conditional %s scope (%s)", dc.directive, unsafeConditional.Value, unsafeConditional.Scope, unsafeConditional.File),
				Fix: fmt.Sprintf("Set '%s %s' in %s", dc.directive, dc.goodValues[0], unsafeConditional.File),
			})
			continue
		}
		if serverValue == nil {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: dc.id, Title: dc.title,
				Status: "warn", Message: fmt.Sprintf("%s not set in %s or its included snippets", dc.directive, configPath),
				Fix:        fmt.Sprintf("Add '%s %s' to %s", dc.directive, dc.goodValues[0], configPath),
				NotChecked: !assemblyComplete || !configValid,
			})
			continue
		}
		if assemblyComplete && configValid {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: dc.id, Title: dc.title,
				Status: "pass", Message: fmt.Sprintf("%s = %s (%s)", dc.directive, serverValue.Value, serverValue.File),
			})
			continue
		}
		results = append(results, store.AuditResult{
			Category: "webserver", Name: dc.id, Title: dc.title,
			Status: "warn", Message: fmt.Sprintf("%s appears secure, but the Apache configuration could not be fully evaluated", dc.directive),
			NotChecked: true,
		})
	}

	scopes, optionsValid := apacheIndexesScopesWithStatus(lines)
	if len(scopes) == 0 {
		if !assemblyComplete || !optionsValid {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: "web_directory_listing", Title: "Directory Listing",
				Status: "warn", Message: "Apache Options could not be fully evaluated", NotChecked: true,
			})
			return results
		}
		results = append(results, store.AuditResult{
			Category: "webserver", Name: "web_directory_listing", Title: "Directory Listing",
			Status: "pass", Message: "No configured scope enables directory listing",
		})
		return results
	}

	shown := scopes
	suffix := ""
	if len(shown) > auditApacheDirectivesMaxScopes {
		suffix = fmt.Sprintf(" (+%d more)", len(shown)-auditApacheDirectivesMaxScopes)
		shown = shown[:auditApacheDirectivesMaxScopes]
	}
	results = append(results, store.AuditResult{
		Category: "webserver", Name: "web_directory_listing", Title: "Directory Listing",
		Status:  "warn",
		Message: fmt.Sprintf("Directory listing enabled in: %s%s", strings.Join(shown, ", "), suffix),
		Fix:     "Replace 'Indexes' with '-Indexes' in the Options directive of each scope listed.",
	})
	return results
}

func apacheDirectiveValueIsGood(value string, goodValues []string) bool {
	for _, good := range goodValues {
		if strings.EqualFold(value, good) {
			return true
		}
	}
	return false
}

// auditWebTLS probes the local HTTPS listener for legacy TLS versions.
func auditWebTLS() []store.AuditResult {
	var results []store.AuditResult
	for _, tc := range []struct {
		id, title, flag, version string
	}{
		{"web_tls_version", "Legacy TLS Disabled", "-tls1", "TLSv1.0"},
		{"web_tls11_version", "TLS 1.1 Disabled", "-tls1_1", "TLSv1.1"},
	} {
		out, err := auditRunCmd("openssl", "s_client", "-connect", "localhost:443", tc.flag)
		output := string(out)
		// If the handshake succeeds, output contains "SSL-Session:" without ":error:" on the same handshake
		succeeded := err == nil && strings.Contains(output, "SSL-Session:") && !strings.Contains(output, ":error:")
		if succeeded {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: tc.id, Title: tc.title,
				Status: "fail", Message: fmt.Sprintf("Server accepts %s connections", tc.version),
				Fix: fmt.Sprintf("Disable %s in your web server's SSL configuration. Minimum should be TLSv1.2.", tc.version),
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "webserver", Name: tc.id, Title: tc.title,
				Status: "pass", Message: fmt.Sprintf("%s is rejected", tc.version),
				// A TCP connection alone proves nothing when the local
				// OpenSSL policy prevents even sending a ClientHello.
				NotChecked: !strings.Contains(output, "CONNECTED(") || !strings.Contains(strings.ToLower(output), " alert"),
			})
		}
	}
	return results
}

// --- Mail checks ---

// detectMTA is a seam so tests can pin the host's mail stack.
var detectMTA = platform.DetectMTA
var isCPanelHost = func() bool { return platform.Detect().IsCPanel() }

func auditMail() []store.AuditResult {
	var results []store.AuditResult

	// mail_root_forwarder
	if info, err := osFS.Stat("/root/.forward"); err != nil {
		results = append(results, store.AuditResult{
			Category: "mail", Name: "mail_root_forwarder", Title: "Root Mail Forwarder",
			Status: "warn", Message: "/root/.forward does not exist — root mail may go unread",
			Fix:        "Create /root/.forward with an email address to receive root's mail.",
			NotChecked: !errors.Is(err, os.ErrNotExist),
		})
	} else if info.Size() == 0 {
		results = append(results, store.AuditResult{
			Category: "mail", Name: "mail_root_forwarder", Title: "Root Mail Forwarder",
			Status: "warn", Message: "/root/.forward is empty — root mail may go unread",
			Fix: "Add an email address to /root/.forward to receive root's mail.",
		})
	} else {
		results = append(results, store.AuditResult{
			Category: "mail", Name: "mail_root_forwarder", Title: "Root Mail Forwarder",
			Status: "pass", Message: "Root mail forwarding is configured",
		})
	}

	// Exim-specific checks only run where exim is the delivery agent.
	// Reporting them on a postfix host produced both phantom warnings
	// and a fabricated pass for a cPanel-only override file.
	if detectMTA() == platform.MTAExim {
		// Get exim config for multiple checks
		eximOut, eximErr := auditRunCmd("exim", "-bP")
		eximConfig := ""
		if eximErr == nil {
			eximConfig = string(eximOut)
		}

		// mail_exim_logging
		if eximConfig != "" {
			lower := strings.ToLower(eximConfig)
			if strings.Contains(lower, "+arguments") || strings.Contains(lower, "+all") {
				results = append(results, store.AuditResult{
					Category: "mail", Name: "mail_exim_logging", Title: "Exim Argument Logging",
					Status: "pass", Message: "Exim logs include +arguments",
				})
			} else {
				results = append(results, store.AuditResult{
					Category: "mail", Name: "mail_exim_logging", Title: "Exim Argument Logging",
					Status: "warn", Message: "Exim log_selector does not include +arguments",
					Fix: "Add '+arguments' to log_selector in exim configuration for better forensics.",
				})
			}
		} else {
			results = append(results, store.AuditResult{
				Category: "mail", Name: "mail_exim_logging", Title: "Exim Argument Logging",
				Status: "warn", Message: "Cannot query exim configuration", NotChecked: true,
			})
		}

		// mail_exim_tls: check for SSLv2 in tls_require_ciphers
		// +no_sslv2 in openssl_options means SSLv2 is DISABLED (good).
		// Only flag if SSLv2 is referenced WITHOUT +no_ prefix.
		if eximConfig != "" {
			lower := strings.ToLower(eximConfig)
			hasSslv2 := strings.Contains(lower, "sslv2")
			isDisabled := strings.Contains(lower, "+no_sslv2") || strings.Contains(lower, "no_sslv2")
			if hasSslv2 && !isDisabled {
				results = append(results, store.AuditResult{
					Category: "mail", Name: "mail_exim_tls", Title: "Exim TLS Ciphers",
					Status: "fail", Message: "Exim allows SSLv2 connections",
					Fix: "Add '+no_sslv2' to openssl_options in exim configuration.",
				})
			} else {
				results = append(results, store.AuditResult{
					Category: "mail", Name: "mail_exim_tls", Title: "Exim TLS Ciphers",
					Status: "pass", Message: "SSLv2 is disabled in exim TLS configuration",
				})
			}
		} else {
			results = append(results, store.AuditResult{
				Category: "mail", Name: "mail_exim_tls", Title: "Exim TLS Ciphers",
				Status: "warn", Message: "Cannot query exim TLS configuration", NotChecked: true,
			})
		}

		// require_secure_auth is a cPanel-managed Exim setting. Other Exim
		// packages do not use this file or option.
		if isCPanelHost() {
			if data, err := osFS.ReadFile("/etc/exim.conf.localopts"); err == nil {
				disabled, valid := cpanelSecureAuthDisabled(data)
				switch {
				case !valid:
					results = append(results, store.AuditResult{
						Category: "mail", Name: "mail_secure_auth", Title: "Exim Secure Authentication",
						Status: "warn", Message: "Cannot evaluate require_secure_auth in /etc/exim.conf.localopts", NotChecked: true,
					})
				case disabled:
					results = append(results, store.AuditResult{
						Category: "mail", Name: "mail_secure_auth", Title: "Exim Secure Authentication",
						Status: "fail", Message: "require_secure_auth is disabled in /etc/exim.conf.localopts",
						Fix: "Remove or set require_secure_auth=1 in /etc/exim.conf.localopts.",
					})
				default:
					results = append(results, store.AuditResult{
						Category: "mail", Name: "mail_secure_auth", Title: "Exim Secure Authentication",
						Status: "pass", Message: "Secure authentication is not disabled",
					})
				}
			} else if errors.Is(err, os.ErrNotExist) {
				results = append(results, store.AuditResult{
					Category: "mail", Name: "mail_secure_auth", Title: "Exim Secure Authentication",
					Status: "pass", Message: "No local exim overrides file found (default is secure)",
				})
			} else {
				results = append(results, store.AuditResult{
					Category: "mail", Name: "mail_secure_auth", Title: "Exim Secure Authentication",
					Status: "warn", Message: "Cannot read /etc/exim.conf.localopts", NotChecked: true,
				})
			}
		}
	}

	if detectMTA() == platform.MTAPostfix {
		results = append(results, auditPostfix()...)
	}

	// mail_dovecot_tls: check ssl_min_protocol
	// Use 'doveconf -a' for the effective config — cPanel manages Dovecot
	// settings outside the standard config files, so file parsing misses
	// them. Routed through cmdExec so tests can mock the doveconf output.
	dovecotTLS := false
	out, err := cmdExec.Run("doveconf", "-a")
	// A timeout comes back as an empty answer without an error.
	dovecotUnread := err == nil && len(out) == 0
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "ssl_min_protocol") {
				val := strings.TrimSpace(strings.TrimPrefix(trimmed, "ssl_min_protocol"))
				val = strings.TrimLeft(val, "= ")
				if strings.Contains(val, "TLSv1.2") || strings.Contains(val, "TLSv1.3") {
					dovecotTLS = true
				}
			}
		}
	} else {
		dovecotUnread = !errors.Is(err, exec.ErrNotFound)
		// Fallback: try config files
		for _, path := range []string{"/etc/dovecot/conf.d/10-ssl.conf", "/etc/dovecot/dovecot.conf"} {
			data, readErr := osFS.ReadFile(path)
			if readErr != nil {
				dovecotUnread = dovecotUnread || !errors.Is(readErr, os.ErrNotExist)
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				if strings.HasPrefix(trimmed, "ssl_min_protocol") {
					val := strings.TrimSpace(strings.TrimPrefix(trimmed, "ssl_min_protocol"))
					val = strings.TrimLeft(val, "= ")
					if strings.Contains(val, "TLSv1.2") || strings.Contains(val, "TLSv1.3") {
						dovecotTLS = true
					}
				}
			}
		}
	}
	if dovecotTLS {
		results = append(results, store.AuditResult{
			Category: "mail", Name: "mail_dovecot_tls", Title: "Dovecot TLS Minimum",
			Status: "pass", Message: "Dovecot ssl_min_protocol is TLSv1.2 or higher", NotChecked: dovecotUnread,
		})
	} else {
		if _, err := osFS.Stat("/etc/dovecot/dovecot.conf"); err != nil {
			results = append(results, store.AuditResult{
				Category: "mail", Name: "mail_dovecot_tls", Title: "Dovecot TLS Minimum",
				Status: "warn", Message: "Dovecot configuration not found", NotChecked: true,
			})
		} else {
			results = append(results, store.AuditResult{
				Category: "mail", Name: "mail_dovecot_tls", Title: "Dovecot TLS Minimum",
				Status: "fail", Message: "Dovecot ssl_min_protocol not set to TLSv1.2 or higher",
				Fix:        "Set 'ssl_min_protocol = TLSv1.2' in /etc/dovecot/conf.d/10-ssl.conf.",
				NotChecked: dovecotUnread,
			})
		}
	}

	return results
}

func cpanelSecureAuthDisabled(data []byte) (disabled, valid bool) {
	valid = true
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		assignment, _, _ := strings.Cut(line, "#")
		key, value, found := strings.Cut(assignment, "=")
		if !found || !strings.EqualFold(strings.TrimSpace(key), "require_secure_auth") {
			continue
		}
		switch strings.TrimSpace(value) {
		case "0":
			disabled, valid = true, true
		case "1":
			disabled, valid = false, true
		default:
			disabled, valid = false, false
		}
	}
	return disabled, valid
}

func webUsersWithNobody(users []string) []string {
	if slices.Contains(users, "nobody") {
		return users
	}
	return append(append([]string(nil), users...), "nobody")
}

// auditWebUserCrontab reports a crontab with content for any web-server
// user. The result keeps the historical os_nobody_cron name so stored
// audits and dashboards stay comparable across platforms.
func auditWebUserCrontab(spoolDir string, users []string) store.AuditResult {
	unread := false
	for _, user := range users {
		info, err := osFS.Stat(filepath.Join(spoolDir, user))
		if err != nil {
			unread = unread || !errors.Is(err, os.ErrNotExist)
			continue
		}
		if info.Size() == 0 {
			continue
		}
		return store.AuditResult{
			Category: "os", Name: "os_nobody_cron", Title: "Web User Crontab",
			Status: "fail", Message: fmt.Sprintf("web server user %s has a crontab with content", user),
			Fix: fmt.Sprintf("Review and remove: crontab -u %s -r", user),
		}
	}
	return store.AuditResult{
		Category: "os", Name: "os_nobody_cron", Title: "Web User Crontab",
		Status: "pass", Message: fmt.Sprintf("No crontab with content for web server user(s) %s", strings.Join(users, ", ")),
		NotChecked: unread,
	}
}

// checkFirewallDefaultPolicy audits the default policy of the chain that
// filters inbound traffic. Only an nft chain on the input hook counts: a
// Docker host carries "policy drop" on its FORWARD chain while INPUT stays
// at accept, and that used to pass this audit.
func checkFirewallDefaultPolicy(hasNft bool, nftRules string, hasIpt bool, iptRules string) store.AuditResult {
	defaultDeny := hasNft && nftInputDefaultDeny(nftRules)
	if !defaultDeny && hasIpt {
		for _, line := range strings.Split(iptRules, "\n") {
			if strings.HasPrefix(line, "Chain INPUT") {
				upper := strings.ToUpper(line)
				if strings.Contains(upper, "POLICY DROP") || strings.Contains(upper, "POLICY REJECT") {
					defaultDeny = true
				}
				break
			}
		}
	}
	if defaultDeny {
		return store.AuditResult{
			Category: "firewall", Name: "fw_default_policy", Title: "Default INPUT Policy",
			Status: "pass", Message: "INPUT chain has default-deny policy",
		}
	}
	return store.AuditResult{
		Category: "firewall", Name: "fw_default_policy", Title: "Default INPUT Policy",
		Status: "fail", Message: "INPUT chain does not have a DROP/REJECT policy",
		Fix: "Set the default INPUT policy to DROP: iptables -P INPUT DROP (or nft equivalent).",
	}
}

// nftInputDefaultDeny reports whether an nft ruleset has a drop or reject
// policy on a chain hooked at input. nft prints the hook and the policy on
// one line; a policy on a following line inside the same chain also counts.
func nftInputDefaultDeny(nftRules string) bool {
	inChain := false
	chainDepth := 0
	inputHook := false
	denyPolicy := false
	for _, raw := range strings.Split(nftRules, "\n") {
		line := strings.ToLower(strings.TrimSpace(nftCodeOnly(raw)))
		opens := strings.Count(line, "{")
		closes := strings.Count(line, "}")
		if strings.HasPrefix(line, "chain ") {
			inChain = true
			chainDepth = 0
			inputHook = false
			denyPolicy = false
		}
		if !inChain {
			continue
		}
		inputHook = inputHook || nftHasWordPair(line, "hook", "input")
		denyPolicy = denyPolicy || nftHasWordPair(line, "policy", "drop") || nftHasWordPair(line, "policy", "reject")
		if inputHook && denyPolicy {
			return true
		}
		chainDepth += opens - closes
		if chainDepth <= 0 && closes > 0 {
			inChain = false
		}
	}
	return false
}

func nftCodeOnly(line string) string {
	var b strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '#' {
			break
		}
		if c == '\'' || c == '"' {
			quote = c
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func nftHasWordPair(line, first, second string) bool {
	words := strings.FieldsFunc(line, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
	})
	for i := 1; i < len(words); i++ {
		if words[i-1] == first && words[i] == second {
			return true
		}
	}
	return false
}
