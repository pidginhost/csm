package checks

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// CheckKernelModules compares loaded kernel modules against baseline.
// All modules present at baseline time are considered known.
// Only modules loaded AFTER baseline trigger alerts.
func CheckKernelModules(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	var findings []alert.Finding

	modules := loadModuleList()
	if len(modules) == 0 {
		return nil
	}

	// Check if baseline exists for kernel modules
	_, baselineExists := store.GetRaw("_kmod_baseline_set")

	if !baselineExists {
		// First run - store all current modules as baseline
		for _, mod := range modules {
			store.SetRaw("_kmod:"+mod, "baseline")
		}
		store.SetRaw("_kmod_baseline_set", "true")
		store.SetRaw(kmodLastScanKey, time.Now().UTC().Format(time.RFC3339Nano))
		return nil
	}

	now := time.Now()
	pkgActive := filesModifiedSince(kmodPkgTransactionFiles, kmodPkgCutoff(store, now))
	ownFirewall := firewallOwnModules(cfg.StatePath)
	store.SetRaw(kmodLastScanKey, now.UTC().Format(time.RFC3339Nano))

	// Check for modules not seen at baseline
	for _, mod := range modules {
		key := "_kmod:" + mod
		// A firewall warning belongs to one module instance. Once the
		// evidence expires, a load under the same name needs its own review.
		previous, known := store.GetRaw(key)
		if !known || previous == "firewall" && !ownFirewall[mod] {
			f := alert.Finding{
				Severity: alert.High,
				Check:    "kernel_module",
				Message:  fmt.Sprintf("New kernel module loaded after baseline: %s", mod),
				Details:  "This module was not present when CSM baseline was set. Verify it is legitimate.",
			}
			if pkgActive && kmodUpgradeModules[mod] {
				f.Severity = alert.Warning
				f.Details += " [demoted: package manager active since the previous module scan]"
			}
			status := "new"
			if ownFirewall[mod] {
				status = "firewall"
				f.Severity = alert.Warning
				f.Details += " [demoted: loaded while CSM installed its own firewall rules]"
			}
			findings = append(findings, f)
			store.SetRaw(key, status)
		}
	}

	return findings
}

// kmodLastScanKey records when CheckKernelModules last read /proc/modules,
// so package activity can be matched to the interval in which a module
// appeared rather than to the two-minute window used by write events.
const kmodLastScanKey = "_kmod_last_scan"

// kmodPkgWindowMax bounds how far back package activity may excuse a new
// module. The check runs on the critical tier (minutes apart); after a long
// daemon outage an old upgrade must not demote a module loaded much later.
const kmodPkgWindowMax = 30 * time.Minute

// kmodPkgTransactionFiles change only when a package transaction runs.
// dnf.log and dnf.rpm.log are left out: dnf makecache rewrites both hourly
// without installing anything, which would excuse any module loaded then.
var kmodPkgTransactionFiles = []string{
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages",
	"/var/log/yum.log",
	"/var/log/dpkg.log",
	"/var/log/apt/history.log",
}

// kmodUpgradeModules lists the modules package scriptlets load on demand
// that may demote during a transaction. Unprivileged users can autoload
// most modules and can watch the package logs, so every other module,
// algif_aead (the Copy Fail entry point) included, stays High.
var kmodUpgradeModules = map[string]bool{
	"af_alg":     true,
	"algif_hash": true,
}

// firewallOwnModules lists the packet filter modules the kernel loaded while
// CSM installed its own ruleset, ten or so at the first firewall start. A
// variable so tests can stand in for the firewall's saved list.
var firewallOwnModules = firewall.OwnModules

// kmodPkgCutoff returns the start of the interval in which a newly listed
// module was loaded: the previous scan, clamped to kmodPkgWindowMax, or
// pkgWindowDefault when no previous scan was recorded.
//
// Package upgrades load modules on demand (af_alg and algif_hash from
// systemd or cryptsetup scriptlets, for example), usually minutes before
// the next scan reads /proc/modules. The 2-minute pkgWindowDefault missed
// those, so a routine apt upgrade opened a HIGH host_integrity_risk
// incident.
func kmodPkgCutoff(store *state.Store, now time.Time) time.Time {
	floor := now.Add(-kmodPkgWindowMax)
	raw, ok := store.GetRaw(kmodLastScanKey)
	if !ok {
		return now.Add(-pkgWindowDefault)
	}
	last, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || last.After(now) {
		return now.Add(-pkgWindowDefault)
	}
	if last.Before(floor) {
		return floor
	}
	return last
}

func loadModuleList() []string {
	f, err := osFS.Open("/proc/modules")
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var modules []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 1 {
			modules = append(modules, fields[0])
		}
	}
	return modules
}

// CheckRPMIntegrity verifies critical system binaries haven't been modified.
// Only checks a small set of security-critical packages. Dispatches to
// rpm -V on RHEL-family systems and debsums/dpkg --verify on Debian family.
func CheckRPMIntegrity(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	info := platform.Detect()
	switch {
	case info.IsRHELFamily():
		return checkRPMPackageIntegrity(rpmCriticalPackages)
	case info.IsDebianFamily():
		return checkDebianPackageIntegrity(debianCriticalPackages)
	}
	return nil
}

var rpmCriticalPackages = []string{
	"openssh-server",
	"shadow-utils",
	"sudo",
	"coreutils",
	"util-linux",
	"passwd",
}

var debianCriticalPackages = []string{
	"openssh-server",
	"passwd",
	"sudo",
	"coreutils",
	"util-linux",
	"login",
}

func checkRPMPackageIntegrity(packages []string) []alert.Finding {
	var findings []alert.Finding

	for _, pkg := range packages {
		// rpm -V exits non-zero when it finds problems; treat that as
		// "findings present" rather than command failure.
		out, err := runCmdAllowNonZero("rpm", "-V", pkg)
		if err != nil || out == nil {
			continue
		}

		output := strings.TrimSpace(string(out))
		if output == "" {
			continue
		}

		// Parse rpm -V output: each line starts with flags
		// S=size, 5=md5, T=mtime, etc. We care about S, 5, and M (mode)
		for _, line := range strings.Split(output, "\n") {
			if len(line) < 9 {
				continue
			}
			flags := line[:9]
			file := strings.TrimSpace(line[9:])

			// Skip config files (c) and documentation (d)
			if strings.Contains(line, " c ") || strings.Contains(line, " d ") {
				continue
			}

			// Check for size (S) or checksum (5) changes. Config and doc files
			// were already skipped above; report any tampered executable or
			// shared library regardless of directory.
			if strings.Contains(flags, "S") || strings.Contains(flags, "5") {
				if looksExecutableOrLibrary(file) {
					findings = append(findings, alert.Finding{
						Severity: alert.Critical,
						Check:    "rpm_integrity",
						Message:  fmt.Sprintf("Modified system binary or library: %s (package: %s)", file, pkg),
						Details:  fmt.Sprintf("RPM verification flags: %s", flags),
					})
				}
			}
		}
	}

	return findings
}

// checkDebianPackageIntegrity verifies Debian/Ubuntu packages using debsums
// (from the debsums package) when available, falling back to dpkg --verify
// (built into dpkg and always present).
func checkDebianPackageIntegrity(packages []string) []alert.Finding {
	// Prefer debsums: it's the Debian equivalent of `rpm -V` and reports
	// changed files vs. the md5sum shipped by the package.
	if _, err := cmdExec.LookPath("debsums"); err == nil {
		return checkDebsums(packages)
	}
	return checkDpkgVerify(packages)
}

func checkDebsums(packages []string) []alert.Finding {
	var findings []alert.Finding
	for _, pkg := range packages {
		// debsums -c exits 2 when it finds mismatches; treat as findings.
		out, err := runCmdAllowNonZero("debsums", "-c", pkg)
		if err != nil || out == nil {
			continue
		}
		for _, file := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			file = strings.TrimSpace(file)
			if file == "" {
				continue
			}
			if !looksExecutableOrLibrary(file) {
				continue
			}
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "dpkg_integrity",
				Message:  fmt.Sprintf("Modified system binary or library: %s (package: %s)", file, pkg),
				Details:  "debsums reported md5 mismatch against the package manifest.",
			})
		}
	}
	return findings
}

func checkDpkgVerify(packages []string) []alert.Finding {
	var findings []alert.Finding
	for _, pkg := range packages {
		// dpkg --verify exits 1 when it finds mismatches; treat as findings.
		out, err := runCmdAllowNonZero("dpkg", "--verify", pkg)
		if err != nil || out == nil {
			continue
		}
		// dpkg --verify prints lines like:
		//   ??5??????   /usr/bin/passwd
		// where position 2 == '5' means md5 mismatch.
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if len(line) < 10 {
				continue
			}
			flags := line[:9]
			file := strings.TrimSpace(line[9:])
			// Skip config files (marked with 'c' after flags).
			if strings.Contains(line, " c ") {
				continue
			}
			if !strings.Contains(flags, "5") && !strings.Contains(flags, "S") {
				continue
			}
			if !looksExecutableOrLibrary(file) {
				continue
			}
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "dpkg_integrity",
				Message:  fmt.Sprintf("Modified system binary or library: %s (package: %s)", file, pkg),
				Details:  fmt.Sprintf("dpkg --verify flags: %s", flags),
			})
		}
	}
	return findings
}

// looksExecutableOrLibrary reports whether the installed file at path is an
// executable or a shared library. A package-integrity mismatch on one of these
// is the threat we care about (a trojaned binary or .so), so it is reported
// wherever it lives. Judging by file type instead of a directory allowlist
// means an attacker cannot dodge the check by tampering a packaged binary that
// sits outside /usr/bin (e.g. under /usr/lib64, /usr/local, or /opt), while
// changed package-manager state files (manifests, caches, databases) -- which
// are not executable -- do not generate noise.
func looksExecutableOrLibrary(path string) bool {
	info, err := osFS.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if info.Mode()&0o111 != 0 {
		return true
	}
	// Shared libraries are commonly mode 0644; identify them by ELF magic so a
	// trojaned .so is reported regardless of its permission bits.
	f, err := osFS.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	n, _ := io.ReadFull(f, magic[:])
	return n == 4 && string(magic[:]) == "\x7fELF"
}

// CheckMySQLUsers queries for MySQL users with elevated privileges
// that aren't standard cPanel-managed users.
func CheckMySQLUsers(ctx context.Context, _ *config.Config, store *state.Store) []alert.Finding {
	var findings []alert.Finding

	rows, err := mysqlclient.RootQuery(ctx,
		"SELECT user, host FROM mysql.user WHERE Super_priv='Y' AND user NOT IN ('root','mysql.session','mysql.sys','mysql.infoschema','debian-sys-maint')")
	if err != nil {
		return nil
	}
	if slices.Contains(rows, "mysql\tlocalhost") {
		// Only MariaDB's stock socket account is exempt. mysql.user hides
		// alternative auth plugins, so inspect the full definition without
		// fetching password hashes. MySQL lacks global_priv; on any lookup
		// failure the account remains in the audit for operator review.
		stock, err := mysqlclient.RootQuery(ctx, stockMariaDBAccountQuery)
		if err == nil && len(stock) == 1 && stock[0] == "1" {
			rows = slices.DeleteFunc(rows, func(row string) bool { return row == "mysql\tlocalhost" })
		}
	}

	sort.Strings(rows)
	output := strings.TrimSpace(strings.Join(rows, "\n"))
	out := []byte(output)

	// Track known MySQL superusers
	hash := hashBytes(out)
	key := "_mysql_super_users"
	prev, exists := store.GetRaw(key)
	switch {
	case !exists:
		if output == "" {
			break
		}
		// First run establishes the baseline. The query already excludes the
		// standard cPanel/system superusers, so every account here is a
		// non-standard privileged account. Baselining them silently would let
		// a rogue superuser planted before CSM was installed (the
		// CSM-installed-after-breach case) pass as "known" forever. Surface the
		// pre-existing set for operator review instead.
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "mysql_superuser",
			Message:  "Non-standard MySQL superuser accounts present at baseline",
			Details:  fmt.Sprintf("Review these privileged accounts:\n%s", output),
		})
	case prev != hash:
		details := "Current superusers: none"
		if output != "" {
			details = fmt.Sprintf("Current superusers:\n%s", output)
		}
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "mysql_superuser",
			Message:  "MySQL superuser accounts changed",
			Details:  details,
		})
	}
	store.SetRaw(key, hash)

	return findings
}

// Match the authentication definition installed by mariadb-install-db:
// only the mysql OS user can log in, and password authentication is disabled.
// Extra alternatives or socket identity mappings must remain auditable.
const stockMariaDBAccountQuery = `SELECT 1 FROM mysql.global_priv
WHERE User='mysql' AND Host='localhost'
AND BINARY JSON_VALUE(Priv, '$.plugin') = 'mysql_native_password'
AND BINARY JSON_VALUE(Priv, '$.authentication_string') = 'invalid'
AND BINARY JSON_COMPACT(JSON_EXTRACT(Priv, '$.auth_or')) = '[{},{"plugin":"unix_socket"}]'`

// CheckGroupWritablePHP scans for PHP files that are group-writable
// where the group is the web server (nobody/www-data). This allows
// webshells to persist by the web server modifying PHP files.
func CheckGroupWritablePHP(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	// Get web server group GIDs
	webGroupGIDs := getWebServerGIDs()
	if len(webGroupGIDs) == 0 {
		return nil
	}

	homeDirs, _ := GetScanHomeDirs(ctx)
	for _, homeEntry := range homeDirs {
		if !homeEntry.IsDir() {
			continue
		}
		docRoot := filepath.Join(scanHomeDirPath(homeEntry), "public_html")
		scanGroupWritablePHP(docRoot, 4, webGroupGIDs, &findings)
	}

	return findings
}

func scanGroupWritablePHP(dir string, maxDepth int, webGIDs map[uint32]bool, findings *[]alert.Finding) {
	if maxDepth <= 0 {
		return
	}
	entries, err := osFS.ReadDir(dir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		name := entry.Name()
		fullPath := dir + "/" + name

		if entry.IsDir() {
			scanGroupWritablePHP(fullPath, maxDepth-1, webGIDs, findings)
			continue
		}

		if !isExecutablePHPName(strings.ToLower(name)) {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}
		// Symlink mode bits describe the link, not whether PHP is writable.
		if !info.Mode().IsRegular() {
			continue
		}

		// Check group-write bit
		if info.Mode()&0020 == 0 {
			continue
		}

		// Check if group is web server
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if webGIDs[stat.Gid] {
			*findings = append(*findings, alert.Finding{
				Severity: alert.High,
				Check:    "group_writable_php",
				Message:  fmt.Sprintf("Web-server group-writable PHP: %s", fullPath),
				Details:  fmt.Sprintf("Mode: %s, GID: %d", info.Mode(), stat.Gid),
				FilePath: fullPath,
			})
		}
	}
}

// webServerGroupNames are group names that belong to a web server on any
// platform; the detected platform's own users are added at lookup time.
var webServerGroupNames = map[string]bool{
	"nobody": true, "www-data": true, "apache": true, "www": true, "nginx": true,
}

func getWebServerGIDs() map[uint32]bool {
	gids := make(map[uint32]bool)
	data, err := osFS.ReadFile("/etc/group")
	if err != nil {
		return gids
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		name := fields[0]
		if webServerGroupNames[name] || slices.Contains(webServerUsers(), name) {
			gid, parseErr := strconv.ParseUint(fields[2], 10, 32)
			if parseErr != nil {
				continue
			}
			gids[uint32(gid)] = true
		}
	}
	return gids
}
