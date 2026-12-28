package checks

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"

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

	modules, err := readModuleList()
	if err != nil {
		// A partial list would read as unloaded modules. A kernel without
		// module support has no list.
		markScanReadError(ctx, "kernel_modules", err)
		return nil
	}

	if ctx.Err() != nil {
		return nil
	}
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

	lastScan, _ := store.GetRaw(kmodLastScanKey)
	now := time.Now()
	pkgActive := filesModifiedSince(kmodPkgTransactionFiles, kmodPkgCutoff(store, now))
	ownFirewall := firewallOwnModules(cfg.StatePath)
	if ctx.Err() != nil {
		return nil
	}
	// A retry needs the same package activity window as the original scan.
	recordScanReference(ctx, store, kmodLastScanKey, lastScan, now.UTC().Format(time.RFC3339Nano), true)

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
			recordScanReference(ctx, store, key, previous, status, true)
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
	modules, err := readModuleList()
	if err != nil {
		return nil // a partial list would read as unloaded modules
	}
	return modules
}

func readModuleList() ([]string, error) {
	f, err := osFS.Open("/proc/modules")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	modules := []string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 1 {
			modules = append(modules, fields[0])
		}
	}
	return modules, scanner.Err()
}

// CheckRPMIntegrity verifies the packages an intruder gains most from
// changing. It runs rpm -V on the RHEL family and debsums or dpkg --verify on
// the Debian family, and reports setuid and setgid bits added to their files.
func CheckRPMIntegrity(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	return checkPlatformPackages(ctx, platform.Detect())
}

func checkPlatformPackages(ctx context.Context, info platform.Info) []alert.Finding {
	switch info.PackageFormat() {
	case platform.FormatRPM:
		return rpmTools.checkPackages(ctx, rpmCriticalPackages)
	case platform.FormatDeb:
		return debianToolsFor(info).checkPackages(ctx, debianCriticalPackages)
	}
	markCheckSkipped(ctx, "rpm_integrity")
	return nil
}

// Package names differ between releases. A name the host does not have
// installed is skipped.
var rpmCriticalPackages = []string{
	// Login. keyutils-libs is loaded by sshd and is a known backdoor target.
	"openssh", "openssh-server", "openssh-clients", "keyutils-libs",
	"shadow-utils", "passwd", "util-linux", "util-linux-core",
	"pam", "pam-libs",
	// Privilege.
	"sudo", "polkit", "polkit-libs",
	// Base system and init.
	"coreutils", "coreutils-single", "coreutils-common",
	"glibc", "glibc-common",
	"systemd", "systemd-libs", "systemd-pam", "systemd-udev",
	// Cron and shell.
	"cronie", "cronie-anacron", "crontabs", "bash",
	// Crypto.
	"openssl", "openssl-libs", "openssl-fips-provider", "openssl-fips-provider-so",
	"libxcrypt",
}

var debianCriticalPackages = []string{
	// Login. libkeyutils1 is loaded by sshd and is a known backdoor target.
	"openssh-server", "openssh-client", "openssh-sftp-server", "libkeyutils1",
	"passwd", "login", "util-linux", "util-linux-extra", "mount", "bsdutils",
	"libpam0g", "libpam-modules", "libpam-modules-bin", "libpam-runtime", "libpam-systemd",
	// Privilege.
	"sudo", "sudo-ldap", "sudo-rs", "policykit-1", "polkitd", "pkexec",
	// Base system and init.
	"coreutils", "gnu-coreutils", "rust-coreutils", "coreutils-from-uutils",
	"libc6", "libc-bin",
	"systemd", "systemd-sysv", "libsystemd0", "libsystemd-shared", "udev", "libudev1",
	"init-system-helpers",
	// Cron and shell.
	"cron", "cron-daemon-common", "bash", "dash",
	// Crypto.
	"openssl", "openssl-provider-legacy", "libssl1.1", "libssl3", "libssl3t64", "libcrypt1",
}

// looksExecutableOrLibrary reports whether the installed file at path is an
// executable or a shared library. A package-integrity mismatch on one of these
// is the threat we care about (a trojaned binary or .so), so it is reported
// wherever it lives. Judging by file type instead of a directory allowlist
// means an attacker cannot dodge the check by tampering a packaged binary that
// sits outside /usr/bin (e.g. under /usr/lib64, /usr/local, or /opt), while
// changed package-manager state files (manifests, caches, databases) -- which
// are not executable -- do not generate noise.
func looksExecutableOrLibrary(path string) (program, inspected bool) {
	info, err := osFS.Stat(path)
	// Older dpkg reports an absent file as changed.
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return false, true
	}
	if err != nil || !info.Mode().IsRegular() {
		return false, false
	}
	if info.Mode()&0o111 != 0 {
		return true, true
	}
	// Shared libraries are commonly mode 0644. A short file cannot be
	// ELF, but a failed read leaves the file type unknown.
	magic, _, err := readLinkedFileHead(path, 4)
	// The reader refuses files the kernel makes up, such as the mount table
	// behind /etc/mtab. None of them is a library.
	if errors.Is(err, errNonRegularFile) {
		return false, true
	}
	return string(magic) == "\x7fELF", err == nil
}

// CheckMySQLUsers queries for MySQL users with elevated privileges
// that aren't standard cPanel-managed users.
func CheckMySQLUsers(ctx context.Context, _ *config.Config, store *state.Store) []alert.Finding {
	var findings []alert.Finding

	rows, err := mysqlclient.RootQuery(ctx,
		"SELECT user, host FROM mysql.user WHERE Super_priv='Y' AND user NOT IN ('root','mysql.session','mysql.sys','mysql.infoschema','debian-sys-maint')")
	if err != nil {
		if !localServerAbsent(err) {
			markCheckIncomplete(ctx, "mysql_users")
		}
		return nil
	}
	// Only MariaDB's stock socket account is exempt. mysql.user hides
	// alternative auth plugins, so inspect the full definition without
	// fetching password hashes. MySQL lacks global_priv; there, and on any
	// lookup failure, the account remains in the audit for operator review.
	withoutLocal := slices.DeleteFunc(slices.Clone(rows), func(row string) bool { return row == "mysql\tlocalhost" })
	hasLocal := len(withoutLocal) != len(rows)
	unverified := false
	if hasLocal {
		stock, err := mysqlclient.RootQuery(ctx, stockMariaDBAccountQuery)
		switch {
		case err == nil && len(stock) == 1 && stock[0] == "1":
			rows = withoutLocal
		case err != nil && !withoutMariaDBAccounts(err):
			unverified = true
			markCheckIncomplete(ctx, "mysql_users")
		}
	}

	output, hash := superuserSet(rows)

	// Track known MySQL superusers
	key := "_mysql_super_users"
	prev, exists := store.GetRaw(key)
	// Older hashes cannot distinguish an absent account from a verified
	// stock one. Remember a confirmed absence so a newly listed account
	// still goes to the operator if its authentication cannot be checked.
	prev, absent := strings.CutPrefix(prev, "absent:")
	if unverified && exists {
		// The lost lookup must not look like a change of the accounts.
		if _, stockHash := superuserSet(withoutLocal); prev == hash || !absent && prev == stockHash {
			return nil
		}
	}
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
	if !unverified && ctx.Err() == nil && (len(findings) == 0 || !previewScan(ctx, store)) {
		if !hasLocal {
			hash = "absent:" + hash
		}
		store.SetRaw(key, hash)
	}

	return findings
}

func superuserSet(rows []string) (list, hash string) {
	sort.Strings(rows)
	list = strings.TrimSpace(strings.Join(rows, "\n"))
	return list, hashBytes([]byte(list))
}

// withoutMariaDBAccounts reports that the server does not know the table or
// the functions of the stock account lookup, so it is not MariaDB. Which of
// them MySQL misses first depends on its version.
func withoutMariaDBAccounts(err error) bool {
	var sqlErr *mysql.MySQLError
	if !errors.As(err, &sqlErr) {
		return false
	}
	switch sqlErr.Number {
	case 1046, 1054, 1064, 1146, 1305:
		return true
	}
	return false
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
	webGroupGIDs, err := getWebServerGIDs()
	if err != nil {
		markCheckIncomplete(ctx, "group_writable_php")
	}
	if len(webGroupGIDs) == 0 {
		return nil
	}

	for _, homeEntry := range scanHomeDirsWithCoverage(ctx, "group_writable_php") {
		if !homeEntry.IsDir() {
			continue
		}
		docRoot := filepath.Join(scanHomeDirPath(homeEntry), "public_html")
		scanGroupWritablePHP(ctx, docRoot, 4, webGroupGIDs, &findings)
	}

	return findings
}

func scanGroupWritablePHP(ctx context.Context, dir string, maxDepth int, webGIDs map[uint32]bool, findings *[]alert.Finding) {
	if maxDepth <= 0 {
		return
	}
	entries, err := osFS.ReadDir(dir)
	if err != nil {
		markTenantReadError(ctx, "group_writable_php", err)
		return
	}

	for _, entry := range entries {
		name := entry.Name()
		fullPath := dir + "/" + name

		if entry.IsDir() {
			scanGroupWritablePHP(ctx, fullPath, maxDepth-1, webGIDs, findings)
			continue
		}

		if !isExecutablePHPName(strings.ToLower(name)) {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			markTenantReadError(ctx, "group_writable_php", err)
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

func getWebServerGIDs() (map[uint32]bool, error) {
	gids := make(map[uint32]bool)
	data, err := osFS.ReadFile("/etc/group")
	if err != nil {
		return gids, err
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
	return gids, nil
}
