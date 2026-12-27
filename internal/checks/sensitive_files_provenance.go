package checks

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

// pkgManagerLogs is the ordered set of package-manager log files whose
// recent mtime acts as evidence of a legitimate root-driven file system
// change. RPM-family hosts touch dnf.rpm.log / yum.log; Debian-family
// hosts touch dpkg.log; minimal installs add history.log for unattended-
// upgrades. The variable is package-private (no operator override) so an
// attacker who learns CSM is here cannot point the daemon at an empty
// path -- the trade-off is that mtime spoofing requires root, which is
// already game-over for this detector class.
var pkgManagerLogs = []string{
	"/var/log/dnf.rpm.log",
	"/var/log/dnf.log",
	"/var/log/yum.log",
	"/var/log/dpkg.log",
	"/var/log/apt/history.log",
}

// AncestryProvenance names the trusted system component that owns the process
// tree rooted at pid -- a package transaction, or the control panel's own
// maintenance -- and returns "" when nothing in the chain proves one. The
// second result permits reuse of a prior proof only when a process exited
// before the chain could be read. When the hook is nil, package activity
// and cron content still apply.
var AncestryProvenance func(pid uint32) (reason string, vanished bool)

// pkgManagerWindow returns true when any pkgManagerLogs file was modified
// within window. Reads file mtime only; does not parse log contents.
func pkgManagerWindow(now time.Time, window time.Duration) bool {
	return filesModifiedSince(pkgManagerLogs, now.Add(-window))
}

// filesModifiedSince returns true when any of paths was modified after
// cutoff. Reads file mtime only.
func filesModifiedSince(paths []string, cutoff time.Time) bool {
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.ModTime().After(cutoff) {
			return true
		}
	}
	return false
}

// packageTransactionFiles change when a package transaction writes files, and
// seldom otherwise. They can therefore vouch for a file found minutes after
// its change, unlike the logs above, which a metadata refresh also rewrites.
var packageTransactionFiles = kmodPkgTransactionFiles

// SwapPackageEvidenceForTest hides the package activity of the test host and
// returns a function that restores it.
func SwapPackageEvidenceForTest(newLogs ...string) func() {
	logs, files := pkgManagerLogs, packageTransactionFiles
	pkgManagerLogs, packageTransactionFiles = newLogs, nil
	return func() { pkgManagerLogs, packageTransactionFiles = logs, files }
}

// snapTransactionFiles do the same for snapd, which writes units without the
// system's package manager.
var snapTransactionFiles = []string{"/var/lib/snapd/state.json"}

// packageRunVouches lists the classes that package scripts write without the
// package owning the file. A transaction names no file, so it proves too
// little for one that opens an account or a login.
var packageRunVouches = []string{"cron", "systemd", "boot", kindRootShell}

// snapd also updates its state between refreshes. Only use that evidence
// for the units it generates.
func snapUnit(path string) bool {
	name := filepath.Base(path)
	return strings.HasPrefix(name, "snap.") || strings.HasPrefix(name, "snap-") && strings.HasSuffix(name, ".mount")
}

func transactionNearChange(path string, files []string) bool {
	_, changed := lastFileChange(path)
	if changed.IsZero() {
		return false
	}
	for _, file := range files {
		if info, err := os.Stat(file); err == nil {
			if since := info.ModTime().Sub(changed); since >= -pkgWindowDefault && since <= kmodPkgWindowMax {
				return true
			}
		}
	}
	return false
}

// Use one snapshot for the time and for matching aliases in the audit log.
// A link can have changed more recently than its target.
func lastFileChange(path string) (os.FileInfo, time.Time) {
	info, err := osFS.Lstat(path)
	if err != nil {
		return nil, time.Time{}
	}
	changed := platform.FileChanged(info)
	if info.Mode()&os.ModeSymlink != 0 {
		if target, err := osFS.Stat(path); err == nil && target.Mode().IsRegular() {
			info = target
			if at := platform.FileChanged(target); at.After(changed) {
				changed = at
			}
		}
	}
	return info, changed
}

// cronDangerTokens are byte fragments whose presence in a cron drop-in is
// inconsistent with vendor-shipped automation and consistent with
// post-exploitation persistence. The list is intentionally narrow: false
// positives here cancel the demote, which is the safe failure mode.
var cronDangerTokens = [][]byte{
	[]byte("| sh"),
	[]byte("|sh "),
	[]byte("| bash"),
	[]byte("|bash "),
	[]byte("; sh "),
	[]byte(";sh "),
	[]byte("; bash"),
	[]byte(";bash "),
	[]byte("base64 -d"),
	[]byte("base64 --decode"),
	[]byte("base64_decode"),
	[]byte("eval("),
	[]byte("eval $("),
	[]byte("eval \""),
	[]byte("/tmp/"),
	[]byte("/var/tmp/"),
	[]byte("/dev/shm/"),
	[]byte("python -c"),
	[]byte("python3 -c"),
	[]byte("perl -e"),
	[]byte("ruby -e"),
	[]byte("nc -e"),
	[]byte("ncat -e"),
	[]byte("bash -i"),
	[]byte("\\x"),
	[]byte("curl "),
	[]byte("wget "),
}

// A fixed Perl expression alone says nothing about the shell, search path
// or modules loaded before it runs. Match the complete renewal job and its
// environment. Allow only plain comments and blank lines above them. This
// check also scores run-parts scripts, where a shebang selects a program.
var cronRenewalJob = regexp.MustCompile(`\A(?:#(?: [^\x00\r\n\\]*)?\n|\n)*` + regexp.QuoteMeta(`SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

0 */12 * * * root test -x /usr/bin/certbot -a \! -d /run/systemd/system && perl -e 'sleep int(rand(43200))' && certbot -q renew`) + `(?: --no-random-sleep-on-renew)?\n\z`)

// cronHasDangerTokens also uses the crontab detector so known persistence,
// including encoded payloads, cannot be downgraded by a smaller token list.
// The extra shell fragments are case-sensitive. The curl/wget tokens are
// broad on purpose: a vendor cron that needs to fetch is rare enough that
// flagging is the right default.
func cronHasDangerTokens(content []byte) bool {
	if cronRenewalJob.Match(content) {
		// Leave any other literal or encoded hits visible to both scans.
		content = bytes.Replace(content, []byte("perl -e"), []byte("true"), 1)
	}
	for _, tok := range cronDangerTokens {
		if bytes.Contains(content, tok) {
			return true
		}
	}
	return len(MatchCrontabPatternsDeep(string(content), nil)) > 0
}

// ordinaryScriptPatterns are cron patterns that units and shell scripts also
// use for ordinary work, such as "reverse" for a reverse proxy.
var ordinaryScriptPatterns = []string{"base64_decode", "eval(", "reverse", "python -c", "perl -e"}

// holdsKnownLoader reports a persistence loader in a watched file that no
// scheduled check reads for content.
func holdsKnownLoader(path string, content []byte) bool {
	row := watchedRow(path)
	if row == nil || row.runner != "" || len(content) == 0 {
		return false
	}
	// The shell drops NUL bytes and runs the rest.
	content = bytes.ReplaceAll(content, []byte{0}, nil)
	return slices.ContainsFunc(MatchCrontabPatternsDeep(string(content), nil), func(pattern string) bool {
		return !slices.Contains(ordinaryScriptPatterns, pattern)
	}) || slices.ContainsFunc(shellLoaderLines(content), func(hit shellLoaderHit) bool { return !hit.Inspect })
}

func sensitiveContentSeverity(path string, content []byte) alert.Severity {
	if holdsKnownLoader(path, content) {
		return alert.Critical
	}
	return alert.High
}

// isOwnSeccompDropIn recognizes by its exact content the drop-in that csm
// harden writes from another process.
func isOwnSeccompDropIn(path string, content []byte) bool {
	if filepath.Base(path) != SeccompDropInBaseName || string(content) != seccompDropInContent {
		return false
	}
	return slices.ContainsFunc(afAlgSeccompCandidateUnits, func(unit string) bool { return path == seccompDropInPath(unit) })
}

// sensitiveContentVetoes reports a change whose severity no writer's
// provenance lowers. Every process loads what the preload file names.
func sensitiveContentVetoes(class string, content []byte) bool {
	return class == "preload" || class == "cron" && len(content) > 0 && cronHasDangerTokens(content)
}

// rescoreSensitive returns f with severity adjusted per provenance signals:
//   - package-manager activity inside pkgWindowDefault demotes High to Warning
//   - for a change found without its writer, a package transaction around the
//     time of the change demotes High to Warning, for packageRunVouches
//   - AncestryProvenance(pid) naming a trusted component demotes High to Warning
//   - scheduleOnly, a cron.d change that only moved the time of day of its
//     daily jobs (cronScheduleFingerprint), demotes High to Warning
//   - cron class with cronHasDangerTokens(content) vetoes any demote, and so
//     does the preload class
//
// content and pid are optional (nil / 0). class is "" for non-classified
// findings. now is injected for deterministic testing.
func rescoreSensitive(f alert.Finding, class string, content []byte, pid uint32, scheduleOnly bool, now time.Time) alert.Finding {
	w := SensitiveWrite{pid: pid}
	return w.rescore(f, class, content, scheduleOnly, now)
}

// RecheckAncestry revisits prior proof when there is no new finding to score.
// A skipped snapshot cannot earn a demotion for a later write.
func (w *SensitiveWrite) RecheckAncestry() {
	if w.ancestry != "" {
		w.refreshAncestry()
	}
}

func (w *SensitiveWrite) refreshAncestry() {
	if w.pid != 0 && AncestryProvenance != nil {
		if current, vanished := AncestryProvenance(w.pid); current != "" || !vanished {
			w.ancestry = current
		}
	}
}

func (w *SensitiveWrite) rescore(f alert.Finding, class string, content []byte, scheduleOnly bool, now time.Time) alert.Finding {
	if f.Severity != alert.High {
		return f
	}
	if sensitiveContentVetoes(class, content) {
		return f
	}
	// Ask also when other evidence decides now: a chain that broke meanwhile
	// must not count again once that evidence is gone.
	w.refreshAncestry()
	var reason string
	switch {
	case pkgManagerWindow(now, pkgWindowDefault):
		reason = "package manager active within window"
	case class == "systemd" && (w.pid == 0 || w.comm == "snapd") && snapUnit(f.FilePath) && transactionNearChange(f.FilePath, snapTransactionFiles):
		reason = "snap refresh near the unit change"
	case w.pid != 0:
		reason = w.ancestry
	case f.FilePath != "" && slices.Contains(packageRunVouches, class) && transactionNearChange(f.FilePath, packageTransactionFiles):
		reason = "package transaction ran when the file changed"
	}
	// The writer evidence above needs a pid or a package transaction in the
	// last two minutes. The scheduled cron.d diff and the watchset refresh
	// have neither, so a panel rewrite they notice later paged High while
	// the live write of the same bytes was Warning.
	if reason == "" && scheduleOnly {
		reason = cronScheduleOnlyReason
	}
	if reason == "" {
		return f
	}
	f.Severity = alert.Warning
	if f.Details == "" {
		f.Details = fmt.Sprintf("Demoted: %s", reason)
	} else {
		f.Details = fmt.Sprintf("%s [demoted: %s]", f.Details, reason)
	}
	return f
}

// PkgManagerRecentlyActive reports whether any package-manager log was
// modified within the provenance demotion window. Exported for the fanotify
// /tmp-executable demotion, which gates on the same evidence as
// rescoreSensitive.
func PkgManagerRecentlyActive(now time.Time) bool {
	return pkgManagerWindow(now, pkgWindowDefault)
}

// pkgWindowDefault is the slack we give for a legitimate root-driven file
// system change after a package transaction. dnf scriptlets observed up to
// a few seconds between the rpm log entry and post-install file drops; 2
// minutes covers slower scriptlets without inviting a multi-minute window
// for an attacker who happened to time a transaction.
const pkgWindowDefault = 2 * time.Minute
