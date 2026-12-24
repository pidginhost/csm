package checks

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/sshdconf"
	"github.com/pidginhost/csm/internal/state"
)

const (
	shadowPath = "/etc/shadow"
	cronDGlob  = "/etc/cron.d/*"

	// inAccountHome starts the pattern of a file every hosting account has.
	inAccountHome = "~/"

	kindShellStartup = "shell_startup"
)

// fileScoring names the rules that set the severity of a finding.
type fileScoring int

const (
	// scoreWriter is High, or Critical for a writer other than root. Package
	// or panel evidence lowers it, unless a cron file holds a payload.
	scoreWriter fileScoring = iota + 1
	// scoreCheck leaves the severity to the scheduled check. The writer can
	// only raise it.
	scoreCheck
	// scoreContent judges what the file holds on every run, not the change.
	scoreContent
)

// watchedFile is one path or pattern whose changes CSM reports.
type watchedFile struct {
	path    string
	kind    string
	scoring fileScoring

	// watch puts the path in the set of the live and the polling watcher.
	watch bool
	// runner is the scheduled check that reads the file.
	runner string
	// audit is the key of the audit rule on this path.
	audit string

	// judge is set where the scheduled check reports changes of a file the
	// watchers cover too. Both then report through it, or one change would
	// raise two findings.
	judge fileJudge
}

// watchedFiles is the only list of files CSM monitors for changes. It is not
// operator-configurable: an attacker who learns that a path is excluded gets
// a free landing pad.
var watchedFiles = []watchedFile{ // #nosec G101 -- paths and rule keys, not credentials
	{path: shadowPath, kind: "auth", scoring: scoreCheck, watch: true, runner: "shadow_changes", audit: "csm_shadow_change", judge: judgeShadow},
	{path: "/etc/gshadow", kind: "auth", scoring: scoreWriter, watch: true},
	{path: "/etc/passwd", kind: "auth", scoring: scoreWriter, watch: true, runner: "uid0_accounts", audit: "csm_passwd_change"},
	{path: "/etc/group", kind: "auth", scoring: scoreWriter, watch: true, audit: "csm_group_change"},
	{path: "/etc/sudoers", kind: "sudo", scoring: scoreWriter, watch: true},
	{path: "/etc/sudoers.d/*", kind: "sudo", scoring: scoreWriter, watch: true},
	{path: sshdconf.DefaultPath, kind: "sshd", scoring: scoreCheck, watch: true, runner: "sshd_config", audit: "csm_sshd_change", judge: judgeSSHDConfig},
	{path: "/etc/ssh/sshd_config.d/*", kind: "sshd", scoring: scoreCheck, watch: true, runner: "sshd_config", judge: judgeSSHDConfig},
	{path: cronDGlob, kind: "cron", scoring: scoreWriter, watch: true, runner: "crontabs", audit: "csm_crond_change", judge: judgeCronD},
	{path: "/etc/cron.hourly/*", kind: "cron", scoring: scoreWriter, watch: true},
	{path: "/etc/cron.daily/*", kind: "cron", scoring: scoreWriter, watch: true},
	{path: "/etc/cron.weekly/*", kind: "cron", scoring: scoreWriter, watch: true},
	{path: "/etc/cron.monthly/*", kind: "cron", scoring: scoreWriter, watch: true},
	{path: "/var/spool/cron/*", kind: "cron", scoring: scoreWriter, watch: true, runner: "crontabs", audit: "csm_crontab_change"},
	// Debian cron keeps user crontabs one level deeper than cronie. The audit
	// rule on the parent covers them.
	{path: "/var/spool/cron/crontabs/*", kind: "cron", scoring: scoreWriter, watch: true, runner: "crontabs"},
	// The two patterns above already watch root's crontab.
	{path: "/var/spool/cron/root", kind: "cron", scoring: scoreCheck, runner: "crontabs", judge: judgeSpoolRootCrontab},
	{path: "/var/spool/cron/crontabs/root", kind: "cron", scoring: scoreCheck, runner: "crontabs", judge: judgeSpoolRootCrontab},

	{path: rootAuthorizedKeys, kind: "ssh_keys", scoring: scoreCheck, runner: "ssh_keys", audit: "csm_root_ssh_keys"},
	{path: inAccountHome + ".ssh/authorized_keys", kind: "ssh_keys", scoring: scoreCheck, runner: "ssh_keys"},
	{path: whmAPITokensDir + "*", kind: "api_tokens", scoring: scoreCheck, runner: "api_tokens", audit: "csm_whm_api_tokens"},
	{path: csmBinaryPath, kind: "csm", scoring: scoreCheck, runner: "integrity", audit: "csm_binary_tamper"},
	{path: csmConfigPath, kind: "csm", scoring: scoreCheck, runner: "integrity", audit: "csm_config_tamper"},
	{path: legacyConfigPath, kind: "csm", scoring: scoreCheck, runner: "integrity", audit: "csm_config_tamper"},

	// A login or interactive shell runs these. A line planted here executes
	// as the account on every shell start.
	{path: inAccountHome + ".bashrc", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".bash_profile", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".bash_login", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".bash_logout", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".profile", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".zshrc", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".zshenv", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".zprofile", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".zlogin", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
	{path: inAccountHome + ".zlogout", kind: kindShellStartup, scoring: scoreContent, runner: "shell_startup"},
}

// watchedPatterns returns the paths of the rows pick accepts, in table order.
func watchedPatterns(pick func(watchedFile) bool) []string {
	var paths []string
	for _, w := range watchedFiles {
		if pick(w) {
			paths = append(paths, w.path)
		}
	}
	return paths
}

// fileJudgement is what a scheduled check concludes about files both it and
// the watchers read.
type fileJudgement struct {
	// findings holds at most one entry per finding name, best one first.
	findings []alert.Finding
	// digests maps each file the check read to the SHA-256 of its content.
	digests map[string]string
	// accept records the judged state as the check's new reference. Nil means
	// the file could not be judged.
	accept func()
}

type fileJudge func(ctx context.Context, cfg *config.Config, st *state.Store, path string) (fileJudgement, error)

// watchedFileMu keeps a watcher and a scheduled check from judging the same
// change at the same time.
var watchedFileMu sync.Mutex

// reportedFilesKey holds the content each file had when its last change was
// reported, for the watcher that has not looked at the file since.
const reportedFilesKey = "_watched_files_reported"

type reportedFile struct {
	Digest   string         `json:"digest"`
	Severity alert.Severity `json:"severity"`
}

// covers reports whether a finding about digest says nothing new. A writer
// other than root is Critical and always news: the scheduled check never knows
// who wrote.
func (r reportedFile) covers(f alert.Finding, digest string) bool {
	return r.Digest == digest && f.Severity <= r.Severity && f.Severity < alert.Critical
}

func reportedFiles(st *state.Store) map[string]reportedFile {
	reported := make(map[string]reportedFile)
	if raw, ok := st.GetRaw(reportedFilesKey); ok {
		// An unreadable record costs a repeated finding, never a missed one.
		if json.Unmarshal([]byte(raw), &reported) != nil {
			return make(map[string]reportedFile)
		}
	}
	return reported
}

func saveReportedFiles(st *state.Store, reported map[string]reportedFile) {
	if len(reported) == 0 {
		st.DeleteRaw(reportedFilesKey)
		return
	}
	if raw, err := json.Marshal(reported); err == nil {
		st.SetRaw(reportedFilesKey, string(raw))
	}
}

// fileClaim is a change a scheduled check found in a scan that still runs. The
// scan can be abandoned with its findings, so what a watcher withholds because
// of the claim is kept until the scan settles it.
type fileClaim struct {
	st       *state.Store
	path     string
	reported reportedFile
	withheld []alert.Finding
}

// checkClaims collects the claims of one check in one scan.
type checkClaims struct{ claims []*fileClaim }

type checkClaimsKey struct{}

// openClaims holds the claims of every running scan, under watchedFileMu.
var openClaims []*fileClaim

func withCheckClaims(ctx context.Context) (context.Context, *checkClaims) {
	c := &checkClaims{}
	return context.WithValue(ctx, checkClaimsKey{}, c), c
}

// settle closes the claims. When the scan delivered them, the watchers that
// have not looked yet stay silent. Otherwise it returns the findings withheld
// for them, which nothing else will report.
func (c *checkClaims) settle(delivered bool) []alert.Finding {
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	var withheld []alert.Finding
	for _, claim := range c.claims {
		openClaims = slices.DeleteFunc(openClaims, func(open *fileClaim) bool { return open == claim })
		switch {
		case !delivered:
			withheld = append(withheld, claim.withheld...)
		case len(claim.withheld) == 0:
			reported := reportedFiles(claim.st)
			reported[claim.path] = claim.reported
			saveReportedFiles(claim.st, reported)
		}
	}
	c.claims = nil
	return withheld
}

// parkWithheld saves what the watchers withheld for an interrupted scan, for
// the next start to deliver.
func parkWithheld(st *state.Store, claims ...*checkClaims) {
	var withheld []alert.Finding
	for _, c := range claims {
		withheld = append(withheld, c.settle(false)...)
	}
	if len(withheld) == 0 {
		return
	}
	st.AppendHistory(withheld)
	if err := st.AppendPendingFindings(withheld); err != nil {
		csmlog.Warn("cannot park findings of an interrupted scan", "count", len(withheld), "err", err)
	}
}

// reportScheduledChange returns the one finding a scheduled check raises for a
// judged change, and tells the watchers that it did.
func reportScheduledChange(ctx context.Context, cfg *config.Config, st *state.Store, path string, judge fileJudge) ([]alert.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	j, err := judge(ctx, cfg, st, path)
	if err != nil {
		return j.findings, err
	}
	j.accept()
	if len(j.findings) == 0 {
		return nil, nil
	}
	f, muted := pickFinding(cfg, st, j.findings)
	// Nobody is alerted by a muted finding, a dry run or a check that ran out
	// of time, so the watcher must still report the change.
	dryRun, _ := ctx.Value(scanDryRunKey{}).(bool)
	scan, _ := ctx.Value(checkClaimsKey{}).(*checkClaims)
	if scan != nil && !muted && !dryRun && ctx.Err() == nil {
		for file, digest := range j.digests {
			if judgedFile(file) != nil {
				claim := &fileClaim{st: st, path: file, reported: reportedFile{digest, f.Severity}}
				scan.claims = append(scan.claims, claim)
				openClaims = append(openClaims, claim)
			}
		}
	}
	return []alert.Finding{withSeverityIdentity(f)}, nil
}

// ReportWatchedChange delivers the finding f of the live or polling watcher.
// Where a scheduled check judges the same file, its finding replaces f and its
// reference moves on, so the next scan stays silent. digest is the content f
// describes, or empty when f reports something else than changed content. It returns
// false when the change was not delivered and has to be offered again.
func ReportWatchedChange(cfg *config.Config, st *state.Store, f alert.Finding, digest string, deliver func(alert.Finding) bool) bool {
	row := judgedFile(f.FilePath)
	if row == nil || cfg == nil || st == nil {
		return deliver(f)
	}
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	reported := reportedFiles(st)
	if digest != "" {
		for _, claim := range openClaims {
			if claim.st == st && claim.path == f.FilePath && claim.reported.covers(f, digest) {
				claim.withheld = append(claim.withheld, f)
				return true
			}
		}
		if reported[f.FilePath].covers(f, digest) {
			delete(reported, f.FilePath)
			saveReportedFiles(st, reported)
			return true
		}
	}
	delete(reported, f.FilePath)
	candidates := []alert.Finding{f}
	var j fileJudgement
	if !runnerDisabled(cfg, row.runner) {
		// Without a judgement f stands on its own.
		j, _ = row.judge(context.Background(), cfg, st, f.FilePath)
		if digest != "" && j.digests[f.FilePath] != digest {
			// The file changed again after the watcher read it. What explains
			// the first content says nothing about the next, which the
			// detector that sees it reports.
			j = fileJudgement{}
		}
		for i, own := range j.findings {
			candidates = slices.Insert(candidates, i, withWatcherEvidence(own, f, row.scoring == scoreWriter && digest != ""))
		}
	}
	chosen, _ := pickFinding(cfg, st, candidates)
	if chosen.Check != f.Check {
		// A scan adds this to its findings, and none will report this one.
		found := []alert.Finding{chosen}
		AttributeFileChanges(found)
		chosen = found[0]
	}
	if !deliver(chosen) {
		return false
	}
	if j.accept != nil {
		j.accept()
	}
	// The finding also covers new content the watcher did not name, which must
	// not come back as another change.
	if read := j.digests[f.FilePath]; len(j.findings) > 0 && read != digest {
		reported[f.FilePath] = reportedFile{read, chosen.Severity}
	}
	saveReportedFiles(st, reported)
	return true
}

// judgedFile returns the row of a file that both a scheduled check and the
// watchers report on, or nil.
func judgedFile(path string) *watchedFile {
	for i := range watchedFiles {
		if w := &watchedFiles[i]; w.judge != nil {
			if ok, _ := filepath.Match(w.path, path); ok {
				return w
			}
		}
	}
	return nil
}

// JudgedByScheduledCheck reports whether a scheduled check also raises findings
// for changes of a watched file.
func JudgedByScheduledCheck(path string) bool { return judgedFile(path) != nil }

// withWatcherEvidence adds to a scheduled check's finding what only the
// watcher knows: which file, who wrote it and why the severity was lowered.
// Evidence lowers the severity only where lower allows it.
func withWatcherEvidence(own, seen alert.Finding, lower bool) alert.Finding {
	own.Timestamp = seen.Timestamp
	if own.Message == seen.Message {
		// Both say that the file is too large. The next scan repeats this
		// finding, which must then be recognized as the same one.
		return own
	}
	own.FilePath = seen.FilePath
	own.Details = strings.TrimPrefix(own.Details+"\n"+seen.Details, "\n")
	if lower || seen.Severity > own.Severity {
		own.Severity = seen.Severity
	}
	return withSeverityIdentity(own)
}

// withSeverityIdentity keeps a change that evidence lowered from hiding a
// later one to the same content that nothing explains.
func withSeverityIdentity(f alert.Finding) alert.Finding {
	if f.DedupKey != "" {
		f.DedupKey += " severity=" + f.Severity.String()
	}
	return f
}

// pickFinding returns the first candidate the operator has not muted, so
// muting one finding name never hides a change another name still reports. It
// also returns whether every candidate was muted.
func pickFinding(cfg *config.Config, st *state.Store, candidates []alert.Finding) (alert.Finding, bool) {
	rules := st.LoadSuppressions()
	muted := func(f alert.Finding) int {
		switch {
		case st.IsSuppressed(f, rules):
			return 2
		case cfg != nil && slices.Contains(cfg.Alerts.Email.DisabledChecks, f.Check):
			return 1
		}
		return 0
	}
	best := slices.MinFunc(candidates, func(a, b alert.Finding) int { return muted(a) - muted(b) })
	return best, muted(best) > 0
}
