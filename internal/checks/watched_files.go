package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/sshdconf"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

const (
	shadowPath = "/etc/shadow"
	cronDGlob  = "/etc/cron.d/*"

	// inAccountHome starts the pattern of a file every hosting account has.
	inAccountHome = "~/"

	kindShellStartup = "shell_startup"
	kindRootShell    = "root_shell"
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
	// since is the generation of the watched set that added the path. The
	// poller records a path of a later generation than its baseline quietly.
	since int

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

	// Each of these runs code as root, at boot, on a schedule, at a login or in
	// every process.
	{path: "/etc/crontab", kind: "cron", scoring: scoreWriter, watch: true, audit: "csm_system_crontab_change", since: 2},
	{path: "/etc/anacrontab", kind: "cron", scoring: scoreWriter, watch: true, audit: "csm_anacrontab_change", since: 2},
	{path: "/etc/ld.so.preload", kind: "preload", scoring: scoreWriter, watch: true, audit: "csm_ld_preload_change", since: 2},
	// Units, timers and enabling links, then drop-ins and what .wants and
	// .requires pull in. One audit rule covers the whole tree.
	{path: systemdUnitDir + "*", kind: "systemd", scoring: scoreWriter, watch: true, audit: "csm_systemd_change", since: 2},
	{path: systemdUnitDir + "*/*", kind: "systemd", scoring: scoreWriter, watch: true, since: 2},
	{path: "/etc/pam.d/*", kind: "pam", scoring: scoreWriter, watch: true, audit: "csm_pam_change", since: 2},
	{path: "/etc/rc.local", kind: "boot", scoring: scoreWriter, watch: true, audit: "csm_rc_local_change", since: 2},
	{path: "/etc/profile.d/*", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: "csm_profile_change", since: 2},
	{path: "/root/.bashrc", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.bash_profile", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.bash_login", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.bash_logout", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.profile", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.zshrc", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.zshenv", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.zprofile", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.zlogin", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},
	{path: "/root/.zlogout", kind: kindRootShell, scoring: scoreWriter, watch: true, audit: rootShellAuditKey, since: 2},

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

// watchedGeneration is the newest generation in watchedFiles.
var watchedGeneration = func() int {
	newest := 1
	for _, w := range watchedFiles {
		newest = max(newest, w.since)
	}
	return newest
}()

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
	// digests identifies the files behind a change. A removal has no digest.
	digests map[string]string
	// accept records the judged state as the check's new reference. Nil means
	// the file could not be judged.
	accept func()
}

type fileJudge func(ctx context.Context, cfg *config.Config, st *state.Store, path string) (fileJudgement, error)

// Serialize comparisons against the scheduled references. Settling claims
// on shutdown must never wait for a check stuck reading a file.
var judgementMu sync.Mutex
var watchedFileMu sync.Mutex

// reportedFilesKey holds the content each file had when its last change was
// reported, for the watcher that has not looked at the file since.
const reportedFilesKey = "_watched_files_reported"

type reportedFile struct {
	Digest   string         `json:"digest"`
	Severity alert.Severity `json:"severity"`
	Observed int64          `json:"observed,omitempty"`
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
		if json.Unmarshal([]byte(raw), &reported) != nil || reported == nil {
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

type fileReference struct {
	st   *state.Store
	path string
}

// fileClaim is a change a scheduled check found in a scan that still runs. The
// scan can be abandoned with its findings, so what a watcher withholds because
// of the claim is kept until the scan settles it.
type fileClaim struct {
	fileReference
	reported     reportedFile
	scheduled    alert.Finding
	watcherMuted bool
	withheld     *alert.Finding
}

// checkClaims collects the claims of one check in one scan.
type checkClaims struct {
	claims     []*fileClaim
	onDelivery []func()
	newScripts map[store.ExternalScript]bool
	newAdmins  map[string]alert.Severity
}

// A scan can be abandoned after a check returns. Advance a reference that
// would silence an alert only when the runner keeps that check's findings.
// Explicit baselines already have their own isolated store.
func onScanDelivery(ctx context.Context, st *state.Store, accept func()) {
	if ctx != nil {
		if ctx.Err() != nil || previewScan(ctx, st) {
			return
		}
		if c, _ := ctx.Value(checkClaimsKey{}).(*checkClaims); c != nil && !st.Baselining() {
			c.onDelivery = append(c.onDelivery, accept)
			return
		}
	}
	accept()
}

var scanReferenceMu sync.Mutex

// A newer scan may finish while another is still collecting findings.
// Never replace a reference that moved since this check compared it.
func recordScanReference(ctx context.Context, st *state.Store, key, previous, next string, reported bool) {
	accept := func() {
		scanReferenceMu.Lock()
		defer scanReferenceMu.Unlock()
		if current, _ := st.GetRaw(key); current == previous {
			st.SetRaw(key, next)
		}
	}
	if reported {
		onScanDelivery(ctx, st, accept)
	} else if ctx == nil || ctx.Err() == nil {
		accept()
	}
}

type checkClaimsKey struct{}

// Only the newest, unconsumed claim can cover a watcher observation.
// An older scan may finish last. Its withheld finding still belongs to it.
var openClaims = make(map[fileReference]*fileClaim)

func withCheckClaims(ctx context.Context) (context.Context, *checkClaims) {
	c := &checkClaims{}
	return context.WithValue(ctx, checkClaimsKey{}, c), c
}

func (c *checkClaims) settle(delivered bool) []alert.Finding {
	// Only a delivered check has returned. An abandoned worker may still
	// own its callbacks. Run them outside the watcher lock.
	if delivered {
		for _, accept := range c.onDelivery {
			accept()
		}
		c.onDelivery = nil
	}
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	return c.finishLocked(delivered, nil)
}

// Only a poller with a different stored reference can catch up after a
// failed check. The live hook starts over with fresh snapshots on restart.
func (claim *fileClaim) pollCanRecover() bool {
	switch bpf.ActiveKind("sensitive_files") {
	case bpf.BackendBPF, bpf.BackendNone:
		return false
	}
	prev, ok := claim.st.GetRaw("_sensitive_file_hash:" + claim.path)
	return ok && prev != claim.reported.Digest && !claim.watcherMuted
}

func (c *checkClaims) finishLocked(delivered bool, parking map[string]reportedFile) []alert.Finding {
	var withheld []alert.Finding
	var reported map[string]reportedFile
	for _, claim := range c.claims {
		current := openClaims[claim.fileReference] == claim
		if current {
			delete(openClaims, claim.fileReference)
		}
		if !delivered {
			if claim.withheld != nil {
				withheld = append(withheld, *claim.withheld)
				continue
			}
			if parking == nil && current && claim.pollCanRecover() {
				continue
			}
			withheld = append(withheld, claim.scheduled)
		}
		if !current {
			continue
		}
		if parking != nil {
			parking[claim.path] = claim.reported
			continue
		}
		if reported == nil {
			reported = reportedFiles(claim.st)
		}
		reported[claim.path] = claim.reported
	}
	if reported != nil {
		saveReportedFiles(c.claims[0].st, reported)
	}
	c.claims = nil
	return withheld
}

// parkWithheld saves what the watchers withheld for an interrupted scan, for
// the next start to deliver.
func parkWithheld(st *state.Store, claims ...*checkClaims) {
	// A poll must not slip between retiring a claim and recording its
	// replacement. Only a successful park can cover the first poll on restart.
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	parking := make(map[string]reportedFile)
	var withheld []alert.Finding
	for _, c := range claims {
		withheld = append(withheld, c.finishLocked(false, parking)...)
	}
	if len(withheld) == 0 {
		return
	}
	st.AppendHistory(withheld)
	if err := st.AppendPendingFindings(withheld); err != nil {
		csmlog.Warn("cannot park findings of an interrupted scan", "count", len(withheld), "err", err)
		return
	}
	if len(parking) > 0 {
		reported := reportedFiles(st)
		maps.Copy(reported, parking)
		saveReportedFiles(st, reported)
	}
}

// reportScheduledChange returns the one finding a scheduled check raises for a
// judged change, and tells the watchers that it did.
func reportScheduledChange(ctx context.Context, cfg *config.Config, st *state.Store, path string, judge fileJudge) ([]alert.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	judgementMu.Lock()
	defer judgementMu.Unlock()
	j, err := judge(ctx, cfg, st, path)
	if err != nil {
		return j.findings, err
	}
	dryRun, _ := ctx.Value(scanDryRunKey{}).(bool)
	preview := dryRun && !st.Baselining()
	if len(j.findings) == 0 {
		if ctx.Err() == nil {
			j.accept()
		}
		return nil, nil
	}
	rules := st.LoadSuppressions()
	f, muted := pickFinding(cfg, st, rules, j.findings)
	f = FileChangeEvent(f)
	if preview || ctx.Err() != nil {
		return []alert.Finding{f}, nil
	}
	scan, _ := ctx.Value(checkClaimsKey{}).(*checkClaims)
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	if ctx.Err() != nil {
		return []alert.Finding{f}, nil
	}
	j.accept()
	reported := reportedFiles(st)
	changed := false
	for file, digest := range j.digests {
		ref := fileReference{st, file}
		delete(openClaims, ref)
		if _, ok := reported[file]; ok {
			delete(reported, file)
			changed = true
		}
		if scan == nil || muted || dryRun || digest == "" || file != f.FilePath || judgedFile(file) == nil {
			continue
		}
		watcher := alert.Finding{Check: "sensitive_file_modified", FilePath: file}
		_, silent := pickFinding(cfg, st, rules, []alert.Finding{watcher})
		claim := &fileClaim{
			fileReference: ref,
			reported:      reportedFile{Digest: digest, Severity: f.Severity, Observed: f.Timestamp.UnixNano()},
			scheduled:     f, watcherMuted: silent,
		}
		scan.claims = append(scan.claims, claim)
		openClaims[ref] = claim
	}
	if changed {
		saveReportedFiles(st, reported)
	}
	return []alert.Finding{f}, nil
}

// FileChangeEvent identifies a change even when it restores earlier bytes or
// preserves the mtime. Keep its identity through queueing and replay. A
// persistent size warning, in contrast, is the same condition on every scan.
func FileChangeEvent(f alert.Finding) alert.Finding {
	if f.Timestamp.IsZero() {
		f.Timestamp = time.Now()
	}
	if f.DedupKey == "" {
		f.DedupKey = fmt.Sprintf("path=%q", f.FilePath)
	}
	f.DedupKey = fmt.Sprintf("%s severity=%s change=%d", f.DedupKey, f.Severity, f.Timestamp.UnixNano())
	return f
}

// ReportWatchedChange delivers the finding f of the live or polling watcher.
// Where a scheduled check judges the same file, its finding replaces f and its
// reference moves on, so the next scan stays silent. digest is the content f
// describes, or empty when f reports something else than changed content. It returns
// false when the change was not delivered and has to be offered again.
func ReportWatchedChange(cfg *config.Config, st *state.Store, f alert.Finding, digest string, deliver func(alert.Finding) bool) bool {
	if IsRootPersistence(f.FilePath) {
		return deliver(FileChangeEvent(f))
	}
	row := judgedFile(f.FilePath)
	if row == nil || cfg == nil || st == nil {
		return deliver(f)
	}
	judgementMu.Lock()
	defer judgementMu.Unlock()
	ref := fileReference{st, f.FilePath}
	if digest != "" {
		f = FileChangeEvent(f)
		if yieldToScan(ref, f, digest) {
			return true
		}
	}
	candidates := []alert.Finding{f}
	var j fileJudgement
	if !runnerDisabled(cfg, row.runner) {
		// Without a judgement f stands on its own.
		j, _ = row.judge(context.Background(), cfg, st, f.FilePath)
		if !j.matches(f, digest) {
			// The file changed again after the watcher read it. What explains
			// the first content says nothing about the next, which the
			// detector that sees it reports.
			j = fileJudgement{}
		}
		for i, own := range j.findings {
			candidates = slices.Insert(candidates, i, withWatcherEvidence(own, f, row.scoring == scoreWriter && digest != ""))
		}
	}
	chosen, _ := pickFinding(cfg, st, st.LoadSuppressions(), candidates)
	if chosen.Check != f.Check {
		// A scan adds this to its findings, and none will report this one.
		if j.accept != nil {
			chosen = FileChangeEvent(chosen)
		}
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
	ForgetFileReports(st, time.Now(), f.FilePath)
	return true
}

// ForgetFileReports retires the scheduled reports for paths the watcher
// has caught up with. Even a quiet poll may have observed a reversion
// between two writes of the same bytes. Leave reports made during the
// poll alone, since a scan can see a change after the poll read the file.
func ForgetFileReports(st *state.Store, started time.Time, paths ...string) {
	if st == nil || len(paths) == 0 {
		return
	}
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	reported := reportedFiles(st)
	before := len(reported)
	for _, path := range paths {
		ref := fileReference{st, path}
		if claim := openClaims[ref]; claim != nil && claim.reported.Observed <= started.UnixNano() {
			delete(openClaims, ref)
		}
		if reported[path].Observed <= started.UnixNano() {
			delete(reported, path)
		}
	}
	if len(reported) != before {
		saveReportedFiles(st, reported)
	}
}

func (j fileJudgement) matches(f alert.Finding, digest string) bool {
	if digest == "" {
		// Metadata and unknown content cannot vouch for a later read.
		// Two identical size warnings describe the same ongoing condition.
		return j.accept == nil && len(j.findings) == 1 && j.findings[0].Message == f.Message
	}
	return j.digests[f.FilePath] == digest && (len(j.findings) == 0 || j.findings[0].FilePath == f.FilePath)
}

func yieldToScan(ref fileReference, f alert.Finding, digest string) bool {
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	if claim := openClaims[ref]; claim != nil && claim.reported.covers(f, digest) {
		delete(openClaims, ref)
		if claim.watcherMuted {
			f = withWatcherEvidence(claim.scheduled, f, false)
		}
		claim.withheld = &f
		return true
	}
	reported := reportedFiles(ref.st)
	if !reported[ref.path].covers(f, digest) {
		return false
	}
	delete(reported, ref.path)
	saveReportedFiles(ref.st, reported)
	return true
}

// StartLiveFileBaseline discards reports against a previous watchset. The
// live hook starts with a fresh snapshot, unlike the persistent poller.
func StartLiveFileBaseline(st *state.Store) {
	if st == nil {
		return
	}
	RecordPreloadEntries(st)
	watchedFileMu.Lock()
	defer watchedFileMu.Unlock()
	st.DeleteRaw(reportedFilesKey)
}

// IsSharedFileFinding identifies scan results the watcher also relies on.
func IsSharedFileFinding(f alert.Finding) bool {
	row := judgedFile(f.FilePath)
	return row != nil && (f.Check == "sensitive_file_modified" || slices.Contains(runnerFindingNames[row.runner], f.Check))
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
		// Keep the size warning's identity, but the watcher may also
		// have identified the writer and raised the severity.
		if strings.HasPrefix(seen.Details, own.Details) {
			own.Details = seen.Details
		}
	} else {
		own.FilePath = seen.FilePath
		own.Details = strings.TrimPrefix(own.Details+"\n"+seen.Details, "\n")
	}
	if lower || seen.Severity > own.Severity {
		own.Severity = seen.Severity
	}
	return own
}

// pickFinding returns the first candidate the operator has not muted, so
// muting one finding name never hides a change another name still reports. It
// also returns whether every candidate was muted.
func pickFinding(cfg *config.Config, st *state.Store, rules []state.SuppressionRule, candidates []alert.Finding) (alert.Finding, bool) {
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
