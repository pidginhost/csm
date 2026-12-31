package checks

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/processhandle"
	"github.com/pidginhost/csm/internal/state"
)

// var (not const) so tests can redirect to t.TempDir().
var quarantineDir = "/opt/csm/quarantine"

// InQuarantine reports whether path lies inside CSM's quarantine directory.
func InQuarantine(path string) bool {
	path = filepath.Clean(path)
	return path == quarantineDir || strings.HasPrefix(path, quarantineDir+string(filepath.Separator))
}

// RemovedFileRestoredCheck reports a process writing back, byte for byte,
// content CSM quarantined or cleaned at the same path.
const RemovedFileRestoredCheck = "removed_file_restored_realtime"

// autoQuarantineChecks are the findings the scheduled auto-responder may
// quarantine on its own: the manual move set plus the kill-and-quarantine
// family, and the realtime signature match and the YARA matches, which must
// additionally pass isHighConfidenceRealtimeMatch. Membership is pinned by
// test against the check registry.
var autoQuarantineChecks = map[string]bool{
	"webshell":                 true,
	"backdoor_binary":          true,
	"new_webshell_file":        true,
	"new_executable_in_config": true,
	"obfuscated_php":           true,
	"suspicious_php_content":   true,
	"new_php_in_languages":     true,
	"new_php_in_upgrade":       true,
	"phishing_page":            true,
	"phishing_directory":       true,
	"signature_match_realtime": true,
	"yara_match_realtime":      true,
	"yara_match_scheduled":     true,
	RemovedFileRestoredCheck:   true,
}

var signalProcess = processhandle.Signal
var errProcessNotEligible = errors.New("process is no longer eligible for termination")

// ResponseConfig keeps suppression reads in the open store. A reload can
// name a different state directory before the next restart.
func ResponseConfig(cfg *config.Config, st *state.Store) *config.Config {
	if cfg == nil || st == nil || suppressionDir(cfg) == st.Directory() {
		return cfg
	}
	local := *cfg
	local.Suppressions.RulesDir = st.Directory()
	return &local
}

func suppressionDir(cfg *config.Config) string {
	return cmp.Or(cfg.Suppressions.RulesDir, cfg.StatePath)
}

func autoKillCheck(check string) bool {
	switch check {
	case "fake_kernel_thread", "suspicious_process", "php_suspicious_execution", RemovedFileRestoredCheck, DetachedWebProcessCheck:
		return true
	}
	return false
}

// AutoKillProcesses kills processes that match critical findings.
// Only targets: fake kernel threads, shells controlled over the network,
// GSocket processes, PHP workers running a script from a suspicious path,
// detached web shells and the processes that wrote back a file CSM removed.
// Never kills root system services or cPanel processes.
// Marks evaluated input findings so alert delivery cannot repeat a response.
// A detached web shell that keeps coming back also yields one respawn
// finding per owner per day.
func AutoKillProcesses(ctx context.Context, cfg *config.Config, findings []alert.Finding) []alert.Finding {
	if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.KillProcesses {
		return nil
	}

	var actions []alert.Finding
	type stoppedShell struct {
		finding alert.Finding
		uid     string
	}
	var stoppedShells []stoppedShell
	// Sibling chains and independent checks can name the same process.
	killed := make(map[int]bool)
	scripts := newPHPScripts(ctx, cfg)

	for i, f := range findings {
		// Only act on specific high-confidence critical checks
		if !autoKillCheck(f.Check) || f.Severity != alert.Critical || f.AutoProcessResponseEvaluated {
			continue
		}
		// A scan hands its findings to alert delivery, which must not
		// signal the same process again.
		held := false
		dry := func() bool {
			held = held || ResponseDryRun(cfg)
			if held {
				rememberResponsePreview(f)
			}
			findings[i].AutoProcessResponseEvaluated = !held
			return held
		}
		dry()
		maySignal := func() bool { return !skipResponse(cfg, &findings[i], "", &actions) }
		if !maySignal() {
			continue
		}

		if f.Check == RemovedFileRestoredCheck || f.Check == DetachedWebProcessCheck {
			// The parents go first so a loop cannot start another writer.
			// Recheck origin and terminal inside the process handle too:
			// a captured process can exec or acquire a terminal before this.
			stoppedUID := ""
			for j := len(f.WriterChain) - 1; j >= 0; j-- {
				pid := f.WriterChain[j]
				if killed[pid] {
					continue
				}
				detached := f.Check == DetachedWebProcessCheck
				allow := func(exe string) bool {
					chain := restoreWriterChain(context.Background(), pid, f.WriterObservedAt, !detached && j == 0)
					if len(chain) == 0 || chain[0] != pid {
						return false
					}
					// Every target must still be a shell, including ancestors.
					// Read again after the ancestry walk, which can span an exec.
					return !detached || isShellProcess(strconv.Itoa(pid), exe)
				}
				if action, uid, ok := killFindingProcess(ctx, f, pid, maySignal, dry, allow); ok {
					killed[pid] = true
					actions = append(actions, action)
					stoppedUID = cmp.Or(stoppedUID, uid)
				}
			}
			if f.Check == DetachedWebProcessCheck && stoppedUID != "" {
				stoppedShells = append(stoppedShells, stoppedShell{f, stoppedUID})
			}
			continue
		}

		// Use structured PID field when available, fall back to text extraction
		pid := fmt.Sprintf("%d", f.PID)
		if f.PID == 0 {
			pid = extractPID(f.Details)
			if pid == "" {
				continue
			}
		}

		pidInt, validPID := parseProcessPID(pid)
		if !validPID || killed[pidInt] {
			continue
		}
		if f.Check == "php_suspicious_execution" {
			// Listing the sites takes time. Do it before the last look at
			// the worker, not between that and the signal.
			if cmdline, err := osFS.ReadFile(filepath.Join("/proc", pid, "cmdline")); err == nil {
				scripts.judge(pid, cmdline)
			}
		}
		if action, _, ok := killFindingProcess(ctx, f, pidInt, maySignal, dry, func(exe string) bool {
			// A reverse shell runs the system's own shell, so what it is
			// connected to decides, not where the program is installed.
			if f.Check == "suspicious_process" && strings.HasPrefix(f.Message, remoteShellMessage) {
				return controlledRemotely(ctx, pid, exe)
			}
			if isSafeProcess(exe) {
				return false
			}
			if f.Check == "php_suspicious_execution" {
				// A persistent worker can start another request between
				// the scan and the response.
				cmdline, err := osFS.ReadFile(filepath.Join("/proc", pid, "cmdline"))
				if err != nil || !isLSPHP(exe) {
					return false
				}
				risk := scripts.judge(pid, cmdline)
				return risk != nil && risk.severity == alert.Critical
			}
			return true
		}); ok {
			killed[pidInt] = true
			actions = append(actions, action)
		}
	}

	// Finish every eligible kill before touching escalation state or the scan
	// queue, whose database admission can wait on disk I/O.
	for _, stopped := range stoppedShells {
		if respawn, ok := detachedRespawns.noteStop(stopped.finding, stopped.uid); ok {
			actions = append(actions, respawn)
		}
	}
	return actions
}

// killFindingProcess signals one process for f after verifying, through the
// captured handle, that it is still a non-root process with an executable
// allowExe accepts that started before the finding. It returns the action
// and the uid it verified. In dry run it stops short of the signal, and records
// only a process it would have stopped.
func killFindingProcess(ctx context.Context, f alert.Finding, pidInt int, maySignal, dry func() bool, allowExe func(string) bool) (alert.Finding, string, bool) {
	pid := strconv.Itoa(pidInt)
	var uid, exe string
	err := signalProcess(ctx, pidInt, syscall.SIGKILL, func() error {
		uid, exe = getProcessUID(pid), getProcessExe(pid)
		if uid == "0" || uid == "" || exe == "" || !processStartedBefore(pid, f.Timestamp) || !allowExe(exe) {
			return errProcessNotEligible
		}
		// Verification can span a process table walk. Refresh the rules
		// before the final identity check since the read can also wait.
		if !maySignal() || getProcessExe(pid) != exe || getProcessUID(pid) != uid {
			return errProcessNotEligible
		}
		if dry() {
			return errResponsePreview
		}
		return nil
	})
	if errors.Is(err, errResponsePreview) {
		RecordPreview(actionlog.Record{Op: "respond.kill_process", Target: "pid " + pid, ActorDetail: exe, Reason: f.Check, FindingID: alert.FindingID(f)})
		return alert.Finding{}, "", false
	}
	if err != nil && dry() {
		return alert.Finding{}, "", false
	}
	recordKillAction(&f, pid, exe, err)
	if err != nil {
		if !errors.Is(err, errProcessNotEligible) && !errors.Is(err, os.ErrProcessDone) && ctx.Err() == nil {
			csmlog.Warn("auto-kill: safe process signaling failed", "pid", pidInt, "err", err)
		}
		return alert.Finding{}, "", false
	}
	return alert.Finding{
		Severity:  alert.Critical,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-KILL: Process %s killed (was: %s)", pid, f.Check),
		Timestamp: time.Now(),
		Details:   fmt.Sprintf("Original finding: %s\nProcess: %s (UID: %s)", f.Message, exe, uid),
	}, uid, true
}

// recordKillAction writes the unified action record for one termination
// attempt. A refusal is recorded as well as a kill: "the safety rules stopped
// this" is the answer to a question an operator will ask about a process that
// is still running.
func recordKillAction(f *alert.Finding, pid, exe string, err error) {
	rec := actionlog.Record{
		Op:          "respond.kill_process",
		Actor:       actionlog.DefaultActor(),
		Target:      "pid " + pid,
		ActorDetail: exe,
		Reason:      "manual process termination",
		FindingID:   "",
		Result:      actionlog.Applied,
	}
	if f != nil {
		rec.Reason = f.Check
		rec.FindingID = alert.FindingID(*f)
	}
	switch {
	case errors.Is(err, errProcessNotEligible):
		rec.Result = actionlog.Refused
		rec.Error = "process is not eligible for automatic termination"
	case errors.Is(err, os.ErrProcessDone):
		rec.Result = actionlog.Refused
		rec.Error = "process had already exited"
	case err != nil:
		rec.Result = actionlog.Failed
		rec.Error = err.Error()
	}
	actionlog.Write(rec)
}

const unreadableSuppressionsNote = "Automatic response skipped because CSM cannot read suppression rules"

type responseRules struct {
	dir     string
	matches func(alert.Finding) bool
	err     error
}

func readResponseRules(dir string) responseRules {
	matches, err := state.SuppressionMatcherAt(dir)
	return responseRules{dir, matches, err}
}

// A caller can supply the path separately or recover it from a message.
// Check the reported finding and the path used to group file responses.
func (rules responseRules) matchesFile(f alert.Finding, path string) bool {
	if rules.matches(f) {
		return true
	}
	target := filepath.Clean(path)
	return path != "" && target != f.FilePath && rules.matches(alert.Finding{Check: f.Check, FilePath: target})
}

func (rules responseRules) suppressed(f *alert.Finding, path string) (bool, *alert.Finding) {
	if rules.err == nil {
		return rules.matchesFile(*f, path), nil
	}
	if !strings.Contains(f.Context, unreadableSuppressionsNote) {
		f.Context = strings.TrimSpace(f.Context + "\n" + unreadableSuppressionsNote)
	}
	return true, suppressionsPause(rules.dir, rules.err)
}

// A batch can take minutes to reach a target. Check the current rules at
// the action as well as filtering the original batch for notification.
func skipResponse(cfg *config.Config, f *alert.Finding, path string, actions *[]alert.Finding) bool {
	skip, paused := readResponseRules(suppressionDir(cfg)).suppressed(f, path)
	if paused != nil {
		*actions = append(*actions, *paused)
	}
	return skip
}

// SuppressionsPause reports, at most once an hour, that responses to
// findings wait for readable suppression rules.
func SuppressionsPause(cfg *config.Config, err error, findings []alert.Finding) *alert.Finding {
	if err == nil || cfg == nil || cfg.ObserveMode() {
		return nil
	}
	// The optional AF_ALG signal has its own switch.
	if !cfg.AutoResponse.Enabled && (!cfg.AutoResponse.CopyFailKillProcess || !slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.Check == "af_alg_socket_use" })) {
		return nil
	}
	// Maintenance continues without readable rules. Its reports and
	// action results must leave the notice for a response that can pause.
	// YARA matches and their separately queued summaries only need review.
	if len(findings) > 0 && !slices.ContainsFunc(findings, func(f alert.Finding) bool {
		switch f.Check {
		case "auto_response", "mail_auth_backend_degraded", "af_alg_enforcement_corrected":
			return false
		}
		return !slices.Contains(runnerFindingNames["waf_status"], f.Check) &&
			!yaraMatchChecks[f.Check] && !checkpolicy.IsDerivedCorrelationCheck(f.Check)
	}) {
		return nil
	}
	return suppressionsPause(suppressionDir(cfg), err)
}

func suppressionsPause(dir string, err error) *alert.Finding {
	paused := fileResponseNotice(dir, fileResponseNow(), "suppressions", "", "CSM cannot read the suppression rules. Automatic responses to file, process, database and some mail findings are paused. Repair suppressions.json in the state directory. Detection and IP blocking continue.")
	if paused != nil {
		csmlog.Warn("suppression rules unreadable", "err", err)
	}
	return paused
}

// A PHP verdict can reach dispatch while the watcher is still waiting for
// admission. Serialize only callers for the same event. Publishing the claim
// before the decision would drop the verdict if a new rule cancels the attempt.
var pendingRealtimeResponses sync.Map

func lockRealtimeResponse(event *atomic.Bool) func() {
	var done sync.WaitGroup
	done.Add(1)
	for {
		prev, busy := pendingRealtimeResponses.LoadOrStore(event, &done)
		if !busy {
			return func() {
				pendingRealtimeResponses.Delete(event)
				done.Done()
			}
		}
		prev.(*sync.WaitGroup).Wait()
	}
}

// Admission and reading the judged content can both wait on disk. Check
// current rules before changing anything. YARA does this in pinYARAResponse.
// Only an attempt by this caller covers the path for the rest of the batch.
func runQuarantineAttempt(cfg *config.Config, f *alert.Finding, path string, info os.FileInfo, inline bool, readContent func() (judgedContent, error), apply func(judgedContent) error) (pause *alert.Finding, attempted bool) {
	if ResponseDryRun(cfg) {
		rememberResponsePreview(*f)
		f.AutoFileResponseEvaluated = false
		return nil, false
	}
	event := f.RealtimeFileResponse
	if event != nil {
		unlock := lockRealtimeResponse(event)
		defer unlock()
		if event.Load() {
			// This detector may have been suppressed while it waited.
			rules := readResponseRules(suppressionDir(cfg))
			f.AutoFileResponseEvaluated = rules.err == nil && !rules.matchesFile(*f, path)
			return nil, false
		}
	}
	var notice *alert.Finding
	_, account, _ := accountRootOf(path)
	paused, err := runFileResponseAttempt(cfg, quarantineResponseBucket, path, info, account, false, func() error {
		content, err := readContent()
		if ResponseDryRun(cfg) {
			return errFileResponseDryRun
		}
		if err != nil {
			return err
		}
		if !yaraMatchChecks[f.Check] {
			if suppressed, pause := readResponseRules(suppressionDir(cfg)).suppressed(f, path); suppressed {
				notice = pause
				return errFileResponseSuppressed
			}
			if ResponseDryRun(cfg) {
				return errFileResponseDryRun
			}
		}
		return apply(content)
	})
	// Only the inline caller can leave changed content for the batch.
	unclaimed := errors.Is(err, errFileResponseSuppressed) || inline && errors.Is(err, errChangedSinceScan)
	if errors.Is(err, errFileResponseDryRun) {
		rememberResponsePreview(*f)
	}
	f.AutoFileResponseEvaluated = !unclaimed
	if event != nil {
		event.Store(f.AutoFileResponseEvaluated)
	}
	// Inline callers can deliver only one notice. A failed refund must
	// not swallow the shared suppression warning for the entire hour.
	if notice != nil && paused != nil {
		notice.Details += "\n" + paused.Details
	}
	return cmp.Or(notice, paused), f.AutoFileResponseEvaluated
}

// AutoQuarantineFiles moves malicious files to quarantine directory.
// Preserves original path and metadata in a sidecar .meta file.
// Marks evaluated input findings so alert delivery cannot repeat a response.
func AutoQuarantineFiles(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.QuarantineFiles || cfg.ObserveMode() {
		return nil
	}
	var actions []alert.Finding
	seen := make(map[string]bool)
	for _, f := range findings {
		if f.AutoFileResponseEvaluated && f.FilePath != "" && (yaraMatchChecks[f.Check] || f.Check == "signature_match_realtime") {
			seen[filepath.Clean(f.FilePath)] = true
		}
	}
	for i, f := range findings {
		if f.AutoFileResponseEvaluated || !autoQuarantineChecks[f.Check] || f.Severity != alert.Critical {
			continue
		}
		path := f.FilePath
		if path == "" {
			path = extractFilePath(f.Message)
		}
		if path == "" {
			continue
		}
		// Most YARA matches are for review. Leave those unmarked, or they
		// would keep another detector's response away from the file.
		dry := ResponseDryRun(cfg)
		yara := yaraMatchChecks[f.Check]
		if yara && (!yaraMatchMayAct(cfg, f) || !dry && !yaraMatchConfirmed(f, path)) {
			continue
		}
		key := filepath.Clean(path)
		realtime := f.Check == "signature_match_realtime"
		var info os.FileInfo
		if !seen[key] {
			if current, err := osFS.Lstat(path); err == nil && current.Mode()&os.ModeSymlink == 0 {
				info = current
			}
			// A weak signature has no response to pause and must leave the
			// file open to other detectors.
			if realtime && (info == nil || !dry && !realtimeMatchAt(f, path, nil, info)) {
				continue
			}
		}
		// Earlier responses can wait on disk while the operator saves new rules.
		var rules responseRules
		if !yara {
			rules = readResponseRules(suppressionDir(cfg))
			if suppressed, paused := rules.suppressed(&findings[i], path); suppressed {
				if paused != nil {
					actions = append(actions, *paused)
				}
				continue
			}
		}
		findings[i].AutoFileResponseEvaluated = !dry
		if dry {
			rememberResponsePreview(f)
		}
		if seen[key] || info == nil {
			continue
		}
		// In dry run responseContent performs the content checks after
		// admission. Even a package lookup or a restore digest can be slow.
		if dry && !isCleanedHtaccessRestored(f) {
			previewQuarantine(cfg, &findings[i], path, info, nil)
			continue
		}
		if f.FileResponseIdentity != "" && f.FileResponseIdentity != fileResponseIdentity(info) {
			if _, critical := scheduledPHPFinding(path); !critical {
				continue
			}
		}
		if windowsCleaned(f, path, info) {
			continue
		}
		restored := f.Check == RemovedFileRestoredCheck
		clean := !restored && !realtime && ShouldCleanInsteadOfQuarantine(path)
		var removed RemovedFile
		if restored {
			// A restored .htaccess has its own preview admission and
			// content check in the directive cleaner.
			if !dry {
				removed, info = restoredFileResponseInfo(path, f.DedupKey, info)
				if info == nil {
					continue
				}
				clean = removed.Action == "clean"
			}
			if dry || clean && filepath.Base(path) == ".htaccess" {
				// The restore and each directive have separate suppressions.
				if cfg.AutoResponse.CleanHtaccess {
					findings[i].AutoFileResponseEvaluated = false
					actions = append(actions, AutoCleanHtaccessWithPolicy(cfg, findings[i:i+1], func(directive alert.Finding) bool {
						return !rules.matches(directive)
					})...)
				}
				seen[key] = findings[i].AutoFileResponseEvaluated
				continue
			}
		}
		// Multiple checks can report one file. Do not re-clean a repaired
		// target or charge repeated failures for the same batch of evidence.
		var readErr error
		paused, attempted := runQuarantineAttempt(cfg, &findings[i], path, info, false, func() (scanned judgedContent, err error) {
			scanned, readErr = responseContent(f, path, info, removed)
			return scanned, readErr
		}, func(scanned judgedContent) error {
			pin, err := pinYARAResponse(cfg, f, clean)
			if err != nil {
				return err
			}
			defer pin.close()
			if ResponseDryRun(cfg) {
				return errFileResponseDryRun
			}
			// Cleaning is one response attempt. A failed cleaner leaves the file
			// and any backup for review; it must not escalate to removing the file.
			var wholeFile CleanResult
			if clean {
				result := cleanInfectedFileAt(path, info, f.Site, pin, scanned.identity, cfg)
				if result.suppressed {
					return errFileResponseDryRun
				}
				// Malware that is the whole file is quarantined below: a
				// clean would leave an empty stub in its place.
				if !result.WholeFile {
					if result.Error != "" {
						outcome := "failed"
						if result.Refused {
							outcome = "refused"
						}
						actions = append(actions, autoCleanError(path, outcome, result.Error))
						// Safety refusals consume capacity without charging a failure.
						if result.Refused || result.outside {
							return nil
						}
						return errors.New(result.Error)
					}
					if result.Cleaned {
						actions = append(actions, alert.Finding{Severity: alert.Critical, Check: "auto_response", RemediationStatus: "cleaned", Message: fmt.Sprintf("AUTO-CLEAN: %s surgically cleaned", path), Details: fmt.Sprintf("Backup: %s\n%s", result.BackupPath, strings.Join(result.Removals, "\n")) + result.warning, Timestamp: time.Now()})
					}
					return nil
				}
				wholeFile = result
			}
			qPath := newQuarantinePath(quarantineDir, path)
			meta := quarantineMetadata(path, cmp.Or(wholeFile.wholeFileInfo, info), f.Message)
			meta.FindingID = alert.FindingID(f)
			meta.Site = f.Site
			switch {
			case restored:
				err = quarantineRestoredTarget(path, qPath, info, meta, removed, scanned.identity)
			case pin != nil:
				err = scanned.movePinned(pin, path, qPath, cmp.Or(wholeFile.wholeFileInfo, info), meta, wholeFile.wholeFileContent)
			case wholeFile.WholeFile:
				err = quarantineVersionedTargetFD(path, qPath, wholeFile.wholeFileInfo, meta, -1, wholeFile.wholeFileContent,
					contentIdentity(wholeFile.wholeFileInfo, hashBytes(wholeFile.wholeFileContent)))
			default:
				err = scanned.move(path, qPath, info, meta)
			}
			warning := ""
			if err != nil {
				var completed bool
				warning, completed = completedQuarantineWarning(err)
				if !completed {
					return err
				}
			}
			details := fmt.Sprintf("Quarantined to: %s\nOriginal finding: %s", qPath, f.Message)
			if warning != "" {
				details += "\nWarning: " + warning
			}
			actions = append(actions, alert.Finding{Severity: alert.Critical, Check: "auto_response", RemediationStatus: "quarantined", Message: fmt.Sprintf("AUTO-QUARANTINE: %s moved to quarantine", path), Timestamp: time.Now(), Details: details})
			return nil
		})
		if attempted {
			seen[key] = true
			if readErr != nil && clean {
				outcome := "failed"
				if errors.Is(readErr, errFileResponseRefused) {
					outcome = "refused"
				}
				actions = append(actions, autoCleanError(path, outcome, readErr.Error()))
			}
		}
		if paused != nil {
			actions = append(actions, *paused)
		}
	}
	return actions
}

func autoCleanError(path, outcome, detail string) alert.Finding {
	return alert.Finding{Severity: alert.Warning, Check: "auto_response", RemediationStatus: outcome, Message: fmt.Sprintf("AUTO-CLEAN %s for %s; manual review required", outcome, path), Details: detail, Timestamp: time.Now()}
}

// A signature can identify a scanned window even without a whole-file digest.
type judgedContent struct {
	identity string
	head     []byte
}

func (c judgedContent) movePinned(pin *sitePin, path, qPath string, info os.FileInfo, meta QuarantineMeta, wholeFile []byte) error {
	return quarantineTargetWith(path, qPath, info, meta, func(path, qPath string, info os.FileInfo, data []byte) error {
		return pin.moveScanned(path, qPath, info, data, wholeFile, c.identity)
	})
}

func (c judgedContent) move(path, qPath string, info os.FileInfo, meta QuarantineMeta) error {
	if c.identity != "" || len(c.head) == 0 {
		return quarantineScannedTarget(path, qPath, info, meta, c.identity)
	}
	verify := func(file *os.File) error { return requireScannedHead(file, c.head) }
	return quarantineTargetWith(path, qPath, info, meta, func(path, qPath string, info os.FileInfo, data []byte) error {
		return quarantineFileTOCTOUSafeMode(path, qPath, info, data, false, -1, verify, "")
	})
}

// responseContent runs only inside an admitted attempt. Recheck the verdict
// on the same bytes that will identify the file during the move.
func responseContent(f alert.Finding, path string, info os.FileInfo, removed RemovedFile) (judgedContent, error) {
	if f.Check == "signature_match_realtime" || yaraMatchChecks[f.Check] {
		return signatureContent(f, path, info, nil)
	}
	changed := refuseFileResponse(errors.New("the file no longer has the detected content"))
	content, scanned, err := readJudgedContent(path, info)
	if err != nil {
		return judgedContent{}, err
	}
	if f.Check == RemovedFileRestoredCheck {
		if err := requireRemoval(removed); err != nil {
			return judgedContent{}, err
		}
		if scanned != "" && scanned != contentIdentity(info, removed.SHA256) {
			return judgedContent{}, changed
		}
		return judgedContent{identity: scanned}, nil
	}
	if f.FileResponseIdentity != "" {
		if f.FileResponseIdentity != fileResponseIdentity(info) {
			if content != nil {
				result := analyzePHPContentReaderAt(path, bytes.NewReader(content), int64(len(content)))
				if !result.readOK || result.severity != alert.Critical {
					return judgedContent{}, changed
				}
			} else if _, critical := scheduledPHPFinding(path); !critical {
				return judgedContent{}, changed
			}
			return judgedContent{identity: scanned}, nil
		}
		if scanned != "" && scanned != contentIdentity(info, f.ContentSHA256) {
			return judgedContent{}, changed
		}
	}
	if cleanedSinceScan(f, path, info, content) {
		return judgedContent{}, changed
	}
	return judgedContent{identity: scanned}, nil
}

// AutoFixPermissions sets world/group-writable PHP files to 0644.
// Returns the auto-response action findings and the keys of original findings
// that were successfully fixed (so the caller can dismiss them from the UI).
func AutoFixPermissions(cfg *config.Config, findings []alert.Finding) (actions []alert.Finding, fixedKeys []string) {
	if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.EnforcePermissions {
		return nil, nil
	}

	for i, f := range findings {
		switch f.Check {
		case "world_writable_php", "group_writable_php":
		default:
			continue
		}

		path := selectFindingPath(f.Message, f.FilePath)
		if path == "" || skipResponse(cfg, &findings[i], path, &actions) {
			continue
		}

		dry := ResponseDryRun(cfg)
		if dry && !responsePreviews.mayJudge(cfg, "respond.enforce_permissions", path, "", nil) {
			continue
		}
		result, oldMode := SiteTarget{}.fixPermissionsIf(path, f.Check, func(resolved string) bool {
			return !skipResponse(cfg, &findings[i], resolved, &actions)
		}, func(resolved string, mode os.FileMode) bool {
			if !dry && !ResponseDryRun(cfg) {
				return false
			}
			if !fileResponseReadOnly(resolved) {
				RecordPreview(actionlog.Record{Op: "respond.enforce_permissions", Target: resolved, Reason: fmt.Sprintf("%s: mode %o would become 644", f.Check, mode), FindingID: alert.FindingID(f)})
			}
			return true
		})
		// An already safe file is a successful verification, but dry run
		// must leave even that finding open.
		if !result.Success || dry || oldMode == 0 && ResponseDryRun(cfg) {
			continue
		}
		if oldMode != 0 {
			actions = append(actions, alert.Finding{
				Severity:  alert.Warning,
				Check:     "auto_response",
				Message:   fmt.Sprintf("AUTO-FIX: %s permissions set to 644 (was %o)", path, oldMode),
				Timestamp: time.Now(),
			})
		}
		fixedKeys = append(fixedKeys, f.Key())
	}

	return actions, fixedKeys
}

// AutoFixWPCron disables WP-Cron and installs a per-user system cron for every
// perf_wp_cron finding. Returns the auto-response action findings and the keys
// of the originals so the caller can dismiss them. Gated behind an explicit
// opt-in because it edits customer wp-config.php and crontabs.
func AutoFixWPCron(cfg *config.Config, findings []alert.Finding) (actions []alert.Finding, fixedKeys []string) {
	if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.FixWPCron {
		return nil, nil
	}

	opts := WPCronFixOptions{
		IntervalMinutes: cfg.Performance.WPCronFix.IntervalMinutes,
		PHPBin:          cfg.Performance.WPCronFix.PHPBin,
	}
	allowedRoots := ResolveValidatedDocroots(cfg)

	for i, f := range findings {
		if f.Check != "perf_wp_cron" {
			continue
		}
		path := extractWPConfigPath(f.Details)
		if path == "" || skipResponse(cfg, &findings[i], path, &actions) {
			continue
		}
		opts.preview = ResponseDryRun(cfg)
		if opts.preview && !responsePreviews.mayJudge(cfg, "respond.fix_wp_cron", path, "", nil) {
			continue
		}
		opts.mayChange = func() bool {
			return !skipResponse(cfg, &findings[i], path, &actions) && (opts.preview || !ResponseDryRun(cfg))
		}
		res := FixDisableWPCronInRoots(path, allowedRoots, opts)
		if !res.Success {
			continue
		}
		if opts.preview {
			if res.Description != wpCronNothingToChange {
				RecordPreview(actionlog.Record{Op: "respond.fix_wp_cron", Target: path, Reason: f.Check + ": would have " + res.Description, FindingID: alert.FindingID(f)})
			}
			continue
		}
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-FIX: %s", res.Description),
			Timestamp: time.Now(),
		})
		fixedKeys = append(fixedKeys, f.Key())
	}

	return actions, fixedKeys
}

// extractWPConfigPath pulls the wp-config.php path out of a perf_wp_cron
// finding's Details, formatted as "File: <path> - add define(...)".
func extractWPConfigPath(details string) string {
	const prefix = "File: "
	idx := strings.Index(details, prefix)
	if idx < 0 {
		return ""
	}
	rest := details[idx+len(prefix):]
	if j := strings.Index(rest, " - "); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

func extractPID(details string) string {
	// Look for "PID: 12345" pattern. Stop at the first whitespace, comma,
	// or newline so a trailing word ("PID: 42 exe=/bin/ls") doesn't get
	// returned as part of the PID string.
	idx := strings.Index(details, "PID: ")
	if idx < 0 {
		return ""
	}
	rest := details[idx+5:]
	for i, c := range rest {
		if c == ' ' || c == ',' || c == '\n' || c == '\t' {
			return strings.TrimSpace(rest[:i])
		}
	}
	return strings.TrimSpace(rest)
}

func extractFilePath(message string) string {
	return findingPathInMessage(message, " ,\n")
}

func getProcessUID(pid string) string {
	data, err := osFS.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, found := strings.CutPrefix(line, "Uid:"); found {
			fields := strings.Fields(rest)
			if len(fields) != 4 {
				return ""
			}
			var owner uint64
			for index, field := range fields {
				uid, err := strconv.ParseUint(field, 10, 32)
				if err != nil {
					return ""
				}
				// Effective, saved, and filesystem root credentials are also
				// privileged even when the real UID still names a tenant.
				if uid == 0 {
					return "0"
				}
				if index == 0 {
					owner = uid
				}
			}
			return strconv.FormatUint(owner, 10)
		}
	}
	return ""
}

func getProcessExe(pid string) string {
	exe, err := osFS.Readlink(filepath.Join("/proc", pid, "exe"))
	if err != nil {
		return ""
	}
	return exe
}

// controlledRemotely repeats the scan's evidence for a process about to be
// stopped: it may have moved on to other work since.
func controlledRemotely(ctx context.Context, pid, exe string) bool {
	cmdline, err := osFS.ReadFile(filepath.Join("/proc", pid, "cmdline"))
	return err == nil && (&remoteShells{ctx: ctx}).peer(pid, exe, cmdline) != ""
}

// isSafeProcess reports a program from a system or panel directory. Being
// named in a finding is no reason to stop one.
func isSafeProcess(exe string) bool {
	safePrefixes := []string{
		"/usr/local/cpanel/",
		"/usr/sbin/",
		"/usr/bin/",
		"/usr/libexec/",
		"/opt/cpanel/",
		"/opt/cloudlinux/",
		"/opt/imunify360/",
	}
	for _, prefix := range safePrefixes {
		if strings.HasPrefix(exe, prefix) {
			return true
		}
	}
	return false
}

// A stamped PHP finding may lack a digest if either version is large.
// Recheck the same head and tail windows as the scan regardless of size.
// content is the whole file, or nil to read the windows from path.
func cleanedSinceScan(f alert.Finding, path string, info os.FileInfo, content []byte) bool {
	if !recheckablePHP(f) {
		return false
	}
	if content != nil {
		result := analyzePHPContentReaderAt(path, bytes.NewReader(content), int64(len(content)))
		return result.readOK && result.severity != alert.Critical
	}
	target, err := openFixTarget(path, info)
	if err != nil {
		return false
	}
	defer target.Close()
	result := analyzePHPContentReaderAt(path, target.File, target.Info.Size())
	// This verdict can only cancel a move. An attribute change does not
	// turn a clean result into a reason to reserve an attempt.
	return result.readOK && result.severity != alert.Critical
}

func recheckablePHP(f alert.Finding) bool {
	return (f.ContentSHA256 != "" || f.DetectLogic != "") && (f.Check == "obfuscated_php" || f.Check == "suspicious_php_content")
}

// windowsCleaned is cleanedSinceScan before admission, when a response may
// not read a whole large file yet. An undecided file gets the full check later.
func windowsCleaned(f alert.Finding, path string, info os.FileInfo) bool {
	if !recheckablePHP(f) {
		return false
	}
	target, err := openFixTarget(path, info)
	if err != nil {
		return false
	}
	defer target.Close()
	return phpWindowsHarmless(path, target.File, target.Info.Size())
}

// isHighConfidenceRealtimeMatch validates whether a realtime signature match
// is truly malicious and safe to auto-quarantine. Prevents false positives
// on legitimate libraries (PHPMailer, zip) and theme code.
//
// The data parameter should be the file content already read by the caller
// (fanotify fd or scanner) to avoid TOCTOU re-reads. Pass nil to read from path.
//
// Criteria:
//  1. Category must be "dropper" or "webshell"
//  2. File must be >= 512 bytes (entropy unreliable below this)
//  3. Content must show obfuscation indicators:
//     Shannon entropy >= 5.5 OR hex density > 20% plus an execution signal.
//     This applies to BOTH dropper and webshell categories to avoid
//     false-positive quarantine of legitimate plugins that happen to
//     match a dropper rule (e.g. curl_exec + eval on distant lines).
//     A YARA match can instead prove a plugin that hides its administrator.
func isHighConfidenceRealtimeMatch(f alert.Finding, path string, data []byte) bool {
	return realtimeMatchAt(f, path, data, nil)
}

// RealtimeQuarantineCategory reports whether a Critical realtime match of a
// rule in this category may move the file.
func RealtimeQuarantineCategory(category string) bool {
	return category == "dropper" || category == "webshell"
}

const minRealtimeMatchBytes = 512

func realtimeMatchAt(f alert.Finding, path string, data []byte, expected os.FileInfo) bool {
	// The rule already decided for a YARA match. Its finding text names no
	// category, and text is not proof of where a rule came from.
	if yaraMatchChecks[f.Check] {
		if !f.RuleMayQuarantine {
			return false
		}
	} else if !RealtimeQuarantineCategory(extractCategory(f.Details)) {
		return false
	}

	if data == nil {
		var err error
		data, err = readResponseWindow(path, expected, contentFingerprintMaxBytes)
		if err != nil {
			return false
		}
	}

	if len(data) < minRealtimeMatchBytes {
		return false
	}

	content := string(data)
	return packedRealtimeContent(content) || yaraMatchChecks[f.Check] && hidesCreatedAdmin(content)
}

func packedRealtimeContent(content string) bool {
	// Both dropper and webshell categories go through the same entropy/encoding
	// checks to avoid false positives. Normal PHP with heavy class constants
	// (binary literals, many named constants) lands in the 4.5-5.3 range --
	// measured: WPML wpml_zip.php = 5.25, Breakdance google-fonts.php = 4.90.
	// The 5.5 floor leaves that headroom. Obfuscated packers land at 5.8+.
	// Files that use long hex-string payloads (LEVIATHAN signature) are
	// caught by the hex-density arm instead, which stays at 20%.

	// High Shannon entropy is a strong standalone signal: packed/encrypted
	// payloads land at 5.8+, while ordinary library code (even with a handful
	// of binary constants) stays below 5.5 -- measured WPML wpml_zip.php =
	// 5.25, Breakdance google-fonts.php = 4.90.
	if shannonEntropy(content) >= 5.5 {
		return true
	}

	// High hex density alone is NOT enough: a ZIP/PDF library's magic-byte
	// constant tables ("\x50\x4b\x03\x04" ...) saturate that metric while being
	// inert data. Require a structural obfuscated-execution signal too. This
	// replaces a hardcoded library-path allowlist (vendor/, node_modules/,
	// named plugin slugs) that an attacker could defeat by planting a webshell
	// under any "trusted" directory -- the file is now judged by content, so a
	// hex-encoded packer still quarantines wherever it hides and a benign
	// data-heavy library file is spared on any path.
	return hexEncodingDensity(content) > 0.20 && hasObfuscatedExecutionSignal(content)
}

var (
	reVariableFunctionCall   = regexp.MustCompile(`\$[A-Za-z_]\w*\s*\(`)
	reHexEscapedStringConcat = regexp.MustCompile(`(?i)"(?:\\x[0-9a-f]{2})+"\s*\.\s*"(?:\\x[0-9a-f]{2})+"`)
)

// hasObfuscatedExecutionSignal reports whether content carries a structural
// sign of obfuscated code execution, distinguishing a packed webshell from
// inert binary data such as a ZIP library's magic-byte constants. Any signal
// is sufficient:
//   - LEVIATHAN-style control-flow obfuscation (goto spaghetti).
//   - Function names built from concatenated hex escapes ("\x65"."\x76"... to
//     dodge literal-name detection).
//   - A variable bound to a decoder/exec primitive and later invoked.
//   - A decoder (base64/gz/rot13/openssl/hex2bin) paired with an executor
//     (eval/assert/create_function, a literal dangerous callback, or a
//     request-scoped variable-function call).
func hasObfuscatedExecutionSignal(content string) bool {
	code := stripPHPCommentsFromCode(content)
	codeNoStrings := strings.ToLower(stripPHPStringsFromCode(code))
	if countOccurrences(codeNoStrings, "goto ") > 10 {
		return true
	}
	// Function-name obfuscation: many double-quoted hex string literals joined
	// by the concatenation operator. Standalone hex constant tables (no concat)
	// are inert data and do not match.
	if countHexEscapedStringConcats(code) > 10 {
		return true
	}
	if detectVarFuncDangerousAssignment(code) {
		return true
	}
	if !containsDirectPHPFunctionCall(codeNoStrings, []string{
		"base64_decode", "gzinflate", "gzuncompress", "gzdecode",
		"str_rot13", "openssl_decrypt", "hex2bin", "convert_uudecode",
	}) {
		return false
	}
	if containsDirectPHPFunctionCall(codeNoStrings, []string{
		"eval", "assert", "create_function",
	}) {
		return true
	}
	if hasLiteralCallbackExecutor(code) {
		return true
	}
	return hasRequestScopedVariableFunctionCall(codeNoStrings)
}

func countHexEscapedStringConcats(code string) int {
	return len(reHexEscapedStringConcat.FindAllStringIndex(code, -1))
}

func containsDirectPHPFunctionCall(codeNoStrings string, names []string) bool {
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		if containsStandaloneFunc(codeNoStrings, name+"(") {
			return true
		}
		set[name] = struct{}{}
	}
	return len(phpCallSpans(codeNoStrings, set)) > 0
}

func hasRequestScopedVariableFunctionCall(codeNoStrings string) bool {
	for _, line := range strings.Split(codeNoStrings, "\n") {
		if containsRequestSuperglobal(line) && reVariableFunctionCall.MatchString(line) {
			return true
		}
	}
	return false
}

func hasLiteralCallbackExecutor(code string) bool {
	for i := 0; i < len(code); i++ {
		if isPHPQuote(code[i]) {
			i = skipPHPString(code, i)
			continue
		}

		nameStart := i
		if code[i] == '\\' {
			if i+1 >= len(code) || !isPHPIdentifierStart(code[i+1]) || !canStartGlobalPHPFunction(code, i) {
				continue
			}
			nameStart = i + 1
		} else if !isPHPIdentifierStart(code[i]) || !canStartPHPFunctionName(code, i) {
			continue
		}

		nameEnd := nameStart + 1
		for nameEnd < len(code) && isPHPIdentifierPart(code[nameEnd]) {
			nameEnd++
		}
		name := strings.ToLower(code[nameStart:nameEnd])
		if _, ok := callbackFirstArgFuncs[name]; !ok {
			i = nameEnd - 1
			continue
		}

		openParen := skipPHPWhitespace(code, nameEnd)
		if openParen >= len(code) || code[openParen] != '(' {
			i = nameEnd - 1
			continue
		}
		firstArg := skipPHPWhitespace(code, openParen+1)
		if firstArg >= len(code) || !isPHPQuote(code[firstArg]) {
			i = nameEnd - 1
			continue
		}
		callbackName, ok := readPHPFunctionString(code, firstArg)
		if !ok {
			i = nameEnd - 1
			continue
		}
		if _, dangerous := callbackExecNames[callbackName]; dangerous {
			return true
		}
		i = nameEnd - 1
	}
	return false
}

// hexEncodingDensity returns the fraction of a string's bytes that are part
// of PHP hex escape sequences (\xNN). LEVIATHAN AES-encrypted webshells
// encode their payload as long hex strings - the \x prefix repeats so
// frequently that Shannon entropy drops to ~3.5 (below normal PHP), but
// the hex density reaches 40-60%.
func hexEncodingDensity(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	hexBytes := 0
	for i := 0; i < len(s)-3; i++ {
		if s[i] == '\\' && s[i+1] == 'x' &&
			isHexDigit(s[i+2]) && isHexDigit(s[i+3]) {
			hexBytes += 4
			i += 3 // skip past this sequence
		}
	}
	return float64(hexBytes) / float64(len(s))
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// InlineQuarantineGated applies the operator's quarantine policy before
// InlineQuarantine moves anything. The realtime fanotify path detects malware
// continuously, but moving a file is a customer-impacting auto-response
// action: it must honor the same master switch and quarantine opt-in as the
// batch AutoQuarantineFiles dispatcher, never act on detection alone. An
// operator in monitor mode (auto-response off, or quarantine_files off) gets
// the alert without having files moved out from under them.
func InlineQuarantineGated(cfg *config.Config, f alert.Finding, path string, data []byte) (string, bool) {
	path, ok, _ := InlineQuarantineGatedIdentified(cfg, &f, path, data, nil)
	return path, ok
}

// InlineQuarantineGatedIdentified applies the auto-response policy gate and
// then quarantines the exact file the caller scanned. See
// InlineQuarantineIdentified for why the identity matters.
// Marks the finding evaluated only once it reaches the shared budget gate and
// the file still has the scanned content. The batch judges other files again.
func InlineQuarantineGatedIdentified(cfg *config.Config, f *alert.Finding, path string, data []byte, scanned os.FileInfo) (string, bool, *alert.Finding) {
	if f == nil || cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.QuarantineFiles || cfg.ObserveMode() {
		return "", false, nil
	}
	dry := ResponseDryRun(cfg)
	// The batch cleans a WordPress file in place. Moving it takes the site down.
	if yaraMatchChecks[f.Check] && (!yaraMatchMayAct(cfg, *f) || !dry && ShouldCleanInsteadOfQuarantine(path)) {
		return "", false, nil
	}
	info, ok := inlineQuarantineInfo(path, scanned)
	// Without a digest to compare, a YARA match would only use up an attempt.
	if !ok || !dry && !realtimeMatchAt(*f, path, data, info) || yaraMatchChecks[f.Check] && (path != f.FilePath || !yaraSameTarget(*f, info) || f.ContentSHA256 == "" || !CanFingerprintContent(info.Size())) {
		return "", false, nil
	}
	return inlineQuarantineGatedWithInfoFD(cfg, f, path, info, -1, dry, func() (judgedContent, error) {
		if dry && data != nil && !realtimeMatchAt(*f, path, data, info) {
			return judgedContent{}, errChangedSinceScan
		}
		return signatureContent(*f, path, info, data)
	})
}

// InlineQuarantineConfirmedPHPGatedIdentified applies automatic quarantine to
// a Critical PHP execution finding that the realtime detector confirmed from
// an open file snapshot. It accepts only the two high-confidence content
// families and requires both the inspected bytes and identity. Scanner rules,
// URL-only droppers and path-based findings retain their existing gates.
func InlineQuarantineConfirmedPHPGatedIdentified(cfg *config.Config, f *alert.Finding, path string, data []byte, scanned os.FileInfo) (string, bool, *alert.Finding) {
	return InlineQuarantineConfirmedPHPGatedIdentifiedFD(cfg, f, path, data, scanned, -1)
}

// InlineQuarantineConfirmedPHPGatedIdentifiedFD keeps the detector's open
// description through quarantine so Linux can exclude other writers without
// treating the fanotify descriptor itself as a conflict.
func InlineQuarantineConfirmedPHPGatedIdentifiedFD(cfg *config.Config, f *alert.Finding, path string, data []byte, scanned os.FileInfo, sourceFD int) (string, bool, *alert.Finding) {
	if f == nil || cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.QuarantineFiles || cfg.ObserveMode() {
		return "", false, nil
	}
	if !isPinnedCriticalPHPContent(*f, data, scanned) {
		return "", false, nil
	}
	info, err := osFS.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return "", false, nil
	}
	if !sameFileAndSize(info, scanned) || !CanFingerprintContent(info.Size()) && !SameFileVersion(info, scanned) {
		return "", false, nil
	}
	return inlineQuarantineGatedWithInfoFD(cfg, f, path, info, sourceFD, ResponseDryRun(cfg), func() (judgedContent, error) {
		if err := requireEventHead(sourceFD, data); err != nil {
			return judgedContent{}, err
		}
		content, err := scannedEventIdentity(sourceFD, data, scanned)
		if err != nil {
			return judgedContent{}, err
		}
		if content == "" && !SameFileVersion(info, scanned) {
			return judgedContent{}, refuseFileResponse(errChangedSinceScan)
		}
		return judgedContent{identity: content, head: data}, nil
	})
}

// readContent runs after the admission and returns the content identity.
func inlineQuarantineGatedWithInfoFD(cfg *config.Config, f *alert.Finding, path string, info os.FileInfo, sourceFD int, dry bool, readContent func() (judgedContent, error)) (string, bool, *alert.Finding) {
	if !yaraMatchChecks[f.Check] {
		if suppressed, paused := readResponseRules(suppressionDir(cfg)).suppressed(f, path); suppressed {
			return "", false, paused
		}
	}
	if dry {
		previewQuarantine(cfg, f, path, info, readContent)
		return "", false, nil
	}
	var qPath string
	paused, _ := runQuarantineAttempt(cfg, f, path, info, true, readContent, func(content judgedContent) error {
		var err error
		qPath, err = quarantineInlineTargetFD(cfg, f, path, info, sourceFD, content)
		return err
	})
	return qPath, qPath != "", paused
}

// InlineQuarantine moves a file to quarantine immediately if it passes the
// high-confidence validation gates. Called from fanotify's analyzeFile to
// quarantine malware without waiting for the 5-second batch dispatcher.
// The data parameter is the file content already read by the caller (avoids
// TOCTOU re-read). Pass nil to read from path.
// Returns the quarantine path and true if the file was quarantined.
func InlineQuarantine(f alert.Finding, path string, data []byte) (string, bool) {
	return InlineQuarantineIdentified(f, path, data, nil)
}

// InlineQuarantineIdentified is InlineQuarantine with the identity of the file
// the caller actually scanned. The realtime scanner reads content from the
// fanotify event descriptor, so passing that descriptor's stat pins the move to
// the object that was examined: a file replaced between detection and
// quarantine fails the identity check instead of being moved in place of the
// malware. A nil identity keeps the older path-based behaviour for callers that
// began from a path in the first place, such as the batch dispatcher.
func InlineQuarantineIdentified(f alert.Finding, path string, data []byte, scanned os.FileInfo) (string, bool) {
	info, ok := inlineQuarantineInfo(path, scanned)
	if !ok || !realtimeMatchAt(f, path, data, info) {
		return "", false
	}
	content, err := signatureContent(f, path, info, data)
	qPath := ""
	if err == nil {
		qPath, err = quarantineInlineTargetFD(nil, &f, path, info, -1, content)
	}
	if err != nil {
		csmlog.Warn("inline quarantine refused", "path", path, "err", err)
	}
	return qPath, err == nil
}

func inlineQuarantineInfo(path string, scanned os.FileInfo) (os.FileInfo, bool) {
	info, err := osFS.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	if scanned != nil {
		if !sameFileAndSize(info, scanned) {
			return nil, false
		}
		if !CanFingerprintContent(info.Size()) && !sameContentShape(info, scanned) {
			return nil, false
		}
	}
	return info, true
}

// A batch reads its own window. Inline matches must still start with
// the bytes supplied by the detector.
func signatureContent(f alert.Finding, path string, info os.FileInfo, data []byte) (judgedContent, error) {
	if !info.Mode().IsRegular() {
		if yaraMatchChecks[f.Check] {
			return judgedContent{}, refuseFileResponse(errors.New("not a regular file"))
		}
		return judgedContent{}, nil
	}
	whole, identity, err := readJudgedContent(path, info)
	if err != nil {
		return judgedContent{}, err
	}
	// A YARA rule judged the whole file or a part of it. Without the digest
	// of that file nothing says these are the same bytes.
	if yaraMatchChecks[f.Check] && (path != f.FilePath || !yaraCurrentTarget(f, info) || !yaraScannedContent(f, whole, identity)) {
		return judgedContent{}, refuseFileResponse(errChangedSinceScan)
	}
	if data == nil {
		data = whole
		if data == nil {
			data, err = readResponseWindow(path, info, contentFingerprintMaxBytes)
			if err != nil {
				return judgedContent{}, err
			}
		}
		if !realtimeMatchAt(f, path, data, info) {
			return judgedContent{}, refuseFileResponse(fmt.Errorf("signature match no longer confirmed: %w", errChangedSinceScan))
		}
	} else if whole != nil && !bytes.HasPrefix(whole, data) {
		return judgedContent{}, refuseFileResponse(errChangedSinceScan)
	}
	return judgedContent{identity: identity, head: data}, nil
}

// isPinnedCriticalPHPContent accepts only the strongest realtime PHP findings
// when the caller supplies the exact bytes and file identity it inspected.
// The detector has already proved the execution dataflow or packed execution;
// this gate proves that quarantine still names that same object. URL-only
// droppers, filename checks and scanner matches keep their existing review or
// scanner-specific confidence paths.
func isPinnedCriticalPHPContent(f alert.Finding, data []byte, scanned os.FileInfo) bool {
	if f.Severity != alert.Critical || len(data) == 0 || scanned == nil {
		return false
	}
	return isConfirmedPHPResponseCheck(f.Check)
}

func isConfirmedPHPResponseCheck(check string) bool {
	switch check {
	case "webshell_content_realtime", "obfuscated_php_realtime", "webshell_realtime", "php_in_uploads_realtime":
		return true
	default:
		return false
	}
}

func quarantineInlineTargetFD(cfg *config.Config, f *alert.Finding, path string, info os.FileInfo, sourceFD int, content judgedContent) (string, error) {
	qPath := newQuarantinePath(quarantineDir, path)
	reason := "Inline quarantine: high-confidence realtime signature match"
	move := content.move
	pin, err := pinYARAResponse(cfg, *f, false)
	if err != nil {
		return "", err
	}
	defer pin.close()
	if cfg != nil && ResponseDryRun(cfg) {
		return "", errFileResponseDryRun
	}
	if pin != nil {
		move = func(path, qPath string, info os.FileInfo, meta QuarantineMeta) error {
			return content.movePinned(pin, path, qPath, info, meta, nil)
		}
	}
	if isConfirmedPHPResponseCheck(f.Check) {
		reason = "Inline quarantine: confirmed realtime PHP content"
		move = func(path, qPath string, info os.FileInfo, metadata QuarantineMeta) error {
			return quarantineVersionedTargetFD(path, qPath, info, metadata, sourceFD, content.head, content.identity)
		}
	}
	meta := quarantineMetadata(path, info, reason)
	meta.FindingID = alert.FindingID(*f)
	meta.Site = f.Site
	if err := move(path, qPath, info, meta); err != nil {
		if warning, completed := completedQuarantineWarning(err); completed {
			f.Context = strings.TrimSpace(f.Context + "\nWarning: " + warning)
			csmlog.Warn("inline quarantine completed with warning", "warning", warning)
		} else {
			return "", err
		}
	}
	return qPath, nil
}

// extractCategory parses "Category: <value>" from a finding's Details field.
func extractCategory(details string) string {
	for _, line := range strings.Split(details, "\n") {
		if strings.HasPrefix(line, "Category: ") {
			return strings.TrimPrefix(line, "Category: ")
		}
	}
	return ""
}

// AutoCleanHtaccess reads the rules when the caller has no batch filter.
func AutoCleanHtaccess(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	return AutoCleanHtaccessWithPolicy(cfg, findings, nil)
}

// cleaningHtaccess holds the file versions being cleaned.
var cleaningHtaccess sync.Map

type htaccessVersion struct {
	path, identity string
}

// HtaccessRestoreVersion identifies a restored file for the watcher cooldown.
// If another version is being cleaned, its removal can supersede the restore
// key before delivery. The watcher must inspect this write normally instead.
func HtaccessRestoreVersion(path string, info os.FileInfo) (string, bool) {
	identity := fileResponseIdentity(info)
	stable := true
	cleaningHtaccess.Range(func(key, _ any) bool {
		v := key.(htaccessVersion)
		stable = v.path != path || v.identity == identity
		return stable
	})
	return identity, stable
}

// runHtaccessVersionOnce is runAutoFileResponse for one version of a file. A
// scan and the dispatcher can reach a version together; the second must not
// charge the budget or store a backup for it again.
func runHtaccessVersionOnce(cfg *config.Config, path string, info os.FileInfo, apply func() error) (*alert.Finding, error) {
	version := htaccessVersion{path, fileResponseIdentity(info)}
	if _, busy := cleaningHtaccess.LoadOrStore(version, struct{}{}); busy {
		return nil, nil
	}
	defer cleaningHtaccess.Delete(version)
	// The other caller may have finished since info was taken.
	current, err := osFS.Lstat(path)
	if err != nil || !SameFileVersion(info, current) {
		return nil, nil
	}
	return runAutoFileResponse(cfg, path, info, apply)
}

// AutoCleanHtaccessWithPolicy runs the hardened .htaccess cleaner against
// every finding emitted by the new detector registry, gated by
// AutoResponse.CleanHtaccess. Skipped when the daemon's auto-response
// pipeline is disabled overall.
//
// Unlike AutoQuarantineFiles, this routes around the
// quarantine/clean fork (.htaccess files are infrastructure -- moving
// them to /opt/csm/quarantine breaks the site). Each invocation
// backs up the original to /opt/csm/quarantine/pre_clean/<ts>_*
// inside CleanHtaccessFile before atomic-replacing.
// Marks evaluated input findings so alert delivery cannot repeat a response.
//
// The file is judged as it is now, not as it was reported: every byte no
// detector flags is kept, and an injection that changes between report and
// response is still removed. Directives flagged only by suppressed checks
// stay in place.
func AutoCleanHtaccessWithPolicy(cfg *config.Config, findings []alert.Finding, canClean func(alert.Finding) bool) []alert.Finding {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.CleanHtaccess || cfg.ObserveMode() {
		return nil
	}

	var actions []alert.Finding
	seen := make(map[string]bool)
	previewed := make(map[string]bool)
	for i, f := range findings {
		restored := isCleanedHtaccessRestored(f)
		if f.AutoFileResponseEvaluated || (!isHtaccessHardenedFinding(f.Check) && !restored) {
			continue
		}
		if canClean == nil {
			rules := readResponseRules(suppressionDir(cfg))
			if rules.err != nil {
				if paused := suppressionsPause(rules.dir, rules.err); paused != nil {
					return []alert.Finding{*paused}
				}
				return nil
			}
			canClean = func(f alert.Finding) bool { return !rules.matches(f) }
		}
		if !canClean(f) {
			continue
		}
		// Quarantine also answers restores, so keep this decision for delivery.
		dry := ResponseDryRun(cfg)
		findings[i].AutoFileResponseEvaluated = restored && !dry
		path := f.FilePath
		if path == "" {
			path = extractFilePath(f.Message)
		}
		// The cleaner refuses aliases and case variants. They must not
		// spend a response slot or mask the canonical path in this batch.
		if filepath.Base(path) != ".htaccess" || path != filepath.Clean(path) {
			continue
		}
		// One Clean per file per autoresponse pass: multiple
		// detector findings on the same file converge on a single
		// cleaning call (CleanHtaccessFile re-runs every detector).
		if removable, ok := seen[path]; ok {
			findings[i].AutoFileResponseEvaluated = (restored || removable) && !dry
			continue
		}
		if dry && previewed[path] {
			continue
		}
		seen[path] = false

		// Realtime also reports files that belong to no account, such as a
		// backup unpacked in /tmp. The cleaner always refuses those, so they
		// must not use the capacity that unknown paths share.
		if _, _, known := accountRootOf(path); !known {
			if _, err := sanitizeFixPath(path, effectiveFixRoots(fixHtaccessAllowedRoots)); err != nil {
				continue
			}
		}

		info, err := osFS.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if dry {
			if !responsePreviews.mayJudge(cfg, "respond.clean_file", path, "", info) {
				continue
			}
			if restored {
				if _, current := restoredFileResponseInfo(path, f.DedupKey, info); current == nil {
					continue
				}
			}
		}
		// The account can swap the name or a parent after the report. Never
		// follow a link, and never let a FIFO block the dispatcher.
		file, err := openAccountConfig(path)
		if err != nil {
			continue
		}
		// Retained preludes and stale findings have no removal spans. They
		// must not spend response capacity on a permanent cleaner refusal.
		content, ok, err := readHtaccessFileBounded(file)
		_ = file.Close()
		if err != nil || !ok {
			continue
		}
		var newSuppression func(alert.Finding) bool
		allow := func(check string) bool {
			directive := alert.Finding{Check: check, FilePath: path}
			return canClean(directive) && (newSuppression == nil || !newSuppression(directive))
		}
		directives, ranges := auditHtaccessPatternsContext(context.Background(), path, content, allow)
		if len(ranges) == 0 {
			continue
		}
		if dry {
			delete(seen, path)
			previewed[path] = true
			previewFileResponse(&findings[i], path, info, directiveChecks(directives))
			continue
		}
		seen[path] = true
		findings[i].AutoFileResponseEvaluated = true
		paused, err := runHtaccessVersionOnce(cfg, path, info, func() error {
			// An operator can cancel the restore while admission waits on disk.
			if restored && !isCleanedHtaccessRestored(f) {
				return refuseFileResponse(errors.New("restored file evidence changed before response"))
			}
			// Admission can wait on disk. A restore rule cancels the entire
			// response, while a directive rule protects only its own ranges.
			rules := readResponseRules(suppressionDir(cfg))
			if suppressed, notice := rules.suppressed(&findings[i], path); suppressed {
				findings[i].AutoFileResponseEvaluated = false
				if notice != nil {
					actions = append(actions, *notice)
				}
				if restored || rules.err != nil {
					delete(seen, path)
					return errFileResponseSuppressed
				}
			}
			newSuppression = rules.matches
			if slices.ContainsFunc(directives, newSuppression) {
				if _, remaining := auditHtaccessPatternsContext(context.Background(), path, content, allow); len(remaining) == 0 {
					seen[path] = false
					return errFileResponseSuppressed
				}
			}
			result := SiteTarget{}.cleanHtaccessFile(path, info, allow)
			if result.suppressed {
				return errFileResponseSuppressed
			}
			if result.Success {
				actions = append(actions, alert.Finding{
					Severity:          alert.Critical,
					Check:             "auto_response",
					RemediationStatus: "cleaned",
					Message:           fmt.Sprintf("AUTO-CLEAN: %s hardened directives removed", path),
					Details:           result.Description,
					Timestamp:         time.Now(),
				})
			} else if result.Error != "" && !result.Refused {
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   fmt.Sprintf("AUTO-CLEAN failed: %s", path),
					Details:   result.Error,
					Timestamp: time.Now(),
				})
				if !result.outside {
					return errors.New(result.Error)
				}
			}
			return nil
		})
		if errors.Is(err, errFileResponseSuppressed) {
			delete(seen, path)
			findings[i].AutoFileResponseEvaluated = false
		}
		if paused != nil {
			actions = append(actions, *paused)
		}
	}
	return actions
}

func directiveChecks(directives []alert.Finding) string {
	var checks []string
	for _, f := range directives {
		if !slices.Contains(checks, f.Check) {
			checks = append(checks, f.Check)
		}
	}
	return strings.Join(checks, ", ")
}

// isCleanedHtaccessRestored reports whether f says the exact bytes CSM last
// cleaned out of a .htaccess came back. An operator's restore drops that
// memory first, so it never matches.
func isCleanedHtaccessRestored(f alert.Finding) bool {
	if f.Check != RemovedFileRestoredCheck || filepath.Base(f.FilePath) != ".htaccess" {
		return false
	}
	removed, ok := RemovedFileAt(f.FilePath)
	return ok && removed.Action == "clean" && removed.RestoreKey() == f.DedupKey
}

func isHtaccessHardenedFinding(check string) bool {
	if check == "htaccess_handler_abuse" {
		return true
	}
	for _, detector := range htaccessDetectors {
		if check == detector.Name {
			return true
		}
	}
	return false
}
