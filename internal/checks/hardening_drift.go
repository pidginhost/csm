package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/systemdrun"
)

const (
	hardeningAuditCheck      = "hardening_audit"
	hardeningRegressionCheck = "hardening_regression"
	// hardeningDriftStateKey is underscore-prefixed so state.Store.Update does
	// not prune it as a stale non-finding key.
	hardeningDriftStateKey = "_hardening_drift"

	// A setting lost this often in the window is being changed by something
	// CSM does not control, and applying it again only hides that.
	hardeningReapplyLimit  = 3
	hardeningReapplyWindow = 30 * 24 * time.Hour
	// hardeningDriftForget is how long a check may be absent from the audit,
	// as after a PHP version is removed, before its history is dropped.
	hardeningDriftForget = 7 * 24 * time.Hour

	hardeningDriftMaxValue = 300
	hardeningDriftMaxFix   = 1000
)

// Tests replace these.
var (
	hardeningDriftNow     = time.Now
	hardeningDriftAudit   = RunHardeningAudit
	hardeningDriftReapply = RunHardeningApplyWorker
)

var hardeningMu sync.Mutex

// LockHardening keeps the daily audit and the hardening page from changing the
// settings, the stored report and the drift history at the same time. ok is
// false when the other one is at work.
func LockHardening() (unlock func(), ok bool) {
	if !hardeningMu.TryLock() {
		return nil, false
	}
	return hardeningMu.Unlock, true
}

// hardeningDrift holds, by check name, every check that has passed an audit. A
// check without an entry was already failing when CSM first saw it.
type hardeningDrift map[string]*hardeningCheckHistory

type hardeningCheckHistory struct {
	Value     string         `json:"value"`
	Lost      *hardeningLoss `json:"lost,omitempty"`
	Reapplied []time.Time    `json:"reapplied,omitempty"`
	Stopped   bool           `json:"stopped,omitempty"`
	Gone      time.Time      `json:"gone,omitzero"`
}

// hardeningLoss is the failing result as first seen. Later runs report it
// unchanged, so one lost setting stays one finding.
type hardeningLoss struct {
	Title  string `json:"title"`
	Status string `json:"status"`
	Value  string `json:"value"`
	Fix    string `json:"fix,omitempty"`
	Note   string `json:"note,omitempty"`
}

// hardeningAttempt is one fix applied again and the loss it was for.
type hardeningAttempt struct {
	fix  HardeningFixResult
	lost hardeningLoss
}

// CheckHardeningAudit runs the hardening audit, stores its report, and reports
// each check that passed an earlier audit and fails now. It applies a lost fix
// again when the operator had applied it through CSM. The runner enforces the
// daily interval via checkThrottleMin.
func CheckHardeningAudit(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	scanDryRun, _ := ctx.Value(scanDryRunKey{}).(bool)
	if scanDryRun || cfg == nil || st == nil {
		markCheckSkipped(ctx, hardeningAuditCheck)
		return nil
	}
	unlock, ok := LockHardening()
	if !ok {
		markCheckSkipped(ctx, hardeningAuditCheck)
		return nil
	}
	defer unlock()

	report := hardeningDriftAudit(cfg)
	if ctx.Err() != nil {
		return nil
	}
	drift := loadHardeningDrift(st)
	drift.observe(report.Results, hardeningDriftNow())

	var findings []alert.Finding
	if tried := drift.reapply(ctx, cfg, st, report.Results); len(tried) > 0 {
		report = hardeningDriftAudit(cfg)
		drift.observe(report.Results, hardeningDriftNow())
		findings = drift.settle(tried)
	}

	if db := store.Global(); db != nil {
		if err := db.SaveHardeningReport(report); err != nil {
			fmt.Fprintf(os.Stderr, "hardening_audit: saving the report: %v\n", err)
		}
	}
	if err := drift.save(st); err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: saving the history: %v\n", err)
	}
	return append(findings, drift.findings()...)
}

// observe moves the history on to the audit's results.
func (d hardeningDrift) observe(results []store.AuditResult, now time.Time) {
	present := make(map[string]bool, len(results))
	for _, r := range results {
		present[r.Name] = true
		h := d[r.Name]
		if r.NotChecked {
			continue
		}
		if r.Status == "pass" {
			if h == nil {
				h = &hardeningCheckHistory{}
				d[r.Name] = h
			}
			h.Value, h.Lost = sanitizeJSTaintDisplay(r.Message, hardeningDriftMaxValue), nil
			continue
		}
		if h == nil || h.Lost != nil {
			continue
		}
		h.Lost = &hardeningLoss{
			Title:  sanitizeJSTaintDisplay(r.Title, hardeningDriftMaxValue),
			Status: r.Status,
			Value:  sanitizeJSTaintDisplay(r.Message, hardeningDriftMaxValue),
			Fix:    sanitizeJSTaintDisplay(r.Fix, hardeningDriftMaxFix),
		}
		h.Reapplied = slices.DeleteFunc(h.Reapplied, func(t time.Time) bool { return now.Sub(t) > hardeningReapplyWindow })
		h.Stopped = len(h.Reapplied) >= hardeningReapplyLimit
		if h.Stopped {
			h.Lost.Note = fmt.Sprintf("CSM applied this fix again %d times in 30 days and the setting was lost each time. Something else keeps changing it, so CSM stopped. Find what changes it, then apply the fix from the Server Hardening page.", len(h.Reapplied))
		}
	}
	for name, h := range d {
		switch {
		case present[name]:
			h.Gone = time.Time{}
		case h.Gone.IsZero():
			h.Gone = now
		case now.Sub(h.Gone) > hardeningDriftForget:
			delete(d, name)
		}
	}
}

// hardeningReapplyBlocked says why the configuration keeps CSM from applying a
// lost fix again, or "" when it does not.
func hardeningReapplyBlocked(cfg *config.Config) string {
	switch {
	case cfg.ObserveMode():
		return "CSM did not apply this fix again because observe mode is on."
	case !cfg.AutoResponse.Enabled:
		return "CSM did not apply this fix again because automatic response is off."
	case cfg.AutoResponseDryRunEnabled():
		return "CSM did not apply this fix again because automatic response is in dry run."
	}
	return ""
}

// reapply applies the lost fixes the operator had applied through CSM: the
// ones with an undo record, which an undo deletes. It returns what became of
// each fix it tried, by check name.
func (d hardeningDrift) reapply(ctx context.Context, cfg *config.Config, st *state.Store, results []store.AuditResult) map[string]hardeningAttempt {
	recorded, err := HardeningUndoNames()
	if err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: listing undo records: %v\n", err)
		return nil
	}
	suppressions, err := st.LoadSuppressionsChecked()
	if err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: reading suppression rules, no fix applied: %v\n", err)
		return nil
	}
	blocked := hardeningReapplyBlocked(cfg)
	targets := make(map[string][]string)
	now := hardeningDriftNow()
	for _, r := range results {
		h := d[r.Name]
		if h == nil || h.Lost == nil || h.Stopped || r.NotChecked || r.AutoFix == "" || !slices.Contains(recorded, r.Name) ||
			st.IsSuppressed(h.finding(r.Name), suppressions) {
			continue
		}
		h.Lost.Note = blocked
		if blocked != "" {
			continue
		}
		targets[r.Category] = append(targets[r.Category], r.Name)
		h.Reapplied = append(h.Reapplied, now)
	}
	if len(targets) == 0 {
		return nil
	}
	// An attempt that is not on disk would not count after a crash.
	if err := d.save(st); err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: saving the history, no fix applied: %v\n", err)
		for _, names := range targets {
			d.uncount(names, "CSM did not apply this fix again because it could not save its history.")
		}
		return nil
	}

	// A canceled scan must not stop a worker half-way through a change.
	workerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), HardeningApplyWorkerTimeout+time.Minute)
	defer cancel()
	tried := make(map[string]hardeningAttempt)
	for category, all := range targets {
		for names := range slices.Chunk(all, hardeningApplyMaxNames) {
			if ctx.Err() != nil || workerCtx.Err() != nil {
				d.uncount(names, "")
				continue
			}
			fixes, err := hardeningDriftReapply(workerCtx, cfg, HardeningApplyRequest{Category: category, Names: names})
			if errors.Is(err, systemdrun.ErrUnavailable) {
				d.uncount(names, "CSM did not apply this fix again because systemd-run is not available.")
				continue
			}
			for _, name := range names {
				fix := HardeningFixResult{Name: name, Status: "failed", Message: "the worker did not answer for this fix"}
				if err != nil {
					fix.Message = err.Error()
				}
				if i := slices.IndexFunc(fixes, func(f HardeningFixResult) bool { return f.Name == name }); i >= 0 {
					fix = fixes[i]
				}
				tried[name] = hardeningAttempt{fix: fix, lost: *d[name].Lost}
				d.logReapply(name, fix)
			}
		}
	}
	return tried
}

// uncount takes back the attempt counted for fixes that were not started.
func (d hardeningDrift) uncount(names []string, note string) {
	for _, name := range names {
		h := d[name]
		h.Reapplied = h.Reapplied[:len(h.Reapplied)-1]
		h.Lost.Note = note
	}
}

func (d hardeningDrift) logReapply(name string, fix HardeningFixResult) {
	rec := actionlog.Record{
		Op: "respond.reapply_hardening", Actor: actionlog.Daemon, Target: name,
		FindingID: alert.FindingID(d[name].finding(name)), Reason: "applied through CSM earlier and lost since",
	}
	switch fix.Status {
	case "applied":
		rec.Result = actionlog.Applied
	case "skipped":
		rec.Result, rec.Error = actionlog.Refused, fix.Message
	default:
		rec.Result, rec.Error = actionlog.Failed, fix.Message
	}
	actionlog.Write(rec)
}

// settle records what the audit after the attempts says about each fix, and
// returns one action finding for each that holds again.
func (d hardeningDrift) settle(tried map[string]hardeningAttempt) []alert.Finding {
	names := make([]string, 0, len(tried))
	for name := range tried {
		names = append(names, name)
	}
	sort.Strings(names)
	var actions []alert.Finding
	for _, name := range names {
		h, fix := d[name], tried[name].fix
		if fix.Status == "skipped" {
			// The worker found nothing to change.
			h.Reapplied = h.Reapplied[:len(h.Reapplied)-1]
			continue
		}
		if h.Lost == nil {
			if fix.Status == "applied" {
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   fmt.Sprintf("AUTO-HARDENING: %s no longer passed (%s), so CSM applied its fix again. The check now says: %s", tried[name].lost.Title, tried[name].lost.Value, h.Value),
					Timestamp: time.Now(),
				})
			}
			continue
		}
		if fix.Status == "applied" {
			h.Lost.Note = "CSM applied this fix again, but the audit does not confirm it."
		} else {
			h.Lost.Note = "CSM tried to apply this fix again and failed: " + sanitizeJSTaintDisplay(fix.Message, hardeningDriftMaxValue)
		}
		if len(h.Reapplied) >= hardeningReapplyLimit {
			h.Stopped = true
			h.Lost.Note += fmt.Sprintf(" After %d attempts in 30 days CSM stopped. Apply the fix from the Server Hardening page.", len(h.Reapplied))
		}
	}
	observeAutoResponse("hardening_reapply", len(actions))
	return actions
}

func (d hardeningDrift) findings() []alert.Finding {
	var out []alert.Finding
	for name, h := range d {
		if h.Lost != nil {
			out = append(out, h.finding(name))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DedupKey < out[j].DedupKey })
	return out
}

func (h *hardeningCheckHistory) finding(name string) alert.Finding {
	severity := alert.Warning
	if h.Lost.Status == "fail" {
		severity = alert.High
	}
	details := []string{"Check: " + name}
	if h.Lost.Note != "" {
		details = append(details, h.Lost.Note)
	}
	if h.Lost.Fix != "" {
		details = append(details, "Suggested fix: "+h.Lost.Fix)
	}
	return alert.Finding{
		Severity: severity,
		Check:    hardeningRegressionCheck,
		Message: fmt.Sprintf("Hardening check no longer passes: %s. Before: %s. Now: %s.",
			h.Lost.Title, strings.TrimSuffix(h.Value, "."), strings.TrimSuffix(h.Lost.Value, ".")),
		Details:   strings.Join(details, "\n"),
		DedupKey:  name,
		Timestamp: time.Now(),
	}
}

// RecordHardeningApply starts a new history for each fix the operator applied
// and the audit after it confirms, so a loss before the next daily audit
// counts and earlier attempts no longer do. The caller holds LockHardening.
func RecordHardeningApply(st *state.Store, fixes []HardeningFixResult, results []store.AuditResult) {
	changeHardeningDrift(st, func(drift hardeningDrift) bool {
		changed := false
		for _, r := range results {
			if r.Status == "pass" && !r.NotChecked && slices.ContainsFunc(fixes, func(f HardeningFixResult) bool { return f.Name == r.Name && f.Status == "applied" }) {
				drift[r.Name] = &hardeningCheckHistory{Value: sanitizeJSTaintDisplay(r.Message, hardeningDriftMaxValue)}
				changed = true
			}
		}
		return changed
	})
}

// RecordHardeningUndo drops the history of a check whose fix the operator
// undid: the state after it is wanted, not lost. The caller holds
// LockHardening.
func RecordHardeningUndo(st *state.Store, name string) {
	changeHardeningDrift(st, func(drift hardeningDrift) bool {
		_, known := drift[name]
		delete(drift, name)
		return known
	})
}

func changeHardeningDrift(st *state.Store, change func(hardeningDrift) bool) {
	if st == nil {
		return
	}
	drift := loadHardeningDrift(st)
	if !change(drift) {
		return
	}
	// The next deep scan clears a finding the change settled.
	st.ResetThrottle(hardeningAuditCheck)
	if err := drift.save(st); err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: saving the history: %v\n", err)
	}
}

func loadHardeningDrift(st *state.Store) hardeningDrift {
	raw, ok := st.GetRaw(hardeningDriftStateKey)
	if !ok {
		return hardeningDrift{}
	}
	var drift hardeningDrift
	if err := json.Unmarshal([]byte(raw), &drift); err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: unreadable history, starting over: %v\n", err)
		return hardeningDrift{}
	}
	for name, h := range drift {
		if h == nil {
			delete(drift, name)
		}
	}
	if drift == nil {
		return hardeningDrift{}
	}
	return drift
}

func (d hardeningDrift) save(st *state.Store) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return st.SetRawAndSave(hardeningDriftStateKey, string(raw))
}
