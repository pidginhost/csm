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
	// as after a PHP version is removed, before its finding and baseline are dropped.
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

// hardeningDrift tracks passing settings and retains retry limits and
// operator decisions even after a setting disappears.
type hardeningDrift map[string]*hardeningCheckHistory

type hardeningCheckHistory struct {
	Value     string         `json:"value"`
	Lost      *hardeningLoss `json:"lost,omitempty"`
	Reapplied []time.Time    `json:"reapplied,omitempty"`
	Stopped   bool           `json:"stopped,omitempty"`
	Undone    bool           `json:"undone,omitempty"`
	Forgotten bool           `json:"forgotten,omitempty"`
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
	tried, paused := drift.reapply(ctx, cfg, st, report.Results)
	if len(tried) > 0 {
		report = hardeningDriftAudit(cfg)
		drift.observe(report.Results, hardeningDriftNow())
		findings = drift.settle(tried)
	}
	if paused != nil {
		findings = append(findings, *paused)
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
			// A failed postconf query replaces all its individual results.
			if r.Name == "mail_postfix_config" {
				for name := range d {
					if strings.HasPrefix(name, "mail_postfix_") {
						present[name] = true
					}
				}
			}
			continue
		}
		if h != nil {
			h.Gone = time.Time{}
		}
		if r.Status == "pass" {
			if h == nil {
				h = &hardeningCheckHistory{}
				d[r.Name] = h
			}
			h.Forgotten = false
			h.Value, h.Lost = sanitizeJSTaintDisplay(r.Message, hardeningDriftMaxValue), nil
			continue
		}
		if h == nil || h.Forgotten {
			continue
		}
		if h.Lost != nil {
			// The daemon can exit after reserving the last attempt but
			// before settling the worker's reply.
			if !h.Stopped && h.atLimit(now) {
				h.stop()
			}
			continue
		}
		h.Lost = &hardeningLoss{
			Title:  sanitizeJSTaintDisplay(r.Title, hardeningDriftMaxValue),
			Status: r.Status,
			Value:  sanitizeJSTaintDisplay(r.Message, hardeningDriftMaxValue),
			Fix:    sanitizeJSTaintDisplay(r.Fix, hardeningDriftMaxFix),
		}
		if h.Stopped || h.atLimit(now) {
			h.stop()
		}
	}
	for name, h := range d {
		switch {
		case present[name]:
			continue
		case h.Gone.IsZero():
			h.Gone = now
		case now.Sub(h.Gone) > hardeningDriftForget:
			// Retire the finding and its baseline independently of the
			// retry budget. A returning check must pass again first.
			if h.Stopped || h.Undone || len(h.Reapplied) != 0 {
				h.Value, h.Lost, h.Forgotten = "", nil, true
			} else {
				delete(d, name)
			}
		}
	}
}

// Keep the newest timestamps even when the clock says they have expired.
// After a backward step, future timestamps still count toward the limit.
func (h *hardeningCheckHistory) atLimit(now time.Time) bool {
	recent := 0
	for _, t := range h.Reapplied {
		if now.Sub(t) <= hardeningReapplyWindow {
			recent++
		}
	}
	return recent >= hardeningReapplyLimit
}

func (h *hardeningCheckHistory) countAttempt(now time.Time) {
	times := append(slices.Clone(h.Reapplied), now)
	slices.SortFunc(times, time.Time.Compare)
	h.Reapplied = times[max(0, len(times)-hardeningReapplyLimit):]
}

func (h *hardeningCheckHistory) stop() {
	h.Stopped = true
	h.Lost.Note = fmt.Sprintf("After %d attempts in 30 days CSM stopped. Something else keeps changing it or the fix did not hold. Find the cause, then apply the fix from the Server Hardening page.", hardeningReapplyLimit)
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

// A reload can revoke permission while the audit or another worker runs.
// Require both the scan's policy and the current policy to allow the fix.
func hardeningBlocked(cfg *config.Config, name string) string {
	for _, policy := range []*config.Config{cfg, config.Active()} {
		if policy == nil {
			continue
		}
		if reason := hardeningReapplyBlocked(policy); reason != "" {
			return reason
		}
		for _, disabled := range policy.DisabledChecks {
			switch strings.TrimSpace(disabled) {
			case hardeningAuditCheck, hardeningRegressionCheck, name:
				return "CSM did not apply this fix again because the check is disabled."
			}
		}
	}
	return ""
}

// A manual apply has no policy. The scheduled worker needs the exact
// regression the daemon reserved, including paths in its original text.
// The worker's fresh audit can describe the same loss differently.
type hardeningPolicy struct {
	cfg   *config.Config
	drift hardeningDrift
}

func hardeningWorkerPolicy(cfg *config.Config) hardeningPolicy {
	raw, err := state.ReadRawAt(cfg.StatePath, hardeningDriftStateKey)
	if err != nil {
		return hardeningPolicy{cfg: cfg}
	}
	return hardeningPolicy{cfg: cfg, drift: decodeHardeningDrift(raw)}
}

func (p hardeningPolicy) refusal(r store.AuditResult) *HardeningFixResult {
	if p.cfg == nil {
		return nil
	}
	if reason := hardeningBlocked(p.cfg, r.Name); reason != "" {
		fix := skipped(r, reason)
		return &fix
	}
	matches, err := state.SuppressionMatcherAt(p.cfg.StatePath)
	if err != nil {
		fix := skipped(r, "Cannot read suppression rules.")
		fix.RulesUnreadable = true
		return &fix
	}
	h := p.drift[r.Name]
	if h == nil || h.Lost == nil || len(h.Reapplied) == 0 || h.Stopped || h.Undone {
		fix := skipped(r, "Cannot confirm the scheduled hardening repair.")
		return &fix
	}
	if matches(h.finding(r.Name)) {
		fix := skipped(r, "Hardening regression suppressed.")
		return &fix
	}
	return nil
}

// Only an untouched setting gets its attempt back. A partial fix keeps
// its undo record and counts as an interrupted attempt.
func (p hardeningPolicy) stop(r store.AuditResult, progress string, out *[]HardeningFixResult) bool {
	refused := p.refusal(r)
	if refused == nil {
		return false
	}
	if progress != "" {
		refused.Status = "failed"
		refused.Message = progress + " " + refused.Message
	}
	*out = append(*out, *refused)
	return true
}

func (d hardeningDrift) reapply(ctx context.Context, cfg *config.Config, st *state.Store, results []store.AuditResult) (map[string]hardeningAttempt, *alert.Finding) {
	targets := make(map[string][]string)
	for _, r := range results {
		h := d[r.Name]
		if h == nil || h.Lost == nil || h.Stopped || h.Undone || r.NotChecked || r.AutoFix == "" {
			continue
		}
		targets[r.Category] = append(targets[r.Category], r.Name)
	}
	tried := make(map[string]hardeningAttempt)
	for category, all := range targets {
		for batch := range slices.Chunk(all, hardeningApplyMaxNames) {
			if ctx.Err() != nil {
				return tried, nil
			}
			names, prior, rulesErr := d.reserve(cfg, st, batch)
			if rulesErr != nil {
				return tried, scanSuppressionPause(ctx, st.Directory(), rulesErr)
			}
			if len(names) == 0 {
				continue
			}
			if ctx.Err() != nil {
				d.uncount(prior, "")
				return tried, nil
			}
			// Hold the lock for each worker's full lifetime even if
			// the scan times out midway through a change.
			workerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), HardeningApplyWorkerTimeout+time.Minute)
			fixes, err := hardeningDriftReapply(workerCtx, cfg, HardeningApplyRequest{Category: category, Names: names, reapply: rulesID(st.Directory())})
			cancel()
			if errors.Is(err, systemdrun.ErrUnavailable) {
				d.uncount(prior, "CSM did not apply this fix again because systemd-run is not available.")
				continue
			}
			for _, name := range names {
				fix := HardeningFixResult{Name: name, Status: "failed", Message: "the worker did not answer for this fix"}
				if err != nil {
					fix.Message = err.Error()
				} else if i := slices.IndexFunc(fixes, func(f HardeningFixResult) bool { return f.Name == name }); i >= 0 {
					fix = fixes[i]
				}
				if fix.Status == "skipped" {
					d[name].Reapplied = prior[name]
				}
				tried[name] = hardeningAttempt{fix: fix, lost: *d[name].Lost}
				d.logReapply(name, fix)
			}
			if slices.ContainsFunc(fixes, func(f HardeningFixResult) bool { return f.RulesUnreadable }) {
				return tried, scanSuppressionPause(ctx, st.Directory(), errors.New("worker could not read hardening suppressions"))
			}
		}
	}
	return tried, nil
}

// reserve checks permission and persists attempts for just the next worker.
// A failure or restart must not spend the budget of later batches.
func (d hardeningDrift) reserve(cfg *config.Config, st *state.Store, batch []string) ([]string, map[string][]time.Time, error) {
	recorded, err := HardeningUndoNames()
	if err != nil {
		fmt.Fprintf(os.Stderr, "hardening_audit: listing undo records: %v\n", err)
		return nil, nil, nil
	}
	suppressions, rulesErr := st.SuppressionsForResponse()
	var names []string
	prior := make(map[string][]time.Time)
	now := hardeningDriftNow()
	for _, name := range batch {
		h := d[name]
		if _, reserved := prior[name]; reserved || !slices.Contains(recorded, name) || st.IsSuppressed(h.finding(name), suppressions) {
			continue
		}
		h.Lost.Note = hardeningBlocked(cfg, name)
		if h.Lost.Note != "" {
			continue
		}
		if h.atLimit(now) {
			h.stop()
			continue
		}
		if rulesErr != nil {
			// Only a fix that would have run needs the shared pause notice.
			return nil, nil, rulesErr
		}
		names = append(names, name)
		prior[name] = h.Reapplied
		h.countAttempt(now)
	}
	if len(names) != 0 {
		if err := d.save(st); err != nil {
			fmt.Fprintf(os.Stderr, "hardening_audit: saving the history, no fix applied: %v\n", err)
			d.uncount(prior, "CSM did not apply this fix again because it could not save its history.")
			return nil, nil, nil
		}
	}
	return names, prior, nil
}

func (d hardeningDrift) uncount(prior map[string][]time.Time, note string) {
	for name, attempts := range prior {
		d[name].Reapplied = attempts
		d[name].Lost.Note = note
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
		if h.Stopped || h.atLimit(hardeningDriftNow()) {
			reason := h.Lost.Note
			h.stop()
			h.Lost.Note = reason + " " + h.Lost.Note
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
		// A successful undo can leave its record behind if unlink fails.
		// Do not treat it as permission after a later unrelated pass.
		if names, err := HardeningUndoNames(); err != nil || slices.Contains(names, name) {
			drift[name] = &hardeningCheckHistory{Undone: true, Forgotten: true}
			return true
		}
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
	return decodeHardeningDrift(raw)
}

func decodeHardeningDrift(raw string) hardeningDrift {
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
