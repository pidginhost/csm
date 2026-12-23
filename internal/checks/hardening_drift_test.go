package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// driftHost is a host whose audit answers are set by the test. A re-applied
// fix takes hold unless broken is set.
type driftHost struct {
	t       *testing.T
	dir     string
	st      *state.Store
	cfg     *config.Config
	now     time.Time
	results map[string]store.AuditResult
	applied [][]string
	broken  bool
	apply   func() ([]HardeningFixResult, error)
	actions *recordSink
}

func driftPass(name string) store.AuditResult {
	return store.AuditResult{Category: "ssh", Name: name, Title: "Title " + name, Status: "pass", Message: name + " is off"}
}

func driftFail(name string) store.AuditResult {
	return store.AuditResult{Category: "ssh", Name: name, Title: "Title " + name, Status: "fail", Message: name + " is on", Fix: "Turn it off.", AutoFix: "Sets it."}
}

func newDriftHost(t *testing.T) *driftHost {
	t.Helper()
	withHardeningUndoDir(t)
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	prevDB := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(prevDB); _ = db.Close() })

	off := false
	h := &driftHost{t: t, dir: dir, st: st, cfg: &config.Config{}, now: time.Date(2026, 5, 1, 3, 0, 0, 0, time.UTC), results: map[string]store.AuditResult{}}
	h.cfg.AutoResponse.Enabled = true
	h.cfg.AutoResponse.DryRun = &off

	prevNow, prevAudit, prevReapply := hardeningDriftNow, hardeningDriftAudit, hardeningDriftReapply
	t.Cleanup(func() {
		hardeningDriftNow, hardeningDriftAudit, hardeningDriftReapply = prevNow, prevAudit, prevReapply
	})
	hardeningDriftNow = func() time.Time { return h.now }
	hardeningDriftAudit = func(*config.Config) *store.AuditReport {
		report := &store.AuditReport{Timestamp: h.now, ServerType: "bare"}
		for _, r := range h.results {
			report.Results = append(report.Results, r)
		}
		return report
	}
	hardeningDriftReapply = func(_ context.Context, _ *config.Config, req HardeningApplyRequest) ([]HardeningFixResult, error) {
		h.applied = append(h.applied, req.Names)
		if h.apply != nil {
			return h.apply()
		}
		var out []HardeningFixResult
		for _, n := range req.Names {
			if !h.broken {
				h.results[n] = driftPass(n)
			}
			out = append(out, HardeningFixResult{Name: n, Status: "applied"})
		}
		return out, nil
	}
	h.actions = captureActions(t)
	return h
}

func (h *driftHost) set(results ...store.AuditResult) {
	for _, r := range results {
		h.results[r.Name] = r
	}
}

func (h *driftHost) operatorApplied(name string) {
	h.t.Helper()
	if err := writeHardeningUndo(HardeningUndoRecord{Name: name}); err != nil {
		h.t.Fatal(err)
	}
}

// run is the next daily run. It returns the regressions and the actions.
func (h *driftHost) run() (regressions, actions []alert.Finding) {
	h.t.Helper()
	h.now = h.now.Add(24 * time.Hour)
	for _, f := range CheckHardeningAudit(context.Background(), h.cfg, h.st) {
		if f.Check == "hardening_regression" {
			regressions = append(regressions, f)
		} else {
			actions = append(actions, f)
		}
	}
	return regressions, actions
}

func TestHardeningAuditFirstRunFailureRaisesNothing(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftFail("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	for range 3 {
		if lost, acted := h.run(); len(lost)+len(acted)+len(h.applied) != 0 {
			t.Fatalf("a check that never passed gave %v %v %v", lost, acted, h.applied)
		}
	}
}

func TestHardeningAuditStoresReport(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.run()
	report, err := store.Global().LoadHardeningReport()
	if err != nil || len(report.Results) != 1 || !report.Timestamp.Equal(h.now) {
		t.Fatalf("stored report %+v, err %v", report, err)
	}
}

func TestHardeningAuditRegressionRaisesOnceAndClears(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"), driftPass("ssh_port"))
	h.run()
	h.set(driftFail("ssh_use_dns"))
	first, _ := h.run()
	if len(first) != 1 {
		t.Fatalf("findings = %v, want one", first)
	}
	for _, want := range []string{"Before: ssh_use_dns is off.", "Now: ssh_use_dns is on."} {
		if !strings.Contains(first[0].Message, want) {
			t.Errorf("message %q lacks %q", first[0].Message, want)
		}
	}
	if first[0].Severity != alert.High || len(h.applied) != 0 {
		t.Errorf("severity %v, applied %v without an undo record", first[0].Severity, h.applied)
	}

	// The same loss with another wording is still the same finding.
	again := driftFail("ssh_use_dns")
	again.Message = "ssh_use_dns is still on"
	h.set(again)
	second, _ := h.run()
	if len(second) != 1 || second[0].Key() != first[0].Key() || second[0].Message != first[0].Message || second[0].Details != first[0].Details {
		t.Fatalf("second run changed the finding: %v", second)
	}

	h.set(driftPass("ssh_use_dns"))
	if lost, _ := h.run(); len(lost) != 0 {
		t.Fatalf("the finding did not clear: %v", lost)
	}
}

func TestHardeningAuditWarningIsARegression(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("os_ptrace_scope"))
	h.run()
	r := driftFail("os_ptrace_scope")
	r.Status = "warn"
	h.set(r)
	if lost, _ := h.run(); len(lost) != 1 || lost[0].Severity != alert.Warning {
		t.Fatalf("findings = %v, want one warning", lost)
	}
}

func TestHardeningAuditNotCheckedChangesNoState(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"), driftPass("ssh_port"))
	h.operatorApplied("ssh_use_dns")
	h.cfg.Mode = "observe"
	h.run()
	h.set(driftFail("ssh_port"))
	h.run()
	before, _ := h.st.GetRaw(hardeningDriftStateKey)

	unread, unreadPass := driftFail("ssh_use_dns"), driftPass("ssh_port")
	unread.NotChecked, unreadPass.NotChecked = true, true
	h.set(unread, unreadPass)
	lost, _ := h.run()
	if len(lost) != 1 || lost[0].DedupKey != "ssh_port" {
		t.Fatalf("findings = %v, want the ssh_port one kept and nothing new", lost)
	}
	if after, _ := h.st.GetRaw(hardeningDriftStateKey); after != before {
		t.Fatalf("state changed\nbefore %s\nafter  %s", before, after)
	}
}

func TestHardeningAuditReappliesOperatorFix(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	h.set(driftFail("ssh_use_dns"))
	lost, acted := h.run()
	if len(lost) != 0 || len(acted) != 1 || len(h.applied) != 1 {
		t.Fatalf("lost %v, acted %v, applied %v", lost, acted, h.applied)
	}
	if acted[0].Check != "auto_response" || !strings.Contains(acted[0].Message, "ssh_use_dns is on") || !strings.Contains(acted[0].Message, "ssh_use_dns is off") {
		t.Errorf("action = %+v, want both values", acted[0])
	}
	if len(h.actions.records) != 1 || h.actions.records[0].Op != "respond.reapply_hardening" || h.actions.records[0].Result != actionlog.Applied || h.actions.records[0].Target != "ssh_use_dns" {
		t.Errorf("records = %+v", h.actions.records)
	}
	// The stored report shows the state after the fix.
	report, err := store.Global().LoadHardeningReport()
	if err != nil || report.Results[0].Status != "pass" {
		t.Errorf("stored report %+v, err %v", report, err)
	}
}

func TestHardeningAuditNeverReappliesWhenBlocked(t *testing.T) {
	on := true
	for name, tc := range map[string]struct {
		change func(*config.Config)
		note   string
	}{
		"observe":     {func(c *config.Config) { c.Mode = "observe" }, "observe mode"},
		"dry run":     {func(c *config.Config) { c.AutoResponse.DryRun = &on }, "dry run"},
		"unset":       {func(c *config.Config) { c.AutoResponse.DryRun = nil }, "dry run"},
		"no response": {func(c *config.Config) { c.AutoResponse.Enabled = false }, "automatic response is off"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newDriftHost(t)
			tc.change(h.cfg)
			h.set(driftPass("ssh_use_dns"))
			h.operatorApplied("ssh_use_dns")
			h.run()
			h.set(driftFail("ssh_use_dns"))
			lost, acted := h.run()
			if len(h.applied) != 0 || len(acted) != 0 || len(lost) != 1 || !strings.Contains(lost[0].Details, tc.note) {
				t.Fatalf("applied %v, acted %v, lost %v", h.applied, acted, lost)
			}
		})
	}
}

func TestHardeningAuditScanDryRunDoesNothing(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	ctx := context.WithValue(context.Background(), scanDryRunKey{}, true)
	if got := CheckHardeningAudit(ctx, h.cfg, h.st); got != nil {
		t.Fatalf("findings = %v", got)
	}
	if _, ok := h.st.GetRaw(hardeningDriftStateKey); ok {
		t.Fatal("a scan dry run stored a baseline")
	}
}

func TestHardeningAuditSuppressedLossIsLeftAlone(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	if err := h.st.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: "hardening_regression"}}); err != nil {
		t.Fatal(err)
	}
	h.set(driftFail("ssh_use_dns"))
	if h.run(); len(h.applied) != 0 {
		t.Fatalf("applied %v for a suppressed finding", h.applied)
	}
}

func TestHardeningAuditUnreadableSuppressionsBlockReapply(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	if err := os.WriteFile(filepath.Join(h.dir, "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.set(driftFail("ssh_use_dns"))
	if lost, _ := h.run(); len(h.applied) != 0 || len(lost) != 1 {
		t.Fatalf("applied %v, lost %v", h.applied, lost)
	}
}

func TestHardeningAuditStopsAtTheLimit(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	for i := range hardeningReapplyLimit {
		h.set(driftFail("ssh_use_dns"))
		if lost, acted := h.run(); len(lost) != 0 || len(acted) != 1 {
			t.Fatalf("loss %d: lost %v, acted %v", i+1, lost, acted)
		}
	}
	h.set(driftFail("ssh_use_dns"))
	var details string
	for range 40 { // The limit is not a pause: an unanswered finding stays stopped.
		lost, acted := h.run()
		if len(lost) != 1 || len(acted) != 0 || !strings.Contains(lost[0].Details, "Something else keeps changing it") {
			t.Fatalf("lost %v, acted %v", lost, acted)
		}
		if details != "" && details != lost[0].Details {
			t.Fatalf("details changed from %q to %q", details, lost[0].Details)
		}
		details = lost[0].Details
	}
	if len(h.applied) != hardeningReapplyLimit {
		t.Fatalf("applied %d times, want %d", len(h.applied), hardeningReapplyLimit)
	}

	// The operator applies it from the page, which starts a new count.
	h.set(driftPass("ssh_use_dns"))
	RecordHardeningApply(h.st, []HardeningFixResult{{Name: "ssh_use_dns", Status: "applied"}}, []store.AuditResult{driftPass("ssh_use_dns")})
	h.run()
	h.set(driftFail("ssh_use_dns"))
	if _, acted := h.run(); len(acted) != 1 {
		t.Fatal("not applied again after the operator applied it")
	}
}

func TestHardeningAuditOldAttemptsExpire(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	for range hardeningReapplyLimit + 2 {
		h.now = h.now.Add(hardeningReapplyWindow / 2)
		h.set(driftFail("ssh_use_dns"))
		if _, acted := h.run(); len(acted) != 1 {
			t.Fatal("rare losses hit the limit")
		}
	}
}

func TestHardeningAuditFailingFixStops(t *testing.T) {
	for name, tc := range map[string]struct {
		apply func() ([]HardeningFixResult, error)
		note  string
	}{
		"failed": {func() ([]HardeningFixResult, error) {
			return []HardeningFixResult{{Name: "ssh_use_dns", Status: "failed", Message: "sshd -t\nrefused"}}, nil
		}, "sshd -t?refused"},
		"worker error":    {func() ([]HardeningFixResult, error) { return nil, errors.New("exit status 1") }, "exit status 1"},
		"missing answer":  {func() ([]HardeningFixResult, error) { return nil, nil }, "did not answer"},
		"does not settle": {nil, "does not confirm"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newDriftHost(t)
			h.apply, h.broken = tc.apply, true
			h.set(driftPass("ssh_use_dns"))
			h.operatorApplied("ssh_use_dns")
			h.run()
			h.set(driftFail("ssh_use_dns"))
			var last []alert.Finding
			for range hardeningReapplyLimit + 3 {
				lost, acted := h.run()
				if len(lost) != 1 || len(acted) != 0 || !strings.Contains(lost[0].Details, tc.note) {
					t.Fatalf("lost %v, acted %v, want note %q", lost, acted, tc.note)
				}
				last = lost
			}
			if len(h.applied) != hardeningReapplyLimit || !strings.Contains(last[0].Details, "CSM stopped") {
				t.Fatalf("applied %d times, details %q", len(h.applied), last[0].Details)
			}
		})
	}
}

func TestHardeningAuditUnavailableWorkerIsNoAttempt(t *testing.T) {
	h := newDriftHost(t)
	h.apply = func() ([]HardeningFixResult, error) { return nil, fmt.Errorf("no: %w", systemdrun.ErrUnavailable) }
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	h.set(driftFail("ssh_use_dns"))
	for range hardeningReapplyLimit + 1 {
		if lost, _ := h.run(); len(lost) != 1 || !strings.Contains(lost[0].Details, "systemd-run") {
			t.Fatalf("lost %v", lost)
		}
	}
	if len(h.actions.records) != 0 {
		t.Fatalf("recorded actions that never started: %+v", h.actions.records)
	}
	h.apply = nil
	if _, acted := h.run(); len(acted) != 1 {
		t.Fatal("attempts that never started used up the limit")
	}
}

func TestHardeningAuditCountsAttemptBeforeIt(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	h.set(driftFail("ssh_use_dns"))
	h.apply = func() ([]HardeningFixResult, error) {
		if got := loadHardeningDrift(h.st)["ssh_use_dns"].Reapplied; len(got) != 1 {
			t.Errorf("stored attempts while the worker runs = %v, want one", got)
		}
		return nil, errors.New("killed")
	}
	if h.run(); len(h.applied) != 1 {
		t.Fatalf("applied = %v", h.applied)
	}
}

func TestHardeningAuditCanceledScanStartsNoWorker(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	h.set(driftFail("ssh_use_dns"))
	ctx, cancel := context.WithCancel(context.Background())
	audit := hardeningDriftAudit
	hardeningDriftAudit = func(c *config.Config) *store.AuditReport { cancel(); return audit(c) }
	if got := CheckHardeningAudit(ctx, h.cfg, h.st); len(got)+len(h.applied) != 0 {
		t.Fatalf("findings %v, applied %v", got, h.applied)
	}
}

func TestHardeningAuditUndoneFixStaysUndone(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	h.operatorApplied("ssh_use_dns")
	h.run()
	if err := deleteHardeningUndo("ssh_use_dns"); err != nil {
		t.Fatal(err)
	}
	RecordHardeningUndo(h.st, "ssh_use_dns")
	h.set(driftFail("ssh_use_dns"))
	if lost, acted := h.run(); len(lost)+len(acted)+len(h.applied) != 0 {
		t.Fatalf("lost %v, acted %v, applied %v after an undo", lost, acted, h.applied)
	}
}

func TestHardeningAuditLossBeforeFirstDailyRunCounts(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftFail("ssh_use_dns"))
	h.run()
	h.operatorApplied("ssh_use_dns")
	h.st.MarkThrottledRan(hardeningAuditCheck)
	RecordHardeningApply(h.st, []HardeningFixResult{{Name: "ssh_use_dns", Status: "applied"}, {Name: "ssh_port", Status: "failed"}},
		[]store.AuditResult{driftPass("ssh_use_dns"), driftPass("ssh_port")})
	if _, ok := loadHardeningDrift(h.st)["ssh_port"]; ok {
		t.Error("a fix that was not applied got a history")
	}
	if !h.st.ThrottleAllows(hardeningAuditCheck, checkThrottleMin[hardeningAuditCheck]) {
		t.Error("the finding the operator fixed stays until the next day")
	}
	if _, acted := h.run(); len(acted) != 1 {
		t.Fatal("a fix lost before the next daily run was not applied again")
	}
}

func TestHardeningAuditForgetsGoneChecks(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("php_expose_82"))
	h.run()
	h.set(driftFail("php_expose_82"))
	h.run()
	delete(h.results, "php_expose_82")
	if lost, _ := h.run(); len(lost) != 1 {
		t.Fatal("one audit without the check dropped its finding")
	}
	h.now = h.now.Add(hardeningDriftForget)
	if lost, _ := h.run(); len(lost) != 0 {
		t.Fatalf("a removed check kept its finding: %v", lost)
	}
}

func TestHardeningAuditSkipsWhilePageWorks(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("ssh_use_dns"))
	unlock, ok := LockHardening()
	if !ok {
		t.Fatal("lock taken")
	}
	ctx, _ := withIncompleteCheckCollector(context.Background())
	if got := CheckHardeningAudit(ctx, h.cfg, h.st); got != nil || !checkMarkedIncomplete(ctx, hardeningAuditCheck) {
		t.Fatalf("findings %v, or the run counted as done", got)
	}
	unlock()
	h.run()
	if unlock, ok = LockHardening(); !ok {
		t.Fatal("the audit kept the lock")
	}
	unlock()
}

func TestHardeningAuditCorruptHistoryStartsOver(t *testing.T) {
	for _, raw := range []string{"{", "null", `{"ssh_use_dns":null}`, `[]`} {
		h := newDriftHost(t)
		h.set(driftFail("ssh_use_dns"), driftPass("ssh_port"))
		if err := h.st.SetRawAndSave(hardeningDriftStateKey, raw); err != nil {
			t.Fatal(err)
		}
		if lost, _ := h.run(); len(lost) != 0 {
			t.Fatalf("%s: %v", raw, lost)
		}
	}
}

func TestHardeningAuditBoundsAndCleansValues(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("web_directory_listing"))
	h.run()
	r := driftFail("web_directory_listing")
	r.Message = "Listing on in /home/a\n\x1b[31mAUTO: " + strings.Repeat("x", 5000)
	h.set(r)
	lost, _ := h.run()
	if len(lost) != 1 || len(lost[0].Message) > 1000 || strings.ContainsAny(lost[0].Message, "\n\x1b") {
		t.Fatalf("findings = %q", lost)
	}
}

func TestHardeningAuditIsScheduledDaily(t *testing.T) {
	if !slices.ContainsFunc(deepChecks(), func(c namedCheck) bool { return c.name == hardeningAuditCheck }) {
		t.Fatal("no scan runs the audit")
	}
	if checkThrottleMin[hardeningAuditCheck] != 24*60 {
		t.Fatalf("interval = %d minutes", checkThrottleMin[hardeningAuditCheck])
	}
	if timeoutFor(hardeningAuditCheck) <= HardeningApplyWorkerTimeout+time.Minute {
		t.Fatal("the budget ends before a worker can")
	}
}
