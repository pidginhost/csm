//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

const (
	siteHtaccess     = "Options -Indexes\n"
	injectedHtaccess = siteHtaccess + "ErrorDocument 404 https://attacker.example/oops.html\n"
)

type htaccessCleanHost struct {
	d       *Daemon
	fm      *FileMonitor
	alerts  chan alert.Finding
	path    string
	backups string
}

func newHtaccessCleanHost(t *testing.T) *htaccessCleanHost {
	t.Helper()
	home := t.TempDir()
	h := &htaccessCleanHost{
		d:       newTestDaemon(t),
		alerts:  make(chan alert.Finding, 16),
		path:    filepath.Join(home, "alice", "public_html", ".htaccess"),
		backups: filepath.Join(t.TempDir(), "pre_clean"),
	}
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{home}))
	t.Cleanup(checks.SetHtaccessBackupDirForTest(h.backups))
	if err := os.MkdirAll(filepath.Dir(h.path), 0o755); err != nil {
		t.Fatal(err)
	}
	h.d.cfg.StatePath = t.TempDir()
	h.d.cfg.AutoResponse.Enabled = true
	h.d.cfg.AutoResponse.CleanHtaccess = true
	h.fm = &FileMonitor{cfg: h.d.cfg, alertCh: h.alerts}
	h.d.setFileMonitor(h.fm)
	return h
}

func (h *htaccessCleanHost) inject(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(h.path, []byte(injectedHtaccess), 0o644); err != nil {
		t.Fatal(err)
	}
}

// watch returns what the realtime watcher reports for the file on disk.
func (h *htaccessCleanHost) watch(t *testing.T) []alert.Finding {
	t.Helper()
	h.fm.checkHtaccess(openRawFd(t, h.path), h.path, "fixture")
	var batch []alert.Finding
	for len(h.alerts) > 0 {
		batch = append(batch, <-h.alerts)
	}
	return batch
}

func (h *htaccessCleanHost) content(t *testing.T) string {
	t.Helper()
	got, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

// backedUp returns the original content of every pre-clean backup.
func (h *htaccessCleanHost) backedUp(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(h.backups)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".meta") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(h.backups, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(data))
	}
	return out
}

// charged returns how many file actions the shared hourly budget holds.
func (h *htaccessCleanHost) charged(t *testing.T) int {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(h.d.cfg.StatePath, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, path := range matches {
		var budget struct {
			Attempts []json.RawMessage `json:"attempts"`
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &budget); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		n += len(budget.Attempts)
	}
	return n
}

// A scan cleans before it hands its findings to the dispatcher; the realtime
// watcher relies on the dispatcher. Both leave the same file, one backup and
// one charged action, and the same switches hold both back.
func TestInjectedHtaccessIsCleanedOnceOnEveryPath(t *testing.T) {
	routes := map[string]func(*testing.T, *htaccessCleanHost){
		"realtime": func(t *testing.T, h *htaccessCleanHost) {
			h.d.dispatchBatch(h.watch(t))
		},
		"scheduled": func(t *testing.T, h *htaccessCleanHost) {
			findings, _ := checks.AuditHtaccessFile(h.path)
			findings = append(findings, checks.AutoCleanHtaccess(h.d.cfg, findings)...)
			h.d.dispatchBatch(findings)
		},
	}
	modes := []struct {
		name    string
		set     func(*config.Config)
		cleaned bool
	}{
		{"enabled", func(*config.Config) {}, true},
		{"cleaning off", func(c *config.Config) { c.AutoResponse.CleanHtaccess = false }, false},
		{"auto-response off", func(c *config.Config) { c.AutoResponse.Enabled = false }, false},
		{"observe", func(c *config.Config) { c.Mode = config.ModeObserve }, false},
	}
	for route, respond := range routes {
		for _, mode := range modes {
			t.Run(route+"/"+mode.name, func(t *testing.T) {
				h := newHtaccessCleanHost(t)
				mode.set(h.d.cfg)
				h.inject(t)
				respond(t, h)

				want, wantActions := injectedHtaccess, 0
				if mode.cleaned {
					want, wantActions = siteHtaccess, 1
				}
				if got := h.content(t); got != want {
					t.Errorf("content = %q, want %q", got, want)
				}
				if got := h.backedUp(t); len(got) != wantActions || (mode.cleaned && got[0] != injectedHtaccess) {
					t.Errorf("backups = %q, want %d holding the original", got, wantActions)
				}
				if got := h.charged(t); got != wantActions {
					t.Errorf("charged actions = %d, want %d", got, wantActions)
				}
			})
		}
	}
}

// Malware that restores its directives as soon as they are removed repeats
// the same check on the same path within the watcher's alert cooldown.
func TestReinjectedHtaccessIsCleanedAgain(t *testing.T) {
	h := newHtaccessCleanHost(t)
	for round := 1; round <= 3; round++ {
		h.inject(t)
		h.d.dispatchBatch(h.watch(t))
		if got := h.content(t); got != siteHtaccess {
			t.Fatalf("round %d: content = %q, want the injected line removed", round, got)
		}
	}
}

// A finding first reported while cleaning was off is a repeat, not news.
func TestKnownInjectedHtaccessIsCleanedOnceCleaningIsOn(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.d.cfg.AutoResponse.CleanHtaccess = false
	h.inject(t)
	batch := h.watch(t)
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != injectedHtaccess {
		t.Fatalf("setup: content = %q, want it unchanged", got)
	}

	h.d.cfg.AutoResponse.CleanHtaccess = true
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != siteHtaccess {
		t.Fatalf("content = %q, want the injected line removed", got)
	}
}

func TestSuppressedHtaccessFindingIsNotCleaned(t *testing.T) {
	h := newHtaccessCleanHost(t)
	if err := h.d.store.SaveSuppressions([]state.SuppressionRule{{Check: "htaccess_errordocument_hijack"}}); err != nil {
		t.Fatal(err)
	}
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	if got := h.content(t); got != injectedHtaccess {
		t.Fatalf("content = %q, want the suppressed finding left alone", got)
	}
}

// The watcher also sees files outside account homes, where cleaning is always
// refused. Those must not use up the response budget real cleaning needs.
func TestHtaccessOutsideAccountsSpendsNoResponseBudget(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.path = filepath.Join(t.TempDir(), ".htaccess")
	h.inject(t)
	batch := h.watch(t)
	if len(batch) == 0 {
		t.Fatal("setup: watcher reported nothing")
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != injectedHtaccess {
		t.Errorf("content = %q, want it unchanged", got)
	}
	if got := h.charged(t); got != 0 {
		t.Errorf("charged actions = %d, want 0", got)
	}
}

func TestHtaccessRestoreThroughAnalyzer(t *testing.T) {
	for _, quarantine := range []bool{false, true} {
		h := newHtaccessCleanHost(t)
		h.d.cfg.AutoResponse.QuarantineFiles = quarantine
		for round := 1; round <= 3; round++ {
			h.inject(t)
			h.fm.analyzeFile(fileEvent{path: h.path, fd: openRawFd(t, h.path), pid: writerPID})
			var batch []alert.Finding
			for len(h.alerts) > 0 {
				batch = append(batch, <-h.alerts)
			}
			if round > 1 && len(restoredFindings(batch)) != 1 {
				t.Fatalf("round %d: missing restore report", round)
			}
			h.d.dispatchBatch(batch)
			if h.content(t) != siteHtaccess || h.charged(t) != round || len(h.backedUp(t)) != round {
				t.Fatalf("quarantine=%v round %d: expected one clean per write", quarantine, round)
			}
		}
	}
}

func TestHtaccessCooldownReopensOnlyAfterCleaning(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.d.cfg.AutoResponse.MaxFileActionsPerAccountPerHour = 1
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	if h.content(t) != siteHtaccess {
		t.Fatal("first write was not cleaned")
	}
	for i := 1; i <= 8; i++ {
		body := injectedHtaccess + strings.Repeat("# edit\n", i)
		if err := os.WriteFile(h.path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		batch := h.watch(t)
		if (len(batch) > 0) != (i == 1) {
			t.Fatalf("rewrite %d: got %d alerts, want alerts only on first reinjection", i, len(batch))
		}
		h.d.dispatchBatch(batch)
		if h.charged(t) != 1 || h.content(t) != body {
			t.Fatal("account limit did not hold")
		}
	}
}

func TestHtaccessDispatchPreservesSiteEdit(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	batch := h.watch(t)
	if len(batch) == 0 {
		t.Fatal("missing initial finding")
	}
	const edit = "Options +Indexes\nSecRuleEngine Off\n"
	if err := os.WriteFile(h.path, []byte(edit), 0o644); err != nil {
		t.Fatal(err)
	}
	h.d.dispatchBatch(batch)
	if h.content(t) != edit || h.charged(t) != 0 || len(h.backedUp(t)) != 0 {
		t.Fatal("stale finding acted on a different configuration")
	}
}

func TestMixedHtaccessSuppression(t *testing.T) {
	h := newHtaccessCleanHost(t)
	if err := h.d.store.SaveSuppressions([]state.SuppressionRule{{Check: "htaccess_errordocument_hijack"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.path, []byte(injectedHtaccess+"SecRuleEngine Off\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.d.dispatchBatch(h.watch(t))
	if h.content(t) != injectedHtaccess || h.charged(t) != 1 {
		t.Fatal("expected only the unsuppressed directive to be removed")
	}
}

func TestHtaccessReinjectionBesideScheduledReport(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	scan, _ := checks.AuditHtaccessFile(h.path)
	scan = append(scan, checks.AutoCleanHtaccess(h.d.cfg, scan)...)
	h.inject(t)
	h.d.dispatchBatch(append(scan, h.watch(t)...))
	if h.content(t) != siteHtaccess || h.charged(t) != 2 {
		t.Fatal("scheduled report masked a later reinjection in the same batch")
	}
}

func TestHtaccessRapidWritesCleanLatestObservedVersion(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	batch := h.watch(t)
	const latest = "# final site edit\n" + injectedHtaccess
	if err := os.WriteFile(h.path, []byte(latest), 0o644); err != nil {
		t.Fatal(err)
	}
	if more := h.watch(t); len(more) != 0 {
		t.Fatal("duplicate reports queued before cleanup")
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != "# final site edit\n"+siteHtaccess {
		t.Fatalf("latest observed content = %q", got)
	}
	if backups := h.backedUp(t); len(backups) != 1 || backups[0] != latest || h.charged(t) != 1 {
		t.Fatal("want one backup of the latest observed version and one charge")
	}
}

func TestHtaccessRapidWritesSurviveShutdown(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	batch := h.watch(t)
	const latest = "# save before stop\n" + injectedHtaccess
	if err := os.WriteFile(h.path, []byte(latest), 0o644); err != nil {
		t.Fatal(err)
	}
	if more := h.watch(t); len(more) != 0 {
		t.Fatal("duplicate reports queued before shutdown")
	}
	h.d.persistPendingFindingsOnShutdown(batch)
	h.d.setFileMonitor(nil)
	replay, err := h.d.store.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	h.d.dispatchBatch(replay)
	if got := h.content(t); got != "# save before stop\n"+siteHtaccess || h.charged(t) != 1 {
		t.Fatalf("replayed content = %q, want latest observation cleaned once", got)
	}
}

func TestHtaccessAlertQueueAdmission(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	fm := &FileMonitor{alertCh: ch}
	f := alert.Finding{Check: "htaccess_security_disabled", FilePath: ".htaccess", ContentSHA256: "first", Timestamp: time.Now()}
	ch <- alert.Finding{}
	fm.queueHtaccessFinding(f, 0, nil)
	<-ch
	if fm.droppedAlerts != 1 {
		t.Fatal("full channel did not count the drop")
	}
	fm.queueHtaccessFinding(f, 0, nil)
	if len(ch) != 1 {
		t.Fatal("a dropped alert started the cooldown")
	}
	first := <-ch
	var wg sync.WaitGroup
	for i := 1; i <= 16; i++ {
		wg.Go(func() {
			next := f
			next.Timestamp = f.Timestamp.Add(time.Duration(i) * time.Millisecond)
			next.ContentSHA256 = strings.Repeat("a", i)
			fm.queueHtaccessFinding(next, 0, nil)
		})
	}
	wg.Wait()
	latest := fm.coalesceHtaccess([]alert.Finding{first})
	if len(ch) != 0 || fm.droppedAlerts != 1 || latest[0].ContentSHA256 != strings.Repeat("a", 16) {
		t.Fatal("out-of-order completions must keep the latest write in one queue slot")
	}
	fm.htaccessAlerts.evict(f.Timestamp.Add(alertDedupTTL + time.Second))
	if len(fm.htaccessAlerts.byKey) != 0 {
		t.Fatal("expired alert remained in memory")
	}
}

func TestHtaccessRestoreAfterFullQueue(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	h.inject(t)
	for len(h.alerts) < cap(h.alerts) {
		h.alerts <- alert.Finding{}
	}
	analyze := func() {
		h.fm.analyzeFile(fileEvent{path: h.path, fd: openRawFd(t, h.path), pid: writerPID})
	}
	analyze()
	if h.fm.droppedAlerts != 1 {
		t.Fatalf("dropped %d reports, want one", h.fm.droppedAlerts)
	}
	for len(h.alerts) > 0 {
		<-h.alerts
	}
	analyze()
	analyze()
	if len(h.alerts) != 1 {
		t.Fatalf("got %d alerts after capacity returned, want one", len(h.alerts))
	}
	f := <-h.alerts
	if f.Check != checks.RemovedFileRestoredCheck || !strings.Contains(f.Details, "automatic .htaccess cleaning") {
		t.Errorf("restore alert must describe the cleaning policy: %s", f.Details)
	}
	h.d.dispatchBatch([]alert.Finding{f})
	if h.content(t) != siteHtaccess || h.charged(t) != 2 {
		t.Fatal("the dropped report prevented cleaning the next write")
	}
}

func TestHtaccessReplayNeedsContentEvidence(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	// A pending report from an older daemon has no content fingerprint.
	h.d.persistPendingFindingsOnShutdown([]alert.Finding{{
		Check: "htaccess_security_disabled", FilePath: h.path, Severity: alert.High,
	}})
	replay, err := h.d.store.TakePendingFindings()
	if err != nil || len(replay) != 1 {
		t.Fatalf("replayed %d reports, want one: %v", len(replay), err)
	}
	h.d.dispatchBatch(replay)
	if h.content(t) != injectedHtaccess || h.charged(t) != 0 {
		t.Fatal("a report without content evidence authorized an edit")
	}
}

func TestHtaccessLateAnalyzerCannotDisplaceNewerWrite(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	old := fileEvent{path: h.path, fd: openRawFd(t, h.path), pid: writerPID, at: time.Now()}
	const latest = "# new revision\n" + injectedHtaccess
	if err := os.WriteFile(h.path+".new", []byte(latest), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.path+".new", h.path); err != nil {
		t.Fatal(err)
	}
	h.fm.analyzeFile(fileEvent{path: h.path, fd: openRawFd(t, h.path), pid: writerPID, at: time.Now()})
	h.fm.analyzeFile(old)
	var batch []alert.Finding
	for len(h.alerts) > 0 {
		batch = append(batch, <-h.alerts)
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != "# new revision\n"+siteHtaccess || h.charged(t) != 1 {
		t.Fatalf("the older descriptor displaced the new write: %q", got)
	}
}

func TestHtaccessDisplacedReportDoesNotMuteLiveWrite(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	fd := openRawFd(t, h.path)
	if err := os.Rename(h.path, h.path+".old"); err != nil {
		t.Fatal(err)
	}
	h.inject(t)
	h.fm.checkHtaccess(fd, h.path, "old writer")
	var displaced []alert.Finding
	for len(h.alerts) > 0 {
		displaced = append(displaced, <-h.alerts)
	}
	if len(displaced) == 0 {
		t.Fatal("lost the displaced descriptor's report")
	}
	h.d.dispatchBatch(displaced)
	if h.content(t) != injectedHtaccess || h.charged(t) != 0 {
		t.Fatal("displaced descriptor authorized a cleanup")
	}
	h.d.dispatchBatch(h.watch(t))
	if h.content(t) != siteHtaccess || h.charged(t) != 1 {
		t.Fatal("displaced descriptor blocked the live file's cleanup")
	}
}

func TestHtaccessEditWhileQueuedDoesNotMuteItsOwnReport(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	first := h.watch(t)
	const edit = "# edited\n" + injectedHtaccess
	if err := os.WriteFile(h.path, []byte(edit), 0600); err != nil {
		t.Fatal(err)
	}
	// Dispatch starts before the analyzer has processed the second event.
	h.d.dispatchBatch(first)
	if h.content(t) != edit || h.charged(t) != 0 {
		t.Fatal("the first report authorized a later edit")
	}
	h.d.dispatchBatch(h.watch(t))
	if h.content(t) != "# edited\n"+siteHtaccess || h.charged(t) != 1 {
		t.Fatal("the edit's own report did not trigger cleanup")
	}
}
