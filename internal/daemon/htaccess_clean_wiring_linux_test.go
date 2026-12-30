//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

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
	h.d.cfg.AutoResponse.DryRun = new(false)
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
	return h.drain()
}

func (h *htaccessCleanHost) analyze(t *testing.T) []alert.Finding {
	t.Helper()
	h.fm.analyzeFile(fileEvent{path: h.path, fd: openRawFd(t, h.path), pid: writerPID})
	return h.drain()
}

func (h *htaccessCleanHost) drain() []alert.Finding {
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
	h.d.cfg.AutoResponse.DryRun = new(false)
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

// Identical bytes take the restored-file route, which must clean them with
// file quarantine off too.
func TestHtaccessRestoreThroughAnalyzer(t *testing.T) {
	for _, quarantine := range []bool{false, true} {
		h := newHtaccessCleanHost(t)
		h.d.cfg.AutoResponse.QuarantineFiles = quarantine
		h.d.cfg.AutoResponse.DryRun = new(false)
		for round := 1; round <= 3; round++ {
			h.inject(t)
			batch := h.analyze(t)
			if round > 1 {
				restored := restoredFindings(batch)
				if len(restored) != 1 || !strings.Contains(restored[0].Details, "automatic .htaccess cleaning") {
					t.Fatalf("round %d: restore reports = %+v, want one naming .htaccess cleaning", round, restored)
				}
			}
			h.d.dispatchBatch(batch)
			if h.content(t) != siteHtaccess || h.charged(t) != round || len(h.backedUp(t)) != round {
				t.Fatalf("quarantine=%v round %d: expected one clean per write", quarantine, round)
			}
		}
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

// Analyzers can finish out of order after an atomic save.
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

// Malware can vary its payload between the report and the response. The
// response goes by what the file holds now and keeps the site's own lines.
func TestHtaccessChangedAfterReportIsStillCleaned(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	batch := h.watch(t)
	const own = "# written by the site\n"
	if err := os.WriteFile(h.path, []byte(own+injectedHtaccess), 0o644); err != nil {
		t.Fatal(err)
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != own+siteHtaccess {
		t.Fatalf("content = %q, want only the injected line gone", got)
	}
}

func TestRestoredHtaccessHonorsPathSuppression(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.d.cfg.AutoResponse.QuarantineFiles = true
	h.d.cfg.AutoResponse.DryRun = new(false)
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	if h.content(t) != siteHtaccess {
		t.Fatal("expected first write to be cleaned")
	}
	rule := state.SuppressionRule{
		Check:       "htaccess_errordocument_hijack",
		PathPattern: filepath.Join(filepath.Dir(filepath.Dir(h.path)), "*", ".htaccess"),
	}
	if err := h.d.store.SaveSuppressions([]state.SuppressionRule{rule}); err != nil {
		t.Fatal(err)
	}
	h.inject(t)
	batch := h.analyze(t)
	if len(restoredFindings(batch)) != 1 {
		t.Fatal("expected a restored-file report")
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != injectedHtaccess || h.charged(t) != 1 || len(h.backedUp(t)) != 1 {
		t.Fatalf("quarantine retried a suppressed cleanup: content %q, attempts %d", got, h.charged(t))
	}
}

// The account can swap the reported file for one that blocks or redirects a
// privileged open. The dispatcher must skip it and go on delivering alerts.
func TestHtaccessSwappedForSpecialFileDoesNotStallDispatch(t *testing.T) {
	for name, swap := range map[string]func(t *testing.T, path string){
		"fifo": func(t *testing.T, path string) {
			if err := unix.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"linked parent": func(t *testing.T, path string) {
			dir := filepath.Dir(path)
			other := filepath.Join(t.TempDir(), "other")
			if err := os.Rename(dir, other); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, ".htaccess"), []byte(injectedHtaccess), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, dir); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHtaccessCleanHost(t)
			h.inject(t)
			batch := h.watch(t)
			if err := os.Remove(h.path); err != nil {
				t.Fatal(err)
			}
			swap(t, h.path)
			done := make(chan struct{})
			go func() { h.d.dispatchBatch(batch); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				// Release the blocked reader so the test can clean up.
				if fd, err := unix.Open(h.path, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
					_ = unix.Close(fd)
				}
				<-done
				t.Fatal("dispatch blocked on the swapped file")
			}
			if got := h.charged(t); got != 0 {
				t.Errorf("charged actions = %d, want 0", got)
			}
		})
	}
}

// Malware watching the file restores it before CSM has recorded the cleaning,
// so nothing but the file version tells the restore from the first report.
func TestHtaccessRestoredBeforeCleaningIsRecorded(t *testing.T) {
	h := newHtaccessCleanHost(t)
	orig := removedFileAt
	removedFileAt = func(string) (checks.RemovedFile, bool) { return checks.RemovedFile{}, false }
	t.Cleanup(func() { removedFileAt = orig })
	for round := 1; round <= 2; round++ {
		h.inject(t)
		batch := h.analyze(t)
		h.d.dispatchBatch(batch)
		if got := h.content(t); got != siteHtaccess {
			t.Fatalf("round %d: content = %q, want the injected line removed", round, got)
		}
	}
}

func TestRestoredHtaccessAfterStaleFindingKeepsSuppression(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.d.cfg.AutoResponse.QuarantineFiles = true
	h.d.cfg.AutoResponse.DryRun = new(false)
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	if h.content(t) != siteHtaccess {
		t.Fatal("expected first write to be cleaned")
	}
	rule := state.SuppressionRule{
		Check:       "htaccess_errordocument_hijack",
		PathPattern: filepath.Join(filepath.Dir(h.path), "*"),
	}
	if err := h.d.store.SaveSuppressions([]state.SuppressionRule{rule}); err != nil {
		t.Fatal(err)
	}
	// A different directive was reported before the original bytes came back.
	if err := os.WriteFile(h.path, []byte("SecRuleEngine Off\n"), 0600); err != nil {
		t.Fatal(err)
	}
	batch := h.watch(t)
	if len(batch) == 0 {
		t.Fatal("missing earlier report")
	}
	h.inject(t)
	batch = append(batch, h.analyze(t)...)
	if len(restoredFindings(batch)) != 1 {
		t.Fatal("missing restore report")
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != injectedHtaccess || h.charged(t) != 1 || len(h.backedUp(t)) != 1 {
		t.Fatalf("suppressed restore was cleaned: content %q, attempts %d", got, h.charged(t))
	}
}

func TestHtaccessCaseVariantSpendsNoBudget(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.path = filepath.Join(filepath.Dir(h.path), ".HTACCESS")
	h.inject(t)
	batch := h.analyze(t)
	if len(batch) == 0 {
		t.Fatal("watcher did not report the case variant")
	}
	h.d.dispatchBatch(batch)
	if got := h.charged(t); got != 0 || h.content(t) != injectedHtaccess {
		t.Fatalf("ineligible name spent %d attempts", got)
	}
}

// A file full of repeated matches must not outlive its own watcher cooldown.
func TestHtaccessRepeatedMatchesReportOncePerVersion(t *testing.T) {
	h := newHtaccessCleanHost(t)
	const line = "SecEngine Off\n"
	content := strings.Repeat(line, htaccessRealtimeMaxBytes/len(line))
	if err := os.WriteFile(h.path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	reported := 0
	for _, f := range h.watch(t) {
		if f.Check == "htaccess_security_disabled" {
			reported++
		}
	}
	if reported != 1 {
		t.Fatalf("one write produced %d reports of the same check", reported)
	}
}

func TestHtaccessRestoreCooldownFollowsFileVersion(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	h.d.cfg.AutoResponse.CleanHtaccess = false
	h.inject(t)
	batch := h.analyze(t)
	if len(restoredFindings(batch)) != 1 || len(h.analyze(t)) != 0 {
		t.Fatal("expected one report for the first restored version")
	}
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != injectedHtaccess {
		t.Fatal("disabled cleaner edited the file")
	}
	h.d.cfg.AutoResponse.CleanHtaccess = true
	h.d.cfg.AutoResponse.DryRun = new(false)
	if err := os.Rename(h.path, h.path+".old"); err != nil {
		t.Fatal(err)
	}
	h.inject(t)
	h.d.dispatchBatch(h.analyze(t))
	if got := h.content(t); got != siteHtaccess || h.charged(t) != 2 {
		t.Fatalf("restore cooldown hid a new write: content %q, attempts %d", got, h.charged(t))
	}
}

// A second cleanup can still be in progress when a writer puts back the
// bytes from the first. Its restore key is about to become obsolete.
func TestHtaccessReinjectionDuringLaterCleaning(t *testing.T) {
	h := newHtaccessCleanHost(t)
	h.inject(t)
	h.d.dispatchBatch(h.watch(t))
	if _, ok := checks.RemovedFileAt(h.path); !ok {
		t.Fatal("first cleanup not recorded")
	}
	h.inject(t)
	scan, _ := checks.AuditHtaccessFile(h.path)
	var batch []alert.Finding
	audits := 0
	checks.AutoCleanHtaccessWithPolicy(h.d.cfg, scan, func(f alert.Finding) bool {
		if f.Check == "htaccess_handler_abuse" {
			audits++
			if audits == 2 {
				// The watcher sees a new inode while the cleaner still owns the old one.
				if err := os.Rename(h.path, h.path+".old"); err != nil {
					t.Fatal(err)
				}
				h.inject(t)
				batch = h.analyze(t)
			}
		}
		return true
	})
	if len(restoredFindings(batch)) != 1 {
		t.Fatal("missing report of the process that wrote the file back")
	}
	// Advance the removal record before delivery.
	if result := (checks.SiteTarget{}).CleanHtaccessFile(h.path); !result.Success {
		t.Fatal(result.Error)
	}
	h.inject(t)
	h.d.dispatchBatch(batch)
	if got := h.content(t); got != siteHtaccess {
		t.Fatalf("older removal masked the new injection: %q", got)
	}
}
