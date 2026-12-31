package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// A detached shell that keeps coming back queues a scan of its account, which
// quarantines only when auto-response would.
func TestRequestAccountScanFollowsQuarantine(t *testing.T) {
	for _, tc := range []struct {
		quarantineFiles bool
		mode            string
		want            bool
	}{{false, "", false}, {true, "", true}, {true, config.ModeObserve, false}} {
		t.Run(fmt.Sprintf("quarantine_files=%v mode=%q", tc.quarantineFiles, tc.mode), func(t *testing.T) {
			st, _ := openTestScanJobStores(t)
			m, err := NewScanJobManager(st, &config.Config{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(m.Stop)
			m.runAccountScan = func(context.Context, *config.Config, *state.Store, string, checks.AccountScanOptions) []alert.Finding {
				return nil
			}
			cfg := &config.Config{}
			cfg.AutoResponse.Enabled = true
			cfg.AutoResponse.QuarantineFiles = tc.quarantineFiles
			cfg.AutoResponse.DryRun = new(false)
			cfg.Mode = tc.mode
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			config.SetActive(cfg)
			d := &Daemon{cfg: cfg, scanJobs: m}
			id, err := d.requestAccountScan("alice")
			if err != nil {
				t.Fatal(err)
			}
			rec, ok := m.Progress(id)
			if !ok || rec.Scope != "account" || rec.Target != "alice" || rec.Options["quarantine"] != tc.want {
				t.Fatalf("job = %+v, want an account scan of alice with quarantine %v", rec, tc.want)
			}
		})
	}
}

// Automatic scans must not inherit manual remediation authority, including
// when the operator changes policy while a scan is running.
func TestRespawnScanUsesAutomaticQuarantine(t *testing.T) {
	for _, mode := range []string{"missing safety state", "observe after enqueue", "disabled after enqueue", "quarantine disabled after enqueue", "enabled after enqueue", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			st, _ := openTestScanJobStores(t)
			cfg := &config.Config{}
			cfg.AutoResponse.Enabled = true
			cfg.AutoResponse.QuarantineFiles = mode != "enabled after enqueue"
			cfg.AutoResponse.DryRun = new(false)
			// Each case needs a distinct unavailable state root: refusal
			// notices are deduplicated by state root across the process.
			cfg.StatePath = filepath.Join(t.TempDir(), "unavailable")
			prev := config.Active()
			defer config.SetActive(prev)
			config.SetActive(cfg)
			m, err := NewScanJobManager(st, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			path := filepath.Join(t.TempDir(), "evidence.php")
			if writeErr := os.WriteFile(path, []byte("test evidence"), 0600); writeErr != nil {
				t.Fatal(writeErr)
			}
			release := make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			m.runAccountScan = func(context.Context, *config.Config, *state.Store, string, checks.AccountScanOptions) []alert.Finding {
				<-release
				return []alert.Finding{{Check: "webshell", Severity: alert.Critical, FilePath: path}}
			}
			var manual atomic.Int32
			m.quarantineFile = func(checks.SiteTarget, alert.Finding) (checks.RemediationResult, bool) {
				manual.Add(1)
				return checks.RemediationResult{Success: true}, true
			}
			d := &Daemon{cfg: cfg, scanJobs: m}
			id, err := d.requestAccountScan("alice")
			if err != nil {
				t.Fatal(err)
			}
			next := *cfg
			want := "done"
			switch mode {
			case "observe after enqueue":
				next.Mode = config.ModeObserve
			case "disabled after enqueue":
				next.AutoResponse.Enabled = false
			case "quarantine disabled after enqueue":
				next.AutoResponse.QuarantineFiles = false
			case "enabled after enqueue":
				next.AutoResponse.QuarantineFiles = true
				next.AutoResponse.DryRun = new(false)
			case "canceled":
				if err := m.Cancel(id); err != nil {
					t.Fatal(err)
				}
				want = "canceled"
			}
			config.SetActive(&next)
			once.Do(func() { close(release) })
			waitForState(t, m, id, want, 5*time.Second)
			if manual.Load() != 0 {
				t.Fatal("automatic scan used manual quarantine")
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("protected evidence changed: %v", err)
			}
			if mode == "missing safety state" || mode == "enabled after enqueue" {
				findings, _, err := m.ListFindings(id, 0, 0)
				if err != nil || len(findings) != 1 || !strings.Contains(findings[0].RemediationDetail, "safety state") {
					t.Fatalf("missing automatic safety refusal: %+v, %v", findings, err)
				}
			}
		})
	}
}

func TestRespawnScanWithoutConfigurationLeavesFileForReview(t *testing.T) {
	st, _ := openTestScanJobStores(t)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(nil)
	m := &ScanJobManager{st: st}
	f := alert.Finding{Check: "webshell", Severity: alert.Critical, FilePath: filepath.Join(t.TempDir(), "sample.php")}
	if got := m.annotateQuarantine(scanJobRequest{automatic: true}, f); got.RemediationStatus != "left_for_review" || got.RemediationDetail != "" {
		t.Errorf("unexpected response without configuration: %+v", got)
	}
}

// Account scans keep their own reports. A blocked automatic response
// still owes the operator the same hourly notice as a scheduled scan.
func TestRespawnScanReportsUnreadableRules(t *testing.T) {
	st, _ := openTestScanJobStores(t)
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	cfg.AutoResponse.DryRun = new(false)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	d := &Daemon{cfg: cfg, store: st, alertCh: make(chan alert.Finding, 4), stopCh: make(chan struct{})}
	if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := d.startScanJobManager()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		m.Stop()
		d.wg.Wait()
	}()
	d.scanJobs = m
	m.runAccountScan = func(_ context.Context, _ *config.Config, _ *state.Store, target string, _ checks.AccountScanOptions) []alert.Finding {
		check := "webshell"
		if target == "yara" {
			check = "yara_match_scheduled"
		}
		return []alert.Finding{{Check: check, Severity: alert.Critical, FilePath: filepath.Join(cfg.StatePath, target)}}
	}
	for _, target := range []string{"manual", "yara", "first", "repeat"} {
		var id string
		if target == "manual" {
			id, err = m.Enqueue("account", target, checks.AccountScanOptions{}, false)
		} else {
			id, err = d.requestAccountScan(target)
		}
		if err != nil {
			t.Fatal(err)
		}
		waitForState(t, m, id, "done", 5*time.Second)
		got := drainAlertCh(d)
		if target == "first" {
			if len(got) != 1 || got[0].Check != "auto_response_paused" || got[0].DedupKey != "suppressions" {
				t.Fatalf("first automatic quarantine: notices = %+v", got)
			}
		} else if len(got) != 0 {
			t.Errorf("%s unexpectedly alerted: %+v", target, got)
		}
	}
}

func TestRespawnScanHonorsSuppressions(t *testing.T) {
	for _, tc := range []struct {
		name, detail string
		manual, move bool
	}{
		{name: "path", detail: "suppressed"},
		{name: "whole check", detail: "suppressed"},
		{name: "unreadable", detail: "cannot read suppression"},
		{name: "different path", move: true},
		{name: "different state after reload", move: true},
		{name: "operator", manual: true, move: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := openTestScanJobStores(t)
			cfg := &config.Config{StatePath: st.Directory()}
			cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
			cfg.AutoResponse.DryRun = new(false)
			if tc.name == "different state after reload" {
				// Rules from the next start must not override the open store
				// when the responder checks again before the move.
				cfg.StatePath = t.TempDir()
				if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			config.SetActive(cfg)
			root, rootErr := filepath.EvalSymlinks(t.TempDir())
			if rootErr != nil {
				t.Fatal(rootErr)
			}
			t.Cleanup(checks.SetQuarantineFixRootsForTest([]string{root}))
			t.Cleanup(checks.SetQuarantineDirForTest(t.TempDir()))
			path := filepath.Join(root, "candidate.php")
			const content = "test evidence"
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			rule := state.SuppressionRule{Check: "webshell", PathPattern: path}
			switch tc.name {
			case "whole check":
				rule.PathPattern = ""
			case "different path", "different state after reload":
				rule.PathPattern = path + ".other"
			}
			if tc.name == "unreadable" {
				if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := st.SaveSuppressions([]state.SuppressionRule{rule}); err != nil {
				t.Fatal(err)
			}

			m, err := NewScanJobManager(st, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			m.runAccountScan = func(context.Context, *config.Config, *state.Store, string, checks.AccountScanOptions) []alert.Finding {
				return []alert.Finding{{Check: "webshell", Severity: alert.Critical, FilePath: path}}
			}
			var id string
			if tc.manual {
				id, err = m.Enqueue("account", "alice", checks.AccountScanOptions{}, true)
			} else {
				d := &Daemon{cfg: cfg, scanJobs: m}
				id, err = d.requestAccountScan("alice")
			}
			if err != nil {
				t.Fatal(err)
			}
			waitForState(t, m, id, "done", 10*time.Second)
			findings, _, err := m.ListFindings(id, 0, 0)
			if err != nil || len(findings) != 1 || findings[0].FilePath != path || findings[0].Check != "webshell" {
				t.Fatalf("scan lost the finding: %+v, %v", findings, err)
			}
			f := findings[0]
			data, err := os.ReadFile(path)
			if tc.move {
				if f.RemediationStatus != "quarantined" || !os.IsNotExist(err) {
					t.Fatalf("expected a move, got %q (%s), file error %v", f.RemediationStatus, f.RemediationDetail, err)
				}
				return
			}
			if err != nil || string(data) != content || f.RemediationStatus != "left_for_review" || !strings.Contains(f.RemediationDetail, tc.detail) {
				t.Fatalf("expected unchanged file and review reason, got %q (%s), file error %v", f.RemediationStatus, f.RemediationDetail, err)
			}
			if _, err := os.Stat(filepath.Join(cfg.StatePath, "file-response.json")); !os.IsNotExist(err) {
				t.Fatalf("suppressed scan reached the response budget: %v", err)
			}
		})
	}
}
