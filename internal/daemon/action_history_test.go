package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func historyCounts(d *Daemon) map[string]int {
	history, _ := d.store.ReadHistory(50, 0)
	seen := map[string]int{}
	for _, f := range history {
		seen[f.Check]++
	}
	return seen
}

func TestAutomaticQuarantineIsInHistory(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		t.Run(path, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			_, restore := openTestBoltStore(t, cfg.StatePath)
			defer restore()
			cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
			cfg.AutoResponse.DryRun = new(false)
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			homes := filepath.Join(root, "home")
			t.Cleanup(checks.SetAccountHomeRootsForTest([]string{homes}))
			t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
			file := filepath.Join(homes, "alice", "public_html", "assets", "x.php")
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("<?php\nev"+"al(base64_decode($_POST['x']));\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			d := openRepeatDaemon(t, cfg)
			batch := []alert.Finding{{Severity: alert.Critical, Check: "webshell", Message: "Webshell found: " + file, FilePath: file, TenantID: "alice", Timestamp: time.Now()}}
			if path == "dispatch" {
				d.dispatchBatch(batch)
			} else {
				d.respondToInitialScan(cfg, batch)
			}
			if _, err := os.Lstat(file); !os.IsNotExist(err) {
				t.Fatalf("precondition: not quarantined: %v", err)
			}
			if hook.count("AUTO-QUARANTINE: "+file) != 1 {
				t.Fatal("precondition: no quarantine notice")
			}
			if seen := historyCounts(d); seen["webshell"] != 1 || seen["auto_response"] != 1 {
				t.Fatalf("history %v, want the detection and its quarantine once each", seen)
			}
			if d.computeLastAutomationAction() == nil {
				t.Fatal("status has no last automation action")
			}
		})
	}
}

func TestDatabaseActionIsInHistory(t *testing.T) {
	cfg, hook := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	d := openRepeatDaemon(t, cfg)
	previous := autoRespondDBMalware
	autoRespondDBMalware = func(*config.Config, []alert.Finding, func(alert.Finding) bool) []alert.Finding {
		return []alert.Finding{{Severity: alert.Critical, Check: "auto_response", Message: "AUTO-DB-CLEAN: option cleaned", Timestamp: time.Now()}}
	}
	t.Cleanup(func() { autoRespondDBMalware = previous })
	d.dispatchBatch([]alert.Finding{{Severity: alert.Critical, Check: "db_options_injection", Message: "injected option", Timestamp: time.Now()}})
	if hook.count("AUTO-DB-CLEAN") != 1 {
		t.Fatal("precondition: action not notified")
	}
	if seen := historyCounts(d); seen["auto_response"] != 1 {
		t.Fatalf("history %v, want the database action once", seen)
	}
	noise := make([]alert.Finding, 110)
	for i := range noise {
		noise[i] = alert.Finding{Check: "ftp_login", Timestamp: time.Now().Add(time.Duration(i+1) * time.Second)}
	}
	d.store.AppendHistory(noise)
	if last := d.computeLastAutomationAction(); last == nil || last.Message != "AUTO-DB-CLEAN: option cleaned" {
		t.Fatalf("latest action after unrelated findings = %+v, want database cleanup", last)
	}
}

// A fix applied at startup while its finding is a repeat.
func TestStartupPermissionFixIsReportedForARepeatFinding(t *testing.T) {
	cfg, _ := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	d := openRepeatDaemon(t, cfg)
	previous := autoNeutralizeShieldOverrides
	autoNeutralizeShieldOverrides = func(_ *config.Config, fs []alert.Finding) ([]alert.Finding, []string) {
		if len(fs) == 0 {
			return nil, nil
		}
		return []alert.Finding{{Severity: alert.Warning, Check: "auto_response", Message: "AUTO-FIX: applied", Timestamp: time.Now()}}, []string{fs[0].Key()}
	}
	t.Cleanup(func() { autoNeutralizeShieldOverrides = previous })
	f := alert.Finding{Severity: alert.High, Check: "shield_override", Message: "override", FilePath: "/home/alice/public_html/.user.ini", Timestamp: time.Now()}
	d.store.Update([]alert.Finding{f})
	d.store.MarkAlerted([]alert.Finding{f})
	alerted, fixed := d.respondToInitialScan(cfg, []alert.Finding{f})
	if len(fixed) != 1 {
		t.Fatal("precondition: fix not applied")
	}
	if len(alerted) != 1 || alerted[0].Check != "auto_response" {
		t.Fatalf("alerted %v, want only the applied fix", alerted)
	}
	if seen := historyCounts(d); seen["auto_response"] != 1 {
		t.Fatalf("history %v, want the applied fix once", seen)
	}
}

// Scans respond inside the runner and hand the action over as a finding.
func TestScanOwnedActionIsRecordedOnce(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		t.Run(path, func(t *testing.T) {
			cfg, _ := emailRepeatSetup(t)
			_, restore := openTestBoltStore(t, cfg.StatePath)
			defer restore()
			d := openRepeatDaemon(t, cfg)
			now := time.Now()
			batch := []alert.Finding{
				{Severity: alert.Critical, Check: "webshell", Message: "Webshell found: /home/a/x.php", FilePath: "/home/a/x.php", Timestamp: now, AutoFileResponseEvaluated: true},
				{Severity: alert.Critical, Check: "auto_response", Message: "AUTO-QUARANTINE: /home/a/x.php", Timestamp: now},
			}
			if path == "dispatch" {
				d.dispatchBatch(batch)
			} else {
				d.respondToInitialScan(cfg, batch)
			}
			if seen := historyCounts(d); seen["auto_response"] != 1 {
				t.Fatalf("history %v, want the action once", seen)
			}
		})
	}
}

// A correlation the dispatcher derives is recorded with its sources; one the
// scan derived arrives as a finding and is not recorded again.
func TestDerivedCorrelationIsInHistoryOnce(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		t.Run(path, func(t *testing.T) {
			cfg, _ := emailRepeatSetup(t)
			_, restore := openTestBoltStore(t, cfg.StatePath)
			defer restore()
			d := openRepeatDaemon(t, cfg)
			now := time.Now()
			var batch []alert.Finding
			for _, account := range []string{"alice", "bob", "carol"} {
				file := "/home/" + account + "/public_html/x.php"
				batch = append(batch, alert.Finding{Severity: alert.Critical, Check: "webshell", Message: "Webshell found: " + file, FilePath: file, TenantID: account, Timestamp: now, AutoFileResponseEvaluated: true})
			}
			respond := func(batch []alert.Finding) {
				if path == "dispatch" {
					d.dispatchBatch(batch)
				} else {
					d.respondToInitialScan(cfg, batch)
				}
			}
			derived := expandWithCorrelation(append([]alert.Finding(nil), batch...), now)[len(batch):]
			if len(derived) == 0 {
				t.Fatal("precondition: nothing correlated")
			}
			respond(batch)
			seen := historyCounts(d)
			for _, f := range derived {
				if seen[f.Check] != 1 {
					t.Fatalf("history %v, want %s once", seen, f.Check)
				}
			}
			for i := range batch {
				batch[i].Message += " again"
			}
			respond(append(batch, expandWithCorrelation(append([]alert.Finding(nil), batch...), now)[len(batch):]...))
			if seen := historyCounts(d); seen[derived[0].Check] != 2 {
				t.Fatalf("history %v, want the scan's %s added once", seen, derived[0].Check)
			}
		})
	}
}

// A muted action stays out of history, like a muted finding.
func TestSuppressedActionIsNotInHistory(t *testing.T) {
	cfg, _ := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	d := openRepeatDaemon(t, cfg)
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: "auto_response"}}); err != nil {
		t.Fatal(err)
	}
	previous := autoRespondDBMalware
	autoRespondDBMalware = func(*config.Config, []alert.Finding, func(alert.Finding) bool) []alert.Finding {
		return []alert.Finding{{Severity: alert.Critical, Check: "auto_response", Message: "AUTO-DB-CLEAN: option cleaned", Timestamp: time.Now()}}
	}
	t.Cleanup(func() { autoRespondDBMalware = previous })
	d.dispatchBatch([]alert.Finding{{Severity: alert.Critical, Check: "db_options_injection", Message: "injected option", Timestamp: time.Now()}})
	if seen := historyCounts(d); seen["auto_response"] != 0 || seen["db_options_injection"] != 1 {
		t.Fatalf("history %v, want only the detection", seen)
	}
}
