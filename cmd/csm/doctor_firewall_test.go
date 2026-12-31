package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/health"
)

func TestDoctorReportsUnmanagedConfiguredFirewall(t *testing.T) {
	for _, managed := range []bool{false, true} {
		payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
			StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true},
			Automation: health.AutomationStatus{FirewallEnabled: true, FirewallManaged: managed, FirewallStartupError: "fixture apply failure"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
		found := 0
		for _, check := range report.Checks {
			if check.Name != "firewall managed" {
				continue
			}
			found++
			if managed {
				if check.Status != "ok" {
					t.Fatalf("recovered firewall reported %q", check.Status)
				}
			} else if check.Status != "fail" || !strings.Contains(check.Fix, "restart") || !strings.Contains(check.Message, "fixture apply failure") || report.OverallStatus != "fail" {
				t.Fatalf("firewall failure lacks diagnosis and recovery action: %+v", check)
			}
		}
		if found != 1 {
			t.Fatalf("doctor reported %d firewall checks; want one", found)
		}
	}
}

// A state file kept aside at startup is a failure the operator must act
// on: the firewall runs without the entries it held.
func TestDoctorReportsFirewallStateSetAside(t *testing.T) {
	const kept = "/var/lib/csm/firewall/state.json.unreadable-20260301T120000Z"
	for _, aside := range []string{"", kept} {
		payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
			StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true},
			Automation: health.AutomationStatus{FirewallEnabled: true, FirewallManaged: true, FirewallStateSetAside: aside},
		}})
		if err != nil {
			t.Fatal(err)
		}
		report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
		var rows []DoctorCheck
		for _, check := range report.Checks {
			if check.Name == "firewall state" {
				rows = append(rows, check)
			}
		}
		if aside == "" {
			if len(rows) != 0 {
				t.Fatalf("readable state reported %+v", rows)
			}
			continue
		}
		if len(rows) != 1 || rows[0].Status != "fail" || !strings.Contains(rows[0].Message, kept) || rows[0].Fix == "" || report.OverallStatus != "fail" {
			t.Fatalf("kept state file not reported as a failure: %+v (overall %s)", rows, report.OverallStatus)
		}
	}
}

func TestDoctorAndStatusReportFirewallJournal(t *testing.T) {
	const kept = "/var/lib/csm/firewall/firewall.db.unreadable"
	for _, tc := range []struct {
		name        string
		managed     bool
		fault, path string
	}{
		{"healthy", true, "", ""},
		{"cannot write", true, "write failed", ""},
		{"replaced", true, "", kept},
		{"startup failed", false, "open failed", kept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			automation := health.AutomationStatus{
				FirewallEnabled: true, FirewallManaged: tc.managed,
				FirewallJournalError: tc.fault, FirewallJournalSetAside: tc.path,
			}
			payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
				StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true}, Automation: automation,
			}})
			if err != nil {
				t.Fatal(err)
			}
			report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
			fault, failed := findDoctorCheck(report, "firewall action journal")
			if failed != (tc.fault != "") || failed && (fault.Status != "fail" || !strings.Contains(fault.Message, tc.fault) ||
				strings.Contains(fault.Fix, "every ten minutes") != tc.managed) {
				t.Errorf("journal diagnosis: %+v", fault)
			}
			history, damaged := findDoctorCheck(report, "firewall action history")
			if damaged != (tc.path != "") || damaged && (history.Status != "warn" || !strings.Contains(history.Message, tc.path)) {
				t.Errorf("journal history: %+v", history)
			}
			status := captureStdout(t, func() { printAutomationStatusHuman(automation) })
			if strings.Contains(status, "firewall journal") != (failed || damaged) ||
				!strings.Contains(status, tc.fault) || strings.Contains(status, kept) != damaged {
				t.Errorf("status: %s", status)
			}
		})
	}
}

// Without a readable ledger when the firewall started, the automatic rows
// it restored carry no proof: a warning until a restart reads it.
func TestDoctorWarnsFirewallLedgerUnreadable(t *testing.T) {
	for _, ledgerErr := range []string{"", "fixture ledger damage"} {
		payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
			StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true},
			Automation: health.AutomationStatus{FirewallEnabled: true, FirewallManaged: true, FirewallLedgerError: ledgerErr},
		}})
		if err != nil {
			t.Fatal(err)
		}
		report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
		var rows []DoctorCheck
		for _, check := range report.Checks {
			if check.Name == "firewall automatic blocks" {
				rows = append(rows, check)
			}
		}
		if ledgerErr == "" {
			if len(rows) != 0 {
				t.Fatalf("readable ledger reported %+v", rows)
			}
			continue
		}
		if len(rows) != 1 || rows[0].Status != "warn" || !strings.Contains(rows[0].Message, ledgerErr) || rows[0].Fix == "" {
			t.Fatalf("unreadable ledger not reported as a warning: %+v", rows)
		}
	}
}

// Doctor shows a pending CLI confirmation window. One
// whose rollback is scheduled warns with its deadline; one that cannot
// settle by itself fails and names why, and confirmation is the fix.
func TestDoctorReportsAPendingFirewallConfirmation(t *testing.T) {
	deadline := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		window  *health.FirewallConfirmation
		status  string
		message string
		enabled bool
	}{
		{"none", nil, "", "", true},
		{"scheduled", &health.FirewallConfirmation{Deadline: deadline}, "warn", "2026-10-20T12:00:00Z", true},
		{"stuck", &health.FirewallConfirmation{Deadline: deadline, Error: "fixture reason"}, "fail", "fixture reason", true},
		{"disabled with pending window", &health.FirewallConfirmation{Deadline: deadline, Error: "fixture reason"}, "fail", "fixture reason", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
				StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true},
				Automation: health.AutomationStatus{FirewallEnabled: tc.enabled, FirewallManaged: tc.enabled, FirewallConfirmation: tc.window},
			}})
			if err != nil {
				t.Fatal(err)
			}
			report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
			var rows []DoctorCheck
			for _, check := range report.Checks {
				if check.Name == "firewall confirmation" {
					rows = append(rows, check)
				}
			}
			if tc.window == nil {
				if len(rows) != 0 {
					t.Fatalf("no window reported %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Status != tc.status || !strings.Contains(rows[0].Message, tc.message) || !strings.Contains(rows[0].Fix, "csm firewall confirm") {
				t.Fatalf("rows = %+v", rows)
			}
		})
	}
}

// `csm status` prints a pending CLI confirmation window apart from the
// Web UI rollback timer.
func TestStatusPrintsAPendingFirewallConfirmation(t *testing.T) {
	deadline := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		window *health.FirewallConfirmation
		want   string
	}{
		{nil, "firewall confirm: none\n"},
		{&health.FirewallConfirmation{Deadline: deadline}, "firewall confirm: pending (rolls back at 2026-10-20T12:00:00Z)\n"},
		{&health.FirewallConfirmation{Deadline: deadline, Error: "fixture reason"}, "firewall confirm: pending (fixture reason)\n"},
	} {
		out := captureStdout(t, func() { printAutomationStatusHuman(health.AutomationStatus{FirewallConfirmation: tc.window}) })
		if !strings.Contains(out, tc.want) {
			t.Errorf("status output = %q, want %q", out, tc.want)
		}
	}
}

// Rules a disabled firewall left behind still filter traffic. Doctor names
// the command that removes them, and never reads an unknown state as clean.
func TestDoctorReportsRulesLeftByADisabledFirewall(t *testing.T) {
	for name, tc := range map[string]struct {
		automation health.AutomationStatus
		message    string
	}{
		"clean":   {},
		"left":    {health.AutomationStatus{FirewallRulesLeft: true}, "still enforcing"},
		"unknown": {health.AutomationStatus{FirewallRulesLeftError: "fixture list failure"}, "cannot tell whether old rules are still enforcing: fixture list failure"},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
				StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true}, Automation: tc.automation,
			}})
			if err != nil {
				t.Fatal(err)
			}
			report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
			var rows []DoctorCheck
			for _, check := range report.Checks {
				if check.Name == "firewall rules left" {
					rows = append(rows, check)
				}
			}
			if tc.message == "" {
				if len(rows) != 0 {
					t.Fatalf("clean host reported %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Status != "warn" || !strings.Contains(rows[0].Message, tc.message) || !strings.Contains(rows[0].Fix, "`nft delete table inet csm`") {
				t.Fatalf("rows = %+v", rows)
			}
		})
	}
}

func TestFirewallStatusNamesRulesLeft(t *testing.T) {
	const remove = "Remove them: nft delete table inet csm\n"
	for name, tc := range map[string]struct {
		status control.FirewallStatusResult
		want   []string
	}{
		"active":   {control.FirewallStatusResult{Enabled: true}, []string{"Status:      ACTIVE\n"}},
		"disabled": {control.FirewallStatusResult{}, []string{"Status:      DISABLED\n"}},
		"left":     {control.FirewallStatusResult{RulesLeft: true}, []string{"DISABLED, but rules and blocks from an earlier run are still enforcing\n", remove}},
		"unknown":  {control.FirewallStatusResult{RulesLeftError: "fixture"}, []string{"DISABLED, but CSM cannot tell whether old rules are still enforcing: fixture\n", "nft list table inet csm\n", remove}},
	} {
		got := fwStatusHead(tc.status)
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", name, got, want)
			}
		}
		if len(tc.want) == 1 && got != tc.want[0] {
			t.Errorf("%s: %q, want only %q", name, got, tc.want[0])
		}
	}
}

// After a rollback the rejected settings stay in the config file and come
// back at the next start. Status and doctor say so while they differ.
func TestDoctorAndStatusReportRolledBackSettingsOnDisk(t *testing.T) {
	for _, differs := range []bool{false, true} {
		automation := health.AutomationStatus{FirewallEnabled: true, FirewallManaged: true, FirewallConfigDiffers: differs}
		payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
			StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true}, Automation: automation,
		}})
		if err != nil {
			t.Fatal(err)
		}
		report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
		var rows []DoctorCheck
		for _, check := range report.Checks {
			if check.Name == "firewall settings" {
				rows = append(rows, check)
			}
		}
		status := captureStdout(t, func() { printAutomationStatusHuman(automation) })
		if !differs {
			if len(rows) != 0 || strings.Contains(status, "firewall settings") {
				t.Fatalf("matching settings reported: %+v\n%s", rows, status)
			}
			continue
		}
		if len(rows) != 1 || rows[0].Status != "warn" || !strings.Contains(rows[0].Message, "next") || !strings.Contains(rows[0].Fix, "apply-confirmed") {
			t.Fatalf("doctor does not report the settings on disk: %+v", rows)
		}
		// A refused edit also sets this flag. Neither a rollback nor a
		// successful load on the next start is guaranteed.
		for _, message := range []string{status, rows[0].Message} {
			if !strings.Contains(message, "may apply") || !strings.Contains(message, "next") {
				t.Errorf("missing warning about a possible change on restart: %s", message)
			}
		}
		if !strings.Contains(status, "firewall settings: the file differs from the running settings") {
			t.Fatalf("status does not report the settings on disk:\n%s", status)
		}
	}
}

// Copy failures can affect the lists or just the clock, even with management off.
func TestDoctorAndStatusReportFirewallCopy(t *testing.T) {
	for _, fault := range []string{"", "writing state.json: no space left on device", "writing lease.json: read-only file system"} {
		for _, enabled := range []bool{true, false} {
			automation := health.AutomationStatus{FirewallEnabled: enabled, FirewallManaged: enabled, FirewallCopyError: fault}
			payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
				StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true}, Automation: automation,
			}})
			if err != nil {
				t.Fatal(err)
			}
			report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
			check, found := findDoctorCheck(report, "firewall copy for older versions")
			if found != (fault != "") || found && (check.Status != "warn" || !strings.Contains(check.Message, fault) || !strings.Contains(check.Fix, "prepare-downgrade")) {
				t.Errorf("enabled %t, fault %q: %+v", enabled, fault, check)
			}
			if found && (!strings.Contains(check.Message, "clock") || !enabled && strings.Contains(check.Message, "firewall works")) {
				t.Errorf("copy warning misstates the risk when enabled=%t: %q", enabled, check.Message)
			}
			status := captureStdout(t, func() { printAutomationStatusHuman(automation) })
			if strings.Contains(status, "firewall copy:") != (fault != "") || !strings.Contains(status, fault) {
				t.Errorf("status: %s", status)
			}
		}
	}
}
