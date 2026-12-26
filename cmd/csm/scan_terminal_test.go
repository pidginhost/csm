package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/store"
)

// File names come from tenants, so a printed finding must not carry terminal
// controls or a line that reads as CSM's own verdict.
func TestScanOutputEscapesTenantText(t *testing.T) {
	const forged = "No findings. Account is clean."
	name := "/home/a/\x1b[2J\u202e\u009b2J\r\n" + forged + "\n"
	finding := alert.Finding{
		Severity: alert.High, Check: "webshell", Message: "Suspicious file: " + name + "caf\u00e9.php",
		Details: "first line\nsecond " + name, Context: name, ProcessInfo: name, TenantID: name,
		RemediationStatus: "failed", RemediationDetail: name,
	}
	raw, err := json.Marshal(control.TierRunResult{Findings: 1, FindingList: []alert.Finding{finding}})
	if err != nil {
		t.Fatal(err)
	}
	for site, print := range map[string]func(w *bytes.Buffer){
		"scan":     func(w *bytes.Buffer) { printFindingTo(w, finding) },
		"grouped":  func(w *bytes.Buffer) { printFindingsGroupedByAccountTo(w, []alert.Finding{finding}) },
		"legacy":   func(w *bytes.Buffer) { printLegacyScanFindings(w, []alert.Finding{finding}, nil) },
		"coverage": func(w *bytes.Buffer) { printLegacyScanFindings(w, []alert.Finding{finding}, errors.New(name)) },
		"job":      func(w *bytes.Buffer) { printJobRecordTo(w, store.ScanJobRecord{Error: name}) },
		"check": func(w *bytes.Buffer) {
			cleanup := fakeDaemon(t, func(control.Request) control.Response {
				return control.Response{OK: true, Result: raw}
			})
			defer cleanup()
			w.WriteString(runCLI(t, []string{"csm", "check"}, func() { runTieredChecks(checks.TierAll, false) }))
		},
	} {
		t.Run(site, func(t *testing.T) {
			var out bytes.Buffer
			print(&out)
			for _, bad := range []string{"\x1b", "\r", "\u202e", "\u009b", "\n" + forged} {
				if strings.Contains(out.String(), bad) {
					t.Errorf("output carries %q: %q", bad, out.String())
				}
			}
			if site != "job" && (!strings.Contains(out.String(), "caf\u00e9.php") || !strings.Contains(out.String(), "\n  second ")) {
				t.Errorf("readable text was lost: %q", out.String())
			}
		})
	}
}
