package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/health"
)

// A challenge list the web server never received looks healthy everywhere
// else, so doctor must fail on it.
func TestDoctorReportsUnwrittenChallengeMaps(t *testing.T) {
	for _, mapErr := range []string{"", "fixture map write failure"} {
		payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
			StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true},
			Automation: health.AutomationStatus{ChallengeEnabled: true, ChallengeMapError: mapErr},
		}})
		if err != nil {
			t.Fatal(err)
		}
		report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
		var rows []DoctorCheck
		for _, check := range report.Checks {
			if check.Name == "challenge maps" {
				rows = append(rows, check)
			}
		}
		if mapErr == "" {
			if len(rows) != 0 {
				t.Fatalf("current maps reported %+v", rows)
			}
			continue
		}
		if len(rows) != 1 || rows[0].Status != "fail" || !strings.Contains(rows[0].Message, mapErr) || rows[0].Fix == "" {
			t.Fatalf("unwritten maps not reported as a failure: %+v", rows)
		}
	}
}

// The daemon keeps a public challenge listener down when its port gate is
// missing. The setting alone says nothing about that, so doctor must read it
// from the daemon.
func TestDoctorReportsMissingChallengePortGate(t *testing.T) {
	for name, tc := range map[string]struct {
		listen   string
		active   bool
		wantFail bool
	}{
		"missing":  {"0.0.0.0", false, true},
		"active":   {"0.0.0.0", true, false},
		"loopback": {"127.0.0.1", false, false},
		"socket":   {config.ChallengeSocketExample, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validDoctorConfig()
			cfg.Challenge.Enabled = true
			cfg.Challenge.PortGate.Enabled = true
			cfg.Challenge.ListenAddr = tc.listen
			cfg.Challenge.ListenPort = 8439
			payload, err := json.Marshal(control.StatusResult{Snapshot: &health.Snapshot{
				StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"file": true},
				Automation: health.AutomationStatus{FirewallEnabled: true, FirewallManaged: true, ChallengeEnabled: true, ChallengePortGateEnabled: true, ChallengePortGateActive: tc.active},
			}})
			if err != nil {
				t.Fatal(err)
			}
			report := buildDoctorReport(func() (*config.Config, error) { return cfg, nil }, func() ([]byte, error) { return payload, nil }, integrityOK)
			failed := slices.ContainsFunc(report.Checks, func(c DoctorCheck) bool {
				return c.Name == "challenge port gate" && c.Status == "fail" && c.Fix != ""
			})
			if failed != tc.wantFail {
				t.Fatalf("missing gate reported = %v, want %v\n%s", failed, tc.wantFail, report.Human())
			}
		})
	}
}
