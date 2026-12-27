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
