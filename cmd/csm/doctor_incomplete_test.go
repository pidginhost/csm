package main

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/health"
)

func TestDoctorNamesChecksThatStayIncomplete(t *testing.T) {
	snap := func(runs map[string]int) *health.Snapshot {
		return &health.Snapshot{StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"fanotify": true}, IncompleteChecks: runs}
	}
	check, ok := doctorCheckNamed(doctorReportForSnapshot(t, snap(nil)), "scheduled checks complete")
	if !ok || check.Status != "ok" {
		t.Fatalf("healthy host: %+v, found %v", check, ok)
	}
	check, _ = doctorCheckNamed(doctorReportForSnapshot(t, snap(map[string]int{"webshells": 4, "crontabs": 12})), "scheduled checks complete")
	if check.Status != "warn" || check.Fix == "" || !strings.Contains(check.Message, "crontabs (12 scans), webshells (4 scans)") {
		t.Fatalf("stuck checks: %+v", check)
	}
}
