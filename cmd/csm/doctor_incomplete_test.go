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

func TestDoctorNamesUnreadSites(t *testing.T) {
	report := func(sites map[string][]string) DoctorCheck {
		snap := &health.Snapshot{StartedAt: time.Now(), StoreHealthy: true, Watchers: map[string]bool{"fanotify": true}, UnreadSites: sites}
		check, ok := doctorCheckNamed(doctorReportForSnapshot(t, snap), "sites readable")
		if !ok {
			t.Fatal("no line about sites")
		}
		return check
	}
	if check := report(nil); check.Status != "ok" {
		t.Errorf("healthy host: %+v", check)
	}
	check := report(map[string][]string{"/home/alice/a\n\x1b[31m": {"db_content", "db_objects"}})
	if check.Status != "warn" || check.Fix == "" || !strings.Contains(check.Message, `"/home/alice/a\n\x1b[31m" (db_content, db_objects)`) {
		t.Errorf("one site: %+v", check)
	}
	if !strings.Contains(check.Message, "paths") || !strings.Contains(check.Fix, "unread_sites") {
		t.Errorf("does not say that files are named and where all are listed: %+v", check)
	}
	many := map[string][]string{}
	for _, name := range strings.Split("abcdefg", "") {
		many["/home/"+name+"/public_html"] = []string{"db_content"}
	}
	if check := report(many); strings.Count(check.Message, "/home/") != maxDoctorUnreadSites || !strings.HasSuffix(check.Message, "; 2 more") {
		t.Errorf("many sites: %+v", check)
	}
}
