package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/integration/webserver"
)

func TestModSecDoctorCheck(t *testing.T) {
	for status, want := range map[string]string{
		"ok": "ok", "skipped": "ok", "missing": "warn", "stale": "warn",
		"log-only": "warn", "engine-off": "warn", "manual": "warn", "fail": "warn",
	} {
		check := modSecDoctorCheck(webserver.Result{Status: status, Message: "m"}, false)
		if check.Status != want || (want == "warn") != (check.Fix != "") {
			t.Errorf("%s = %+v", status, check)
		}
	}
	if check := modSecDoctorCheck(webserver.Result{Status: "missing"}, true); !strings.Contains(check.Fix, "observe mode") {
		t.Errorf("observe mode fix = %q", check.Fix)
	}
}

func TestModSecNumbersDoctorCheck(t *testing.T) {
	if got := modSecNumbersDoctorCheck(nil, nil); got != nil {
		t.Errorf("clean host = %+v", got)
	}
	if got := modSecNumbersDoctorCheck(nil, errors.New("denied")); len(got) != 1 || got[0].Status != "warn" {
		t.Errorf("unreadable = %+v", got)
	}
	refs := make([]checks.RuleExclusion, 7)
	refs[0] = checks.RuleExclusion{Path: "/etc/apache2/conf.d/x.conf", Rule: 900112}
	got := modSecNumbersDoctorCheck(refs, nil)
	if len(got) != 1 || got[0].Status != "warn" || !strings.Contains(got[0].Message, "900112 in /etc/apache2/conf.d/x.conf") ||
		!strings.Contains(got[0].Message, "2 more") || !strings.Contains(got[0].Fix, "9900112") {
		t.Errorf("exclusions = %+v", got)
	}
}
