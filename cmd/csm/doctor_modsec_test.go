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

func TestModSecLimitsDoctorCheck(t *testing.T) {
	if got := modSecLimitsDoctorCheck(checks.ModSecRequestLimits{}, false); got != nil {
		t.Errorf("no CSM rules = %+v", got)
	}
	for _, tc := range []struct {
		limits  checks.ModSecRequestLimits
		status  string
		message string
	}{
		{checks.ModSecRequestLimits{Installed: true}, "ok", "limited per client address"},
		{checks.ModSecRequestLimits{Installed: true, Disabled: []int{9900007, 9900114}}, "ok", "turned a rule off in CSM: 9900007 9900114"},
		{checks.ModSecRequestLimits{}, "ok", "access log"},
		{checks.ModSecRequestLimits{Installed: true, Problem: "SecDataDir is not set", Fix: "set it"}, "warn", "SecDataDir is not set"},
	} {
		got := modSecLimitsDoctorCheck(tc.limits, true)
		if len(got) != 1 || got[0].Status != tc.status || !strings.Contains(got[0].Message, tc.message) || got[0].Fix != tc.limits.Fix {
			t.Errorf("%+v = %+v", tc.limits, got)
		}
	}
}
