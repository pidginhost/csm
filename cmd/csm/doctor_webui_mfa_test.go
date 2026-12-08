package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
)

const mfaDoctorTestToken = "test-token-value-not-a-real-secret"

func mfaDoctorConfig(requireMFA bool, tokens ...config.WebUIToken) *config.Config {
	cfg := validDoctorConfig()
	cfg.WebUI.Enabled = true
	cfg.WebUI.RequireMFA = requireMFA
	cfg.WebUI.Tokens = tokens
	return cfg
}

func mfaToken(name, scope string, allowed ...string) config.WebUIToken {
	return config.WebUIToken{Name: name, Token: mfaDoctorTestToken, Scope: scope, AllowedIPs: allowed}
}

func assertNoTokenValue(t *testing.T, checks []DoctorCheck) {
	t.Helper()
	for _, c := range checks {
		if strings.Contains(c.Name+c.Message+c.Fix, mfaDoctorTestToken) {
			t.Fatalf("doctor check printed a token value: %+v", c)
		}
	}
}

func TestWebUIMFADoctorRequireNoneEnrolled(t *testing.T) {
	cfg := mfaDoctorConfig(true, mfaToken("ops", "admin", "192.0.2.10"), mfaToken("viewer", "read"))
	checks := webUIMFADoctorChecks(cfg, nil)
	assertNoTokenValue(t, checks)
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "no admin token is enrolled") {
		t.Fatalf("require_mfa with no admin enrolled must give one warning, got %+v", checks)
	}
	if !strings.Contains(checks[0].Fix, "csm webui mfa enroll") {
		t.Fatalf("fix must name the enroll command: %+v", checks[0])
	}

	// An enrolled read token does not count: only admin tokens log in. Its
	// dormant enrollment is flagged on its own.
	checks = webUIMFADoctorChecks(cfg, []string{"viewer"})
	if len(checks) != 2 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "no admin token is enrolled") {
		t.Fatalf("an enrolled read token must not satisfy require_mfa, got %+v", checks)
	}
	if checks[1].Name != "webui mfa: viewer" || checks[1].Status != "warn" {
		t.Fatalf("want the dormant enrollment warning for viewer, got %+v", checks)
	}
}

func TestWebUIMFADoctorDormantNonAdmin(t *testing.T) {
	cfg := mfaDoctorConfig(false, mfaToken("ops", "admin"), mfaToken("viewer", "read"), mfaToken("unban", "unban"))
	checks := webUIMFADoctorChecks(cfg, []string{"ops", "unban", "viewer"})
	assertNoTokenValue(t, checks)
	var named []string
	for _, c := range checks {
		if c.Status != "warn" {
			t.Fatalf("unexpected non-warn check: %+v", c)
		}
		if !strings.Contains(c.Message, "not an admin token") || !strings.Contains(c.Fix, "csm webui mfa remove "+strings.TrimPrefix(c.Name, "webui mfa: ")) {
			t.Fatalf("dormant warning must say why and name the remove command: %+v", c)
		}
		named = append(named, c.Name)
	}
	if want := "webui mfa: unban,webui mfa: viewer"; strings.Join(named, ",") != want {
		t.Fatalf("want one warning per enrolled non-admin token %s, got %+v", want, checks)
	}
}

func TestWebUIMFADoctorUnusableEnrollment(t *testing.T) {
	cfg := mfaDoctorConfig(true, mfaToken("ops", "admin"), mfaToken("deploy", "admin", "192.0.2.10"))
	checks := doctorWebUIMFA(cfg, mfaListReply(t, control.WebUIMFAListResult{
		Enrolled: []control.WebUIMFAListed{{Name: "deploy"}, {Name: "ops", Unusable: true}},
	}))
	assertNoTokenValue(t, checks)
	if len(checks) != 1 || checks[0].Name != "webui mfa: ops" || checks[0].Status != "warn" {
		t.Fatalf("want one warning for the unusable enrollment, got %+v", checks)
	}
	if !strings.Contains(checks[0].Message, "unusable") || !strings.Contains(checks[0].Fix, "csm webui mfa remove ops") || !strings.Contains(checks[0].Fix, "enroll") {
		t.Fatalf("unusable warning must say so and give remove then enroll: %+v", checks[0])
	}
}

func TestWebUIMFADoctorOrphan(t *testing.T) {
	cfg := mfaDoctorConfig(false, mfaToken("ops", "admin"))
	checks := webUIMFADoctorChecks(cfg, []string{"ops", "gone"})
	assertNoTokenValue(t, checks)
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, `"gone"`) {
		t.Fatalf("an enrollment for a missing token must warn by name, got %+v", checks)
	}
	if !strings.Contains(checks[0].Fix, "csm webui mfa remove gone") {
		t.Fatalf("fix must name the remove command for the orphan: %+v", checks[0])
	}
}

func TestWebUIMFADoctorUnrestrictedAdmin(t *testing.T) {
	cfg := mfaDoctorConfig(true,
		mfaToken("ops", "admin", "192.0.2.10"), // enrolled below
		mfaToken("deploy", "admin"),            // unenrolled, no allowed_ips: warn
		mfaToken("backup", "admin"),            // unenrolled, no allowed_ips: warn
		mfaToken("office", "admin", "198.51.100.0/24"),
		mfaToken("viewer", "read"),
	)
	checks := webUIMFADoctorChecks(cfg, []string{"ops"})
	assertNoTokenValue(t, checks)
	var named []string
	for _, c := range checks {
		if c.Status != "warn" {
			t.Fatalf("unexpected non-warn check: %+v", c)
		}
		named = append(named, c.Name)
	}
	want := []string{"webui mfa: deploy", "webui mfa: backup"}
	if strings.Join(named, ",") != strings.Join(want, ",") {
		t.Fatalf("want one warning per unrestricted unenrolled admin token %v, got %+v", want, checks)
	}

	// With require_mfa off, unenrolled admin tokens are not flagged.
	cfg.WebUI.RequireMFA = false
	if checks = webUIMFADoctorChecks(cfg, []string{"ops"}); len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("require_mfa off must not flag unenrolled tokens, got %+v", checks)
	}
}

func TestWebUIMFADoctorOK(t *testing.T) {
	cfg := mfaDoctorConfig(true, mfaToken("ops", "admin"), mfaToken("viewer", "read"))
	checks := webUIMFADoctorChecks(cfg, []string{"ops"})
	if len(checks) != 1 || checks[0].Status != "ok" || checks[0].Name != "webui mfa" {
		t.Fatalf("want one ok check, got %+v", checks)
	}
	// A host that never enrolled and never asked for MFA is fine too.
	if checks = webUIMFADoctorChecks(mfaDoctorConfig(false, mfaToken("ops", "admin")), nil); len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("no MFA configured must be ok, got %+v", checks)
	}
}

func mfaListReply(t *testing.T, res control.WebUIMFAListResult) func() (json.RawMessage, error) {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return func() (json.RawMessage, error) { return raw, nil }
}

func TestWebUIMFADoctorListError(t *testing.T) {
	cfg := mfaDoctorConfig(true, mfaToken("ops", "admin"))
	failed := func() (json.RawMessage, error) { return nil, errors.New("daemon: unknown command") }
	if checks := doctorWebUIMFA(cfg, failed); len(checks) != 0 {
		t.Fatalf("a list error must skip the MFA checks, got %+v", checks)
	}
}

func TestWebUIMFADoctorLoadError(t *testing.T) {
	cfg := mfaDoctorConfig(false, mfaToken("ops", "admin"))
	checks := doctorWebUIMFA(cfg, mfaListReply(t, control.WebUIMFAListResult{LoadError: "bucket read failed"}))
	assertNoTokenValue(t, checks)
	if len(checks) != 1 || checks[0].Status != "fail" ||
		!strings.Contains(checks[0].Message, "bucket read failed") || !strings.Contains(checks[0].Message, "admin logins are refused") {
		t.Fatalf("a load error must fail with its text, got %+v", checks)
	}
}

func TestWebUIMFADoctorUsesDaemonList(t *testing.T) {
	cfg := mfaDoctorConfig(true, mfaToken("ops", "admin"))
	checks := doctorWebUIMFA(cfg, mfaListReply(t, control.WebUIMFAListResult{
		Enrolled: []control.WebUIMFAListed{{Name: "ops"}, {Name: "gone"}},
	}))
	if len(checks) != 1 || checks[0].Name != "webui mfa: gone" {
		t.Fatalf("want the orphan warning from the daemon's list, got %+v", checks)
	}
}

func TestWebUIMFADoctorSkippedWhenWebUIDisabled(t *testing.T) {
	cfg := mfaDoctorConfig(true, mfaToken("ops", "admin"))
	cfg.WebUI.Enabled = false
	called := false
	list := func() (json.RawMessage, error) { called = true; return nil, errors.New("unused") }
	if checks := doctorWebUIMFA(cfg, list); len(checks) != 0 || called {
		t.Fatalf("a disabled Web UI must skip the MFA checks: called=%v checks=%+v", called, checks)
	}
}

func TestBuildDoctorReportIncludesWebUIMFA(t *testing.T) {
	saved := doctorWebUIMFAList
	t.Cleanup(func() { doctorWebUIMFAList = saved })
	doctorWebUIMFAList = mfaListReply(t, control.WebUIMFAListResult{LoadError: "bucket read failed"})
	cfg := mfaDoctorConfig(false, mfaToken("ops", "admin", "192.0.2.10"))
	payload := healthyStatusPayload(t)
	report := buildDoctorReport(func() (*config.Config, error) { return cfg, nil },
		func() ([]byte, error) { return payload, nil }, integrityOK)
	for _, c := range report.Checks {
		if c.Name == "webui mfa" && c.Status == "fail" {
			if report.OverallStatus != "fail" {
				t.Fatalf("an MFA load failure must fail doctor, got %q", report.OverallStatus)
			}
			return
		}
	}
	t.Fatalf("doctor omitted the MFA checks: %+v", report.Checks)
}

func TestDoctorMFARequiresUsableCurrentAdmin(t *testing.T) {
	expired := mfaToken("expired", "admin")
	expired.ExpiresAt = "2001-01-01T00:00:00Z"
	cfg := mfaDoctorConfig(true, expired, mfaToken("broken", "admin"))
	for _, names := range [][]string{{"expired", "broken"}, {"broken"}} {
		checks := webUIMFADoctorChecks(cfg, names, "broken")
		if len(checks) != 2 || checks[0].Name != "webui mfa" || checks[0].Status != "warn" || checks[1].Name != "webui mfa: broken" {
			t.Fatalf("want login availability and damaged enrollment warnings, got %+v", checks)
		}
	}
}

func TestDoctorMFAQuotesTokenNameInCommand(t *testing.T) {
	cfg := mfaDoctorConfig(false)
	checks := webUIMFADoctorChecks(cfg, []string{"-ops team"})
	if len(checks) != 1 || !strings.Contains(checks[0].Fix, "csm webui mfa remove -- '-ops team'") {
		t.Fatal("removal hint does not preserve the token name")
	}
}
