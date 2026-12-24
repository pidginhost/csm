package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

func TestModSecRulesReportExclusionReadFailure(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	rules := filepath.Join(t.TempDir(), "rules.conf")
	if err := os.WriteFile(rules, []byte(`SecRule REQUEST_URI "x" "id:9900134,phase:1,deny"`), 0600); err != nil {
		t.Fatal(err)
	}
	s.cfg.ModSec.RulesFile = rules
	s.cfg.ModSec.OverridesFile = filepath.Join(t.TempDir(), "overrides.conf")
	s.cfg.ModSec.ReloadCommand = "true"
	if err := store.Global().Close(); err != nil {
		t.Fatal(err)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"rules": s.apiModSecRules, "exclusions": s.apiModSecRulesEscalation,
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler(w, httptest.NewRequest(http.MethodGet, "/", nil))
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("unreadable exclusions returned HTTP %d, want 500", w.Code)
			}
		})
	}
}

func TestModSecFailedRollbackIsNotAuditedAsRestored(t *testing.T) {
	s := newTestServer(t, "tok")
	dir := t.TempDir()
	rules, overrides := filepath.Join(dir, "rules.conf"), filepath.Join(dir, "overrides.conf")
	if err := os.WriteFile(rules, []byte(`SecRule REQUEST_URI "x" "id:9900007,phase:1,deny"`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overrides, []byte("# original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.cfg.ModSec.RulesFile, s.cfg.ModSec.OverridesFile = rules, overrides
	// The failed reload leaves an unwritable rollback destination.
	s.cfg.ModSec.ReloadCommand = "cd '" + strings.ReplaceAll(dir, "'", "'\\''") + "' && mv overrides.conf saved && mkdir overrides.conf; exit 1"
	w := httptest.NewRecorder()
	s.apiModSecRulesApply(w, jsonPost("/api/v1/modsec/rules/apply", `{"disabled":[9900007]}`))
	var result struct {
		RolledBack bool   `json:"rolled_back"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.RolledBack || !strings.Contains(result.Error, "rollback failed") {
		t.Fatalf("rollback failure was concealed: %s", w.Body.String())
	}
	e := requireAudit(t, s, "modsec_rules_apply_failed", "overrides")
	if !strings.Contains(e.Details, "rollback failed") || strings.Contains(e.Details, "overrides restored") {
		t.Fatalf("inaccurate audit outcome: %s", e.Details)
	}
}

func TestValidateModSecDisabledRulesRejectsCounterRule(t *testing.T) {
	rules := []modsec.Rule{
		{ID: 9900006, IsCounter: true},
		{ID: 9900007},
	}

	err := validateModSecDisabledRules(rules, []int{9900006})
	if err == nil {
		t.Fatal("expected bookkeeping rule to be rejected")
	}
}

func TestValidateModSecDisabledRulesAllowsVisibleRule(t *testing.T) {
	rules := []modsec.Rule{
		{ID: 9900006, IsCounter: true},
		{ID: 9900007},
	}

	if err := validateModSecDisabledRules(rules, []int{9900007}); err != nil {
		t.Fatalf("expected visible rule to be accepted, got %v", err)
	}
}

// The page works on a plain host with no modsec settings at all, and says so
// when the rules are not there yet.
func TestAPIModSecRulesUsesInstalledPathsByDefault(t *testing.T) {
	nginx := platform.WSNginx
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{WebServer: &nginx})
	t.Cleanup(platform.ResetForTest)
	s := newTestServer(t, "tok")
	paths, installed := s.modSecPaths()
	if !installed || paths.Rules != "/etc/nginx/conf.d/csm-modsecurity.rules" || paths.Overrides == "" || paths.Reload != "systemctl reload nginx" {
		t.Fatalf("paths = %+v, installed %v", paths, installed)
	}
	if _, err := os.Stat(paths.Rules); err == nil {
		t.Skip("CSM rules installed on the test host")
	}
	w := httptest.NewRecorder()
	s.apiModSecRules(w, httptest.NewRequest("GET", "/", nil))
	var resp struct {
		Configured bool     `json:"configured"`
		Missing    []string `json:"missing"`
		Reason     string   `json:"reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != http.StatusOK || resp.Configured || len(resp.Missing) != 0 || resp.Reason == "" {
		t.Fatalf("status %d, response %+v, %v", w.Code, resp, err)
	}
}
