package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/modsec"
)

func TestModSecApplyPreservesUnlistedOverrides(t *testing.T) {
	s := newTestServer(t, "tok")
	dir := t.TempDir()
	rules, overrides := filepath.Join(dir, "rules.conf"), filepath.Join(dir, "overrides.conf")
	s.cfg.ModSec.RulesFile, s.cfg.ModSec.OverridesFile, s.cfg.ModSec.ReloadCommand = rules, overrides, "true"
	if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI x \"id:9900115,deny\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const other = "# operator\nSecRuleRemoveById 942100\n"
	if err := os.WriteFile(overrides, []byte("SecRuleRemoveById 900007\nSecRuleRemoveById 900115\n"+other), 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecRulesApply(w, jsonPost("/", `{"disabled":[]}`))
	got := string(modsec.ReadOverridesRaw(overrides))
	if w.Code != http.StatusOK || !strings.Contains(got, other) || !strings.Contains(got, "ById 900007\n") || strings.Contains(got, "900115") {
		t.Fatalf("apply returned %d and wrote %q", w.Code, got)
	}
}

func TestModSecRulesRefuseUnreadableOverrides(t *testing.T) {
	s := newTestServer(t, "tok")
	rules := filepath.Join(t.TempDir(), "rules.conf")
	if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI x \"id:9900115,deny\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.cfg.ModSec.RulesFile, s.cfg.ModSec.OverridesFile, s.cfg.ModSec.ReloadCommand = rules, t.TempDir(), "true"
	w := httptest.NewRecorder()
	s.apiModSecRules(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("unreadable exclusions returned %d", w.Code)
	}
}

func TestModSecStoredRuleAliases(t *testing.T) {
	for _, details := range []string{
		"Rule: 900112\nMessage: old",
		"Rule: 9900112\nMessage: current",
		`[Wed Apr 02 10:00:00 2026] [error] [client 192.0.2.1] ModSecurity: Access denied with code 403 (phase 2). [id "900112"]`,
	} {
		if got := extractModSecRule(alert.Finding{Details: details}); got != "9900112" {
			t.Errorf("stored rule = %q", got)
		}
	}
}

func TestModSecReloadPreservesConcurrentEdit(t *testing.T) {
	s := newTestServer(t, "tok")
	dir := t.TempDir()
	rules, overrides := filepath.Join(dir, "rules.conf"), filepath.Join(dir, "overrides.conf")
	s.cfg.ModSec.RulesFile, s.cfg.ModSec.OverridesFile = rules, overrides
	s.cfg.ModSec.ReloadCommand = "echo '# operator' > '" + strings.ReplaceAll(overrides, "'", "'\\''") + "'; exit 1"
	if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI x \"id:9900115,deny\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecRulesApply(w, jsonPost("/", `{"disabled":[9900115]}`))
	if w.Code != http.StatusInternalServerError || string(modsec.ReadOverridesRaw(overrides)) != "# operator\n" {
		t.Fatal("rolled back over an operator edit")
	}
}
