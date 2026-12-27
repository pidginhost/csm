package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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

// A page sends only the rules it changed, so a rule switched elsewhere since
// the page loaded keeps its state.
func TestModSecApplyChangesOnlyTheNamedRules(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		status int
		want   []int
	}{
		"disable":       {`{"disable":[9900101]}`, http.StatusOK, []int{9900101, 9900103}},
		"enable":        {`{"enable":[9900103]}`, http.StatusOK, nil},
		"both":          {`{"disable":[9900101],"enable":[9900103]}`, http.StatusOK, []int{9900101}},
		"full list":     {`{"disabled":[9900101]}`, http.StatusOK, []int{9900101}},
		"missing":       {`{}`, http.StatusBadRequest, []int{9900103}},
		"null change":   {`{"disable":null}`, http.StatusBadRequest, []int{9900103}},
		"null list":     {`{"disabled":null}`, http.StatusBadRequest, []int{9900103}},
		"mixed forms":   {`{"disabled":[],"disable":[9900101]}`, http.StatusBadRequest, []int{9900103}},
		"contradiction": {`{"disable":[9900101],"enable":[9900101]}`, http.StatusBadRequest, []int{9900103}},
		"unknown":       {`{"enable":[9900199]}`, http.StatusBadRequest, []int{9900103}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t, "tok")
			dir := t.TempDir()
			rules, overrides := filepath.Join(dir, "rules.conf"), filepath.Join(dir, "overrides.conf")
			s.cfg.ModSec.RulesFile, s.cfg.ModSec.OverridesFile, s.cfg.ModSec.ReloadCommand = rules, overrides, "true"
			if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI x \"id:9900101,deny\"\nSecRule REQUEST_URI y \"id:9900103,deny\"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(overrides, []byte("SecRuleRemoveById 9900103\nSecRuleRemoveById 9900777\n"), 0600); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.apiModSecRulesApply(w, jsonPost("/", tc.body))
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			got, err := modsec.ReadOverrideFile(overrides)
			if err != nil {
				t.Fatal(err)
			}
			// 9900777 belongs to no installed rule and always stays.
			want := append(slices.Clone(tc.want), 9900777)
			slices.Sort(got.Disabled)
			if !slices.Equal(got.Disabled, want) {
				t.Errorf("disabled = %v, want %v", got.Disabled, want)
			}
		})
	}
}
