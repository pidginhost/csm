package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// A drop-in wins over csm.yaml for single values and adds to lists. The reply
// to a save has to say so when that keeps the change from taking effect.
func TestSettingsPOSTNamesValuesADropInOverrides(t *testing.T) {
	const fragment = "thresholds:\n  http_flood_threshold: 150\nreputation:\n  whitelist: [\"192.0.2.9\"]\nauto_response:\n  dry_run: true\n"
	main := strings.Split(sparseSettingsYAML, "integrity:")[0]
	for name, tc := range map[string]struct {
		section, body string
		field         string // "" when the change takes effect
		names         string
	}{
		"scalar":           {"thresholds", `{"changes":{"http_flood_threshold":900}}`, "http_flood_threshold", "conf.d"},
		"scalar as set":    {"thresholds", `{"changes":{"http_flood_threshold":150}}`, "", ""},
		"other scalar":     {"thresholds", `{"changes":{"mail_queue_warn":900}}`, "", ""},
		"cleared switch":   {"auto_response", `{"changes":{"dry_run":null}}`, "dry_run", "conf.d"},
		"list entry kept":  {"reputation", `{"changes":{"whitelist":[]}}`, "whitelist", "192.0.2.9"},
		"list entry added": {"reputation", `{"changes":{"whitelist":["192.0.2.9","192.0.2.10"]}}`, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newMergedSettingsTestServer(t, main, fragment)
			w := postSettings(s, tc.section, tc.body)
			if w.Code != http.StatusOK {
				t.Fatalf("POST: %d %s", w.Code, w.Body.String())
			}
			var reply struct {
				Warnings []fieldError `json:"warnings"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			var got []fieldError
			for _, warning := range reply.Warnings {
				if strings.Contains(warning.Message, "conf.d") {
					got = append(got, warning)
				}
			}
			if tc.field == "" {
				if len(got) != 0 {
					t.Errorf("warnings = %v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Field != tc.field || !strings.Contains(got[0].Message, tc.names) {
				t.Errorf("warnings = %v, want one for %s that names %s", got, tc.field, tc.names)
			}
			if live := config.Active(); live.Thresholds.HTTPFloodThreshold != 150 || !live.AutoResponseDryRunEnabled() {
				t.Errorf("live config changed: %d %v", live.Thresholds.HTTPFloodThreshold, live.AutoResponseDryRunEnabled())
			}
		})
	}
}

func TestDropInWarningsNameEachExtraListValueOnce(t *testing.T) {
	var main, merged config.Config
	main.Reputation.Whitelist = []string{"192.0.2.1"}
	merged.Reputation.Whitelist = []string{"192.0.2.1", "192.0.2.2", "192.0.2.2", "192.0.2.3"}
	section := SettingsSection{YAMLPath: "reputation", Fields: []SettingsField{{YAMLPath: "whitelist", Type: "[]string"}}}
	warnings, err := dropInWarnings(section, &main, &merged, map[string]json.RawMessage{"whitelist": nil})
	if err != nil || len(warnings) != 1 {
		t.Fatalf("warnings: %v, %v", warnings, err)
	}
	msg := warnings[0].Message
	if strings.Contains(msg, "192.0.2.1") || strings.Count(msg, "192.0.2.2") != 1 || strings.Count(msg, "192.0.2.3") != 1 {
		t.Errorf("want only distinct added entries: %q", msg)
	}
}

// A value that comes from a drop-in is shown as it is in effect, with its
// source, also for a switch that csm.yaml leaves out.
func TestSettingsGETNamesValuesADropInSets(t *testing.T) {
	const fragment = "reputation:\n  whitelist: [\"192.0.2.9\"]\nauto_response:\n  dry_run: false\n  verdict_callback:\n    require_response_signature: null\n"
	main := strings.Split(sparseSettingsYAML, "integrity:")[0]
	s, _, _ := newMergedSettingsTestServer(t, main, fragment)
	get := func(section string) (values map[string]any, dropIn []string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiSettingsGet(w, settingsAuthedReq(http.MethodGet, "/api/v1/settings/"+section, "tok", ""))
		var reply struct {
			Values map[string]any `json:"values"`
			DropIn []string       `json:"drop_in_fields"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatalf("GET %s: %d %v", section, w.Code, err)
		}
		return reply.Values, reply.DropIn
	}
	values, dropIn := get("auto_response")
	if values["dry_run"] != false {
		t.Errorf("dry_run = %v, want the value in effect, false", values["dry_run"])
	}
	if want := []string{"dry_run", "verdict_callback.require_response_signature"}; !slices.Equal(dropIn, want) {
		t.Errorf("auto_response drop_in_fields = %v, want %v", dropIn, want)
	}
	if _, dropIn = get("reputation"); !slices.Equal(dropIn, []string{"whitelist"}) {
		t.Errorf("reputation drop_in_fields = %v, want whitelist", dropIn)
	}
	if _, dropIn = get("thresholds"); dropIn == nil || len(dropIn) != 0 {
		t.Errorf("thresholds drop_in_fields = %v, want an empty list", dropIn)
	}
}

// The page labels the unset state of every such switch "Default (enabled)".
func TestNullableSettingsDefaultToEnabled(t *testing.T) {
	var cfg config.Config
	defaults := map[string]bool{
		"advisories.enabled":              cfg.AdvisoriesEnabled(),
		"auto_response.dry_run":           cfg.AutoResponseDryRunEnabled(),
		"auto_response.suspend_mailboxes": cfg.SuspendMailboxesEnabled(),
		"reputation.bot_verify_enabled":   cfg.BotVerifyEnabled(),
		// The packages that read these have no exported default.
		"auto_response.verdict_callback.require_response_signature": true,
		"geoip.auto_update":              true,
		"performance.enabled":            true,
		"signatures.yara_worker_enabled": true,
	}
	for _, section := range settingsSections {
		for _, field := range section.Fields {
			if path := section.YAMLPath + "." + field.YAMLPath; field.Nullable && !defaults[path] {
				t.Errorf("%s is not known to default to enabled", path)
			}
		}
	}
}

func TestSettingsGETDropInMergeSemantics(t *testing.T) {
	const main = "hostname: host.example\ninfra_ips: [192.0.2.1]\nauto_response:\n  dry_run: false\n"
	for _, tc := range []struct {
		name, fragment, section, field string
		marked, reset                  bool
	}{
		{"empty value preserves list", "infra_ips:\n", "infra_ips", "", false, false},
		{"empty sequence adds nothing", "infra_ips: []\n", "infra_ips", "", false, false},
		{"null clears list", "infra_ips: null\n", "infra_ips", "", true, true},
		{"null clears section", "auto_response: ~\n", "auto_response", "dry_run", true, true},
		{"empty section ignored", "auto_response:\n", "auto_response", "dry_run", false, false},
		{"typed switch", "auto_response:\n  dry_run: off\n", "auto_response", "dry_run", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := newMergedSettingsTestServer(t, main, tc.fragment)
			w := httptest.NewRecorder()
			s.apiSettingsGet(w, httptest.NewRequest(http.MethodGet, settingsURLPrefix+tc.section, nil))
			var reply struct {
				Values map[string]any `json:"values"`
				DropIn []string       `json:"drop_in_fields"`
				Reset  []string       `json:"drop_in_resets"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || w.Code != http.StatusOK {
				t.Fatalf("GET: %d %v", w.Code, err)
			}
			if slices.Contains(reply.DropIn, tc.field) != tc.marked || slices.Contains(reply.Reset, tc.field) != tc.reset {
				t.Errorf("drop-ins = %v, resets = %v, want marked %t, reset %t for %q", reply.DropIn, reply.Reset, tc.marked, tc.reset, tc.field)
			}
			if tc.section == "auto_response" {
				got, ok := reply.Values["dry_run"]
				if !ok || tc.reset && got != nil || !tc.reset && got != false {
					t.Errorf("dry_run = %#v, want false unless reset", got)
				}
			} else if list, ok := reply.Values["infra_ips"].([]any); !ok || tc.reset && len(list) != 0 || !tc.reset && (len(list) != 1 || list[0] != "192.0.2.1") {
				t.Errorf("unexpected infra_ips: %v", reply.Values["infra_ips"])
			}
		})
	}
}

func TestSettingsPOSTWarnsWhenDropInClearsList(t *testing.T) {
	main := strings.Split(sparseSettingsYAML, "integrity:")[0]
	s, _, _ := newMergedSettingsTestServer(t, main, "reputation:\n  whitelist: null\n")
	w := postSettings(s, "reputation", `{"changes":{"whitelist":["192.0.2.9"]}}`)
	var reply struct {
		Warnings []fieldError `json:"warnings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || w.Code != http.StatusOK {
		t.Fatalf("POST: %d %v", w.Code, err)
	}
	for _, warning := range reply.Warnings {
		if warning.Field == "whitelist" && strings.Contains(warning.Message, "conf.d") && strings.Contains(warning.Message, "reset") {
			return
		}
	}
	t.Errorf("no warning that the drop-in reset the list: %v", reply.Warnings)
}
