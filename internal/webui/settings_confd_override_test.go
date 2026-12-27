package webui

import (
	"encoding/json"
	"net/http"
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
