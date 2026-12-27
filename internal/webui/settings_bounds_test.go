package webui

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func postSettings(s *Server, section, body string) *httptest.ResponseRecorder {
	getW := httptest.NewRecorder()
	s.apiSettingsGet(getW, settingsAuthedReq(http.MethodGet, "/api/v1/settings/"+section, "tok", ""))
	req := settingsAuthedReq(http.MethodPost, "/api/v1/settings/"+section, "tok", body)
	req.Header.Set("If-Match", getW.Header().Get("ETag"))
	w := httptest.NewRecorder()
	s.apiSettingsPost(w, req)
	return w
}

// The limits the page shows are the limits a save enforces. The lowest value
// a field offers must be one the loader keeps: a value it replaces with a
// default cannot be saved.
func TestSettingsPOSTEnforcesIntegerLimits(t *testing.T) {
	s, path := newRawSettingsServer(t, sparseSettingsYAML)
	checked := 0
	for _, section := range settingsSections {
		for _, field := range section.Fields {
			if field.Type != "int" || field.FileOnly {
				continue
			}
			checked++
			if field.Min == nil {
				t.Errorf("%s.%s has no lower limit", section.ID, field.YAMLPath)
				continue
			}
			post := func(value int64) *httptest.ResponseRecorder {
				signRawSettings(t, path, sparseSettingsYAML)
				return postSettings(s, section.ID, fmt.Sprintf(`{"changes":{%q:%d}}`, field.YAMLPath, value))
			}
			outside := []int64{*field.Min - 1, math.MinInt32}
			inside := []int64{*field.Min}
			if field.Max != nil {
				outside = append(outside, *field.Max+1)
				inside = append(inside, *field.Max)
			}
			for _, value := range outside {
				w := post(value)
				var reply struct {
					Errors []fieldError `json:"errors"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusUnprocessableEntity || len(reply.Errors) == 0 || reply.Errors[0].Field != field.YAMLPath {
					t.Errorf("%s.%s = %d: %d %s, want a 422 that names the field", section.ID, field.YAMLPath, value, w.Code, w.Body.String())
				}
			}
			for _, value := range inside {
				// Another rule may still refuse the value, with a reason.
				if w := post(value); w.Code != http.StatusOK && w.Code != http.StatusUnprocessableEntity {
					t.Errorf("%s.%s = %d: %d %s", section.ID, field.YAMLPath, value, w.Code, w.Body.String())
				}
			}
		}
	}
	if checked < 60 {
		t.Fatalf("checked %d integer fields, want at least 60", checked)
	}
}

// A value written into csm.yaml before the limits were enforced must not stop
// the daemon or a save of another field.
func TestSettingsPOSTKeepsOldValueOutsideLimits(t *testing.T) {
	body := strings.Replace(sparseSettingsYAML, "auto_response:", "email_protection:\n  rate_warn_threshold: -5\nauto_response:", 1)
	s, path := newRawSettingsServer(t, body)
	if w := postSettings(s, "email_protection", `{"changes":{"rate_window_min":20}}`); w.Code != http.StatusOK {
		t.Fatalf("save beside an old value: %d %s", w.Code, w.Body.String())
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EmailProtection.RateWarnThreshold != -5 || cfg.EmailProtection.RateWindowMin != 20 {
		t.Errorf("saved %d and %d, want -5 and 20", cfg.EmailProtection.RateWarnThreshold, cfg.EmailProtection.RateWindowMin)
	}
}

// Clearing a field that has a built-in default saves, and the default applies.
func TestSettingsPOSTClearedFieldTakesItsDefault(t *testing.T) {
	for _, tc := range []struct{ section, body, field string }{
		{"auto_response", `{"changes":{"max_blocks_per_hour":0}}`, "auto_response.max_blocks_per_hour"},
		{"signatures", `{"changes":{"yara_forge.update_interval":""}}`, "signatures.yara_forge.update_interval"},
		{"thresholds", `{"changes":{"http_scanner_status_codes":[]}}`, "thresholds.http_scanner_status_codes"},
		{"performance", `{"changes":{"load_high_multiplier":0}}`, "performance.load_high_multiplier"},
	} {
		s, path := newRawSettingsServer(t, sparseSettingsYAML)
		before := config.Active()
		if w := postSettings(s, tc.section, tc.body); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", tc.field, w.Code, w.Body.String())
			continue
		}
		after, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if diff := config.Diff(before, after); len(diff) != 0 {
			t.Errorf("%s: clearing an unset field changed %v", tc.field, diff)
		}
	}
	// The file left the key out; setting it for the first time must save too.
	s, _ := newRawSettingsServer(t, sparseSettingsYAML)
	if w := postSettings(s, "auto_response", `{"changes":{"max_blocks_per_hour":75}}`); w.Code != http.StatusOK {
		t.Errorf("first max_blocks_per_hour: %d %s", w.Code, w.Body.String())
	}
	if got := config.Active().AutoResponse; got.MaxBlocksPerHour != 75 || got.MaxBlocksPerHourDefaulted {
		t.Errorf("live limit = %d (default %v), want 75", got.MaxBlocksPerHour, got.MaxBlocksPerHourDefaulted)
	}
}
