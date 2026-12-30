package webui

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestAdvisorySettingsCustomMirrorRequiresKey(t *testing.T) {
	s, path := newRawSettingsServer(t, sparseSettingsYAML)
	section, ok := s.lookupSettingsSection("advisories")
	if !ok {
		t.Fatal("missing advisory settings")
	}
	if f := lookupSchemaField(section, "url"); f == nil || !strings.Contains(f.Help, "advisories.signing_key") {
		t.Error("mirror field does not explain where to set the verification key")
	}
	before := rawSettingsDoc(t, path)
	w := postSettingsChange(t, s, "advisories", `{"url":"https://mirror.example/{version}/feed"}`)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(settingsFieldErrors(t, w)["advisories.url"], "advisories.signing_key") {
		t.Errorf("want a mirror URL error explaining the missing key, got HTTP %d", w.Code)
	}
	if !reflect.DeepEqual(before, rawSettingsDoc(t, path)) || config.Active().Advisories.URL != config.DefaultAdvisoryURL {
		t.Error("refused edit changed the configured mirror")
	}
}

func TestAdvisorySettingsSwitchMirror(t *testing.T) {
	const mirror = "https://mirror.example/{version}/feed"
	const custom = "advisories:\n  url: " + mirror + "\n"
	own := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		main, fragment, changes, url, key string
		enabled                           bool
	}{
		"restore default": {
			main: custom, changes: `{"url":""}`,
			url: config.DefaultAdvisoryURL, key: config.DefaultAdvisorySigningKey, enabled: true,
		},
		"key in drop-in": {
			fragment: "advisories:\n  signing_key: " + own + "\n",
			changes:  `{"url":"` + mirror + `"}`, url: mirror, key: own, enabled: true,
		},
		"explicit project key": {
			main:    "advisories:\n  signing_key: " + config.DefaultAdvisorySigningKey + "\n",
			changes: `{"url":"` + mirror + `"}`, url: mirror, key: config.DefaultAdvisorySigningKey, enabled: true,
		},
		"disable downloads": {
			changes: `{"url":"` + mirror + `","enabled":false}`, url: mirror,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, path, dir := newMergedSettingsTestServer(t, "hostname: test\n"+tc.main, tc.fragment)
			before, hadKey := lookupSettingValue(rawSettingsDoc(t, path), "advisories.signing_key")
			live := config.Active().Advisories
			w := postSettingsChange(t, s, "advisories", tc.changes)
			if w.Code != http.StatusOK {
				t.Fatalf("saving mirror: HTTP %d %s", w.Code, w.Body.String())
			}
			if !reflect.DeepEqual(config.Active().Advisories, live) {
				t.Error("advisory settings changed before restart")
			}
			cfg, err := config.LoadWithDir(path, dir)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Advisories.URL != tc.url || cfg.Advisories.SigningKey != tc.key || cfg.AdvisoriesEnabled() != tc.enabled {
				t.Error("wrong mirror, key or download switch after restart")
			}
			after, hasKey := lookupSettingValue(rawSettingsDoc(t, path), "advisories.signing_key")
			if hadKey != hasKey || !reflect.DeepEqual(before, after) {
				t.Error("saving a URL changed the verification key in the main file")
			}
		})
	}
}

func TestAdvisorySettingsRepeatSaveKeepsLiveMirror(t *testing.T) {
	s, _ := newRawSettingsServer(t, sparseSettingsYAML)
	live := config.Active().Advisories
	const mirror = "https://mirror.example/{version}/feed"
	// A repeated URL edit has no effect on disk. Applying it alone to the
	// running config would pair the project key with the disabled mirror.
	for _, edit := range []string{`{"enabled":false,"url":"` + mirror + `"}`, `{"url":"` + mirror + `"}`} {
		if w := postSettingsChange(t, s, "advisories", edit); w.Code != http.StatusOK {
			t.Fatalf("saving mirror: HTTP %d", w.Code)
		}
		if !reflect.DeepEqual(config.Active().Advisories, live) {
			t.Fatal("pending mirror changed the running configuration before restart")
		}
	}
}
