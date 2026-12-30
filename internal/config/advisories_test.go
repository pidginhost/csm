package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdvisoriesDefaults(t *testing.T) {
	cfg, err := LoadBytes([]byte("hostname: test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AdvisoriesEnabled() || cfg.Advisories.URL != DefaultAdvisoryURL || cfg.AdvisoriesMaxAge() != 7*24*time.Hour {
		t.Errorf("advisories = %+v, max age %v", cfg.Advisories, cfg.AdvisoriesMaxAge())
	}
	off, err := LoadBytes([]byte("hostname: test\nadvisories:\n  enabled: false\n  max_age: 48h\n"))
	if err != nil {
		t.Fatal(err)
	}
	if off.AdvisoriesEnabled() || off.AdvisoriesMaxAge() != 48*time.Hour {
		t.Errorf("explicit settings ignored: %+v", off.Advisories)
	}
}

// Default settings must verify the project's own feed, also when an old
// config carries an empty key. An operator's key stays.
func TestAdvisoriesDefaultSigningKey(t *testing.T) {
	own := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct{ yaml, want string }{
		"unset":           {"", DefaultAdvisorySigningKey},
		"empty":           {"advisories:\n  signing_key: \"\"\n", DefaultAdvisorySigningKey},
		"project URL":     {"advisories:\n  url: " + DefaultAdvisoryURL + "\n", DefaultAdvisorySigningKey},
		"padded URL":      {"advisories:\n  url: ' " + DefaultAdvisoryURL + " '\n", DefaultAdvisorySigningKey},
		"key override":    {"advisories:\n  signing_key: " + own + "\n", own},
		"own mirror":      {"advisories:\n  url: https://mirror.example/{version}/feed\n  signing_key: " + own + "\n", own},
		"project replica": {"advisories:\n  url: https://mirror.example/{version}/feed\n  signing_key: " + DefaultAdvisorySigningKey + "\n", DefaultAdvisorySigningKey},
	} {
		cfg, err := LoadBytes([]byte("hostname: test\n" + tc.yaml))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Advisories.SigningKey == "" || cfg.Advisories.SigningKey != tc.want {
			t.Errorf("%s: wrong advisory verification key", name)
		}
		for _, r := range Validate(cfg) {
			if strings.HasPrefix(r.Field, "advisories.") {
				t.Errorf("%s: %v", name, r)
			}
		}
	}
}

// Previously a custom URL without a key made no requests. It must still
// load on upgrade, including when a drop-in selects the mirror.
func TestAdvisoriesCustomMirrorWithoutKey(t *testing.T) {
	const mirror = "https://mirror.example/{version}/feed"
	const custom = "advisories:\n  url: " + mirror + "\n"
	for name, tc := range map[string]struct {
		main, fragment string
		disabled       bool
	}{
		"omitted key":      {main: custom},
		"empty key":        {main: custom + "  signing_key: ''\n"},
		"URL from drop-in": {main: "advisories:\n  url: " + DefaultAdvisoryURL + "\n", fragment: custom},
		"key cleared":      {main: custom + "  signing_key: " + strings.Repeat("ab", 32) + "\n", fragment: "advisories:\n  signing_key: null\n"},
		"disabled":         {main: custom + "  enabled: false\n", disabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.fragment != "" {
				if err := os.WriteFile(filepath.Join(dir, "10-mirror.yaml"), []byte(tc.fragment), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := LoadBytesWithDir([]byte("hostname: test\n"+tc.main), dir)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Advisories.URL != mirror || cfg.Advisories.SigningKey != "" {
				t.Error("custom URL without a key must keep its URL and have no verification key")
			}
			enabled := !tc.disabled
			if cfg.AdvisoriesEnabled() != enabled {
				t.Errorf("advisories enabled = %v, want %v", cfg.AdvisoriesEnabled(), enabled)
			}
			results := ValidateDaemonStartup(cfg)
			for _, r := range results {
				if r.Level == "error" {
					t.Errorf("upgrade blocked by %s: %s", r.Field, r.Message)
				}
			}
			if hasResult(results, "warn", "advisories.signing_key") != enabled {
				t.Errorf("expected a missing key warning only for enabled downloads, enabled=%v", enabled)
			}
		})
	}
}

func TestValidateAdvisories(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		url, key, age, field string
	}{
		"defaults":         {},
		"own mirror":       {url: "https://mirror.example/a/{version}/f.json.gz", key: key, age: "24h"},
		"plain http":       {url: "http://mirror.example/a/{version}/f.json.gz", field: "url"},
		"private address":  {url: "https://10.0.0.1/a/{version}/f.json.gz", field: "url"},
		"no version":       {url: "https://mirror.example/f.json.gz", field: "url"},
		"short key":        {key: "abcd", field: "signing_key"},
		"key not hex":      {key: strings.Repeat("zz", 32), field: "signing_key"},
		"age not duration": {age: "7 days", field: "max_age"},
		"age zero":         {age: "0s", field: "max_age"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{Hostname: "test"}
			cfg.Advisories.URL, cfg.Advisories.SigningKey, cfg.Advisories.MaxAge = tc.url, tc.key, tc.age
			var got []string
			for _, r := range Validate(cfg) {
				if strings.HasPrefix(r.Field, "advisories.") {
					got = append(got, r.Field)
				}
			}
			var want []string
			if tc.field != "" {
				want = []string{"advisories." + tc.field}
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("results = %v, want %v", got, want)
			}
		})
	}
}

func TestEgressWarnsWhenAdvisoryPortIsClosed(t *testing.T) {
	cfg := egressTestConfig([]int{53})
	cfg.Advisories.URL = DefaultAdvisoryURL
	assertWarnMentions(t, egressWarnings(cfg), "firewall.tcp_out", "advisories.url")
	cfg.Advisories.URL = " " + DefaultAdvisoryURL + " "
	assertWarnMentions(t, egressWarnings(cfg), "firewall.tcp_out", "advisories.url")
	off := false
	cfg.Advisories.Enabled = &off
	for _, w := range egressWarnings(cfg) {
		if strings.Contains(w.Message, "advisories.url") {
			t.Errorf("warned about a disabled download: %v", w)
		}
	}
}

func TestAdvisoryEgressNeedsMirrorKey(t *testing.T) {
	cfg := egressTestConfig([]int{53})
	cfg.Advisories.URL = "https://mirror.example:8443/{version}/feed"
	for _, w := range egressWarnings(cfg) {
		if strings.Contains(w.Message, "advisories.url") {
			t.Errorf("asked to open a port for a mirror the updater cannot contact: %v", w)
		}
	}
	cfg.Advisories.SigningKey = strings.Repeat("ab", 32)
	assertWarnMentions(t, egressWarnings(cfg), "firewall.tcp_out", "advisories.url", "8443")
}
