package config

import (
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
	off := false
	cfg.Advisories.Enabled = &off
	for _, w := range egressWarnings(cfg) {
		if strings.Contains(w.Message, "advisories.url") {
			t.Errorf("warned about a disabled download: %v", w)
		}
	}
}
