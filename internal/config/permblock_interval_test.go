package config

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestPermBlockIntervalClampsToHistory(t *testing.T) {
	cfg := &Config{}
	for raw, want := range map[string]time.Duration{
		"":      24 * time.Hour,
		"bogus": 24 * time.Hour,
		"0s":    24 * time.Hour,
		"-1h":   24 * time.Hour,
		"12h":   12 * time.Hour,
		"168h":  168 * time.Hour,
		"720h":  admission.HistoryRetention,
	} {
		cfg.AutoResponse.PermBlockInterval = raw
		if got := cfg.PermBlockIntervalDuration(); got != want {
			t.Errorf("%q runs as %v, want %v", raw, got, want)
		}
	}
}

func TestPermBlockIntervalStartupWarning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enabled  bool
		interval string
		warnings int
	}{
		{"disabled above limit", false, "720h", 0},
		{"enabled at limit", true, "168h", 0},
		{"enabled above limit", true, "720h", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fmt.Sprintf("hostname: test\nauto_response:\n  permblock: %t\n  permblock_interval: %s\n", tc.enabled, tc.interval)
			cfg, err := LoadBytes([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			warnings := 0
			for _, r := range ValidateDaemonStartup(cfg) {
				if r.Level == "error" {
					t.Errorf("startup rejected config: %v", r)
				}
				if r.Field == "auto_response.permblock_interval" && r.Level == "warn" {
					warnings++
					if want := tc.interval + " is longer than the 168h history admission keeps"; !strings.HasPrefix(r.Message, want) {
						t.Errorf("warning %q, want prefix %q", r.Message, want)
					}
				}
			}
			if warnings != tc.warnings {
				t.Errorf("got %d interval warnings, want %d", warnings, tc.warnings)
			}
			if got := cfg.AutoResponse.PermBlockInterval; got != tc.interval {
				t.Errorf("configured interval = %q, want %q", got, tc.interval)
			}
		})
	}
}
