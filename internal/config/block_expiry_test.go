package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
)

func TestNetBlockWindowClampedToRetention(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enabled  bool
		window   string
		want     string
		warnings int
	}{
		{"enabled above limit", true, "720h", admission.HistoryRetention.String(), 1},
		{"disabled above limit", false, "720h", admission.HistoryRetention.String(), 0},
		{"enabled at limit", true, "168h", "168h0m0s", 0},
		{"enabled below limit", true, "24h", "24h0m0s", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(fmt.Sprintf("hostname: test\nauto_response:\n  netblock: %t\n  netblock_window: %s\n", tc.enabled, tc.window)))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.NetBlockWindowDuration().String(); got != tc.want {
				t.Errorf("%s runs as %s, want %s", tc.window, got, tc.want)
			}
			warnings := 0
			for _, r := range Validate(cfg) {
				if r.Level == "error" {
					t.Errorf("config rejected: %v", r)
				}
				if r.Field == "auto_response.netblock_window" && r.Level == "warn" {
					warnings++
					if want := fmt.Sprintf("%s is longer than the %dh history admission keeps", tc.window, int(admission.HistoryRetention.Hours())); !strings.HasPrefix(r.Message, want) {
						t.Errorf("warning %q, want prefix %q", r.Message, want)
					}
				}
			}
			if warnings != tc.warnings {
				t.Errorf("got %d window warnings, want %d", warnings, tc.warnings)
			}
			if cfg.AutoResponse.NetBlockWindow != tc.window {
				t.Errorf("configured window = %q, want %q", cfg.AutoResponse.NetBlockWindow, tc.window)
			}
		})
	}

	// Invalid windows still fail validation, and the accessor never runs them as zero.
	for _, raw := range []string{"bogus", "0s", "-1h"} {
		cfg := &Config{}
		cfg.AutoResponse.NetBlock = true
		cfg.AutoResponse.NetBlockWindow = raw
		if !hasResult(Validate(cfg), "error", "auto_response.netblock_window") {
			t.Errorf("%q passed validation", raw)
		}
		if got := cfg.NetBlockWindowDuration().String(); got != "168h0m0s" {
			t.Errorf("%q runs as %s, want the default", raw, got)
		}
	}
}
