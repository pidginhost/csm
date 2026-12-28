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
		"":      168 * time.Hour,
		"bogus": 168 * time.Hour,
		"0s":    168 * time.Hour,
		"-1h":   168 * time.Hour,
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

// Blocks of one address follow each other, so a count that does not fit in
// the interval never lengthens a block. It is a warning: such configs were
// accepted before and must still start.
func TestPermBlockUnreachableWarning(t *testing.T) {
	const prefix = "no address can reach the 30-day block"
	for _, tc := range []struct {
		name, body string
		want       string // part of the advice; "" is no warning
	}{
		{"defaults", "permblock: true", ""},
		{"disabled", "permblock: false\n  permblock_interval: 24h", ""},
		{"old default interval", "permblock: true\n  permblock_interval: 24h", "set permblock_interval above 96h"},
		{"at the edge", "permblock: true\n  permblock_interval: 96h", "set permblock_interval above 96h"},
		{"older path can still promote", "permblock: true\n  permblock_interval: 90h", "through admission"},
		{"fractional edge", "permblock: true\n  block_expiry: 1h1ns\n  permblock_interval: 4h4ns", "set permblock_interval above 4h0m0.000000004s"},
		{"one nanosecond to spare", "permblock: true\n  block_expiry: 1h1ns\n  permblock_interval: 4h5ns", ""},
		{"history edge", "permblock: true\n  block_expiry: 42h", "lower permblock_count or block_expiry"},
		{"just inside history", "permblock: true\n  block_expiry: 41h59m59.999999999s", ""},
		{"largest duration", "permblock: true\n  block_expiry: 9223372036854775807ns", "lower permblock_count or block_expiry"},
		{"past the edge", "permblock: true\n  permblock_interval: 97h", ""},
		{"short blocks", "permblock: true\n  permblock_interval: 24h\n  block_expiry: 90m", ""},
		{"minute blocks", "permblock: true\n  permblock_interval: 6h\n  block_expiry: 90m", "set permblock_interval above 6h"},
		{"longer than the history", "permblock: true\n  block_expiry: 48h", "lower permblock_count or block_expiry"},
		{"clamped interval", "permblock: true\n  block_expiry: 48h\n  permblock_interval: 720h", "lower permblock_count or block_expiry"},
		{"huge count", "permblock: true\n  permblock_count: 9000000000000000000", "lower permblock_count or block_expiry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte("hostname: test\nauto_response:\n  " + tc.body + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range ValidateDaemonStartup(cfg) {
				if r.Level == "error" {
					t.Errorf("startup rejected config: %v", r)
				}
				if r.Field == "auto_response.permblock_interval" && strings.Contains(r.Message, prefix) {
					got = append(got, r.Message)
				}
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected warning: %q", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("warnings = %q, want one with %q", got, tc.want)
			}
		})
	}
}

// The default settings let admission lengthen the block of an address that
// comes back each time its block ends.
func TestPermBlockDefaultsReachable(t *testing.T) {
	cfg, err := LoadBytes([]byte("hostname: test\nauto_response:\n  permblock: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	policy := admission.LongPolicy{Enabled: true, Count: cfg.AutoResponse.PermBlockCount, Interval: cfg.PermBlockIntervalDuration()}
	at := time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)
	var r admission.LongRecord
	for range policy.Count {
		r = r.Strike(at, policy, time.Time{})
		at = at.Add(cfg.BlockExpiryDuration() + 6*time.Hour)
	}
	if !r.Due(at, policy) {
		t.Fatalf("record %+v is not due after %d blocks", r, policy.Count)
	}
}
