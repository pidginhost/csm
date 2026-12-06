package config

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// An interval past the guaranteed history runs as that history, with a
// warning; it never fails validation, so old configs still start.
func TestPermBlockIntervalClampsToHistory(t *testing.T) {
	cfg := &Config{}
	for raw, want := range map[string]time.Duration{
		"": 24 * time.Hour, "bogus": 24 * time.Hour, "12h": 12 * time.Hour, "720h": admission.HistoryRetention,
	} {
		cfg.AutoResponse.PermBlockInterval = raw
		if got := cfg.PermBlockIntervalDuration(); got != want {
			t.Errorf("%q runs as %v, want %v", raw, got, want)
		}
	}
	cfg.AutoResponse.PermBlock, cfg.AutoResponse.PermBlockInterval = true, "720h"
	var warned bool
	for _, r := range validateWarnings(cfg) {
		if r.Field == "auto_response.permblock_interval" && r.Level == "warn" {
			warned = true
			if want := "720h is longer than the 168h history admission keeps"; !strings.HasPrefix(r.Message, want) {
				t.Errorf("warning %q, want prefix %q", r.Message, want)
			}
		}
	}
	if !warned {
		t.Fatal("no warning for an interval longer than the history")
	}
}
