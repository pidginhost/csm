package main

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestDoctorNetBlockWindowWarning(t *testing.T) {
	cfg := validDoctorConfig()
	cfg.AutoResponse.NetBlockThreshold = config.DefaultNetBlockThreshold
	cfg.AutoResponse.NetBlockWindow = "720h"
	for _, enabled := range []bool{false, true} {
		cfg.AutoResponse.NetBlock = enabled
		checks, failed := doctorConfigValidation(cfg)
		if failed {
			t.Fatalf("netblock=%t: long window failed validation", enabled)
		}
		var warnings int
		for _, check := range checks {
			if check.Name != "config: auto_response.netblock_window" {
				continue
			}
			if check.Status != "warn" || !strings.HasPrefix(check.Message, "720h is longer than the 168h history admission keeps; admission counts blocked addresses over 168h") {
				t.Errorf("unexpected window diagnostic: %+v", check)
			}
			warnings++
		}
		if (!enabled && warnings != 0) || (enabled && warnings != 1) {
			t.Errorf("netblock=%t: got %d window warnings, want one only when enabled", enabled, warnings)
		}
	}
}
