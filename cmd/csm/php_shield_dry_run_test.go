package main

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/health"
)

// Dry run leaves a plugin added later switched off by the pin, and leaves a
// reported override in place.
func TestShieldDoctorWarnsInDryRun(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, true
	withShieldPin(t, []string{"/home"}, nil)
	if _, _, err := writePHPShieldIniFiles([]string{"/home"}); err != nil {
		t.Fatal(err)
	}
	snap := &health.Snapshot{PHPShieldOff: []string{"/home/alice/public_html/.user.ini"}}
	for _, dry := range []*bool{nil, new(true), new(false)} {
		cfg.AutoResponse.DryRun = dry
		held := dry == nil || *dry
		pins := phpShieldPinDoctorChecks(cfg)
		if len(pins) != 1 || (pins[0].Status == "warn") != held || strings.Contains(pins[0].Fix, "dry_run") != held {
			t.Errorf("dry run %t: pins = %+v", held, pins)
		}
		coverage := phpShieldCoverageDoctorChecks(cfg, snap)
		if len(coverage) != 1 || strings.Contains(coverage[0].Fix, "dry_run") != held {
			t.Errorf("dry run %t: coverage = %+v", held, coverage)
		}
	}
}
