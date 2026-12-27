package config

import (
	"testing"
	"time"
)

func TestEmailAVScanTimeoutMustBePositive(t *testing.T) {
	for value, wantBad := range map[string]bool{"0s": true, "0": true, "-5s": true, "45s": false, "": false} {
		cfg := &Config{}
		cfg.EmailAV.ScanTimeout = value
		if got := cfg.EmailAV.ScanTimeoutDuration(); got <= 0 || wantBad && got != 30*time.Second {
			t.Errorf("scan_timeout %q scans with timeout %v, want the default", value, got)
		}
		if got := hasResult(Validate(cfg), "warn", "email_av.scan_timeout"); got != wantBad {
			t.Errorf("scan_timeout %q: load warning = %v, want %v", value, got, wantBad)
		}
		if hasResult(Validate(cfg), "error", "email_av.scan_timeout") {
			t.Errorf("scan_timeout %q stops an existing config from loading", value)
		}
		if got := hasResult(ValidateDeepSection(cfg, "email_av"), "error", "email_av.scan_timeout"); got != wantBad {
			t.Errorf("scan_timeout %q: Settings save refused = %v, want %v", value, got, wantBad)
		}
	}
}
