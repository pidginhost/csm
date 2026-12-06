package checks

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

// The legacy repeat-offender tracker keeps its own history, so it counts
// over the configured window even past the admission history.
func TestPermBlockLimitsKeepsConfiguredInterval(t *testing.T) {
	cfg := &config.Config{}
	cfg.AutoResponse.PermBlockInterval = "720h"
	if _, interval := PermBlockLimits(cfg); interval != 720*time.Hour {
		t.Fatalf("legacy window is %v, want 720h", interval)
	}
}
