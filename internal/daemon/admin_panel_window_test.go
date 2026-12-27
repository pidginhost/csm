package daemon

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

func TestAdminPanelCooldownKeepsSlidingWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetAccessLogTrackerState()
		defer resetAccessLogTrackerState()
		line := makeAccessLogLine("203.0.113.9", "POST", "/administrator/index.php")
		post := func(n int) int {
			hits := 0
			for range n {
				hits += countChecks(parseAccessLogBruteForce(line, &config.Config{}), "admin_panel_bruteforce")
			}
			return hits
		}
		if n := post(100); n != 1 {
			t.Fatalf("initial alerts = %d, want one", n)
		}
		time.Sleep(29 * time.Minute)
		if n := post(99); n != 0 {
			t.Fatalf("alerts during cooldown = %d, want none", n)
		}
		time.Sleep(time.Minute)
		if n := post(1); n != 1 {
			t.Fatalf("alerts on 100th recent POST = %d, want one", n)
		}
	})
}
