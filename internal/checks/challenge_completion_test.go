package checks

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func TestAdminPanelChallengePassedBeforeBlockStage(t *testing.T) {
	const ip = "203.0.113.61"
	list := routeWithRealList(t)
	cfg := liveAutoBlockConfig(t)
	blocker := withBlocker(t)
	cfg.Challenge.Enabled = true
	for _, listed := range []bool{false, true} {
		want := 1
		if listed {
			want = 0
			list.Add(ip, "earlier", time.Hour)
		}
		findings := []alert.Finding{{Check: "admin_panel_bruteforce", Severity: alert.Critical, SourceIP: ip, Timestamp: time.Now()}}
		actions := ChallengeRouteIPs(cfg, findings)
		if len(actions) != want || !list.MarkPassed(ip) {
			t.Fatalf("listed %v, routes %+v, want one pending challenge", listed, actions)
		}
		if blocks := AutoBlockIPs(cfg, findings); len(blocks) != 0 || len(blocker.blocked) != 0 {
			t.Fatalf("listed %v, pass followed by blocks %+v, calls %v", listed, blocks, blocker.blocked)
		}
	}
}
