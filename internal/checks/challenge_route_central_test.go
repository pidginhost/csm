package checks

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/config"
)

func routeWithRealList(t *testing.T) *challenge.IPList {
	t.Helper()
	prev := challengeIPList
	t.Cleanup(func() { SetChallengeIPList(prev) })
	list := challenge.NewIPList(filepath.Join(t.TempDir(), "challenge.txt"))
	SetChallengeIPList(list)
	return list
}

func TestChallengeRouteUpgradesCentralOnlyChallenge(t *testing.T) {
	list := routeWithRealList(t)
	cfg := &config.Config{}
	cfg.Challenge.Enabled = true
	const ip = "203.0.113.44"
	list.AddCentral(ip, "central-intel", 6*time.Hour)
	actions := ChallengeRouteIPs(cfg, []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: ip, Message: "brute force"}})
	if len(actions) != 1 || actions[0].Check != "challenge_route" || actions[0].SourceIP != ip {
		t.Fatalf("a local detection was not routed over a central-only challenge: %+v", actions)
	}
	if !list.Contains(ip) || list.CentralOnly(ip) {
		t.Fatalf("the challenge is not local after routing: listed=%v centralOnly=%v", list.Contains(ip), list.CentralOnly(ip))
	}
}

func TestChallengeRouteSkipsLocalChallenge(t *testing.T) {
	list := routeWithRealList(t)
	cfg := &config.Config{}
	cfg.Challenge.Enabled = true
	const ip = "203.0.113.45"
	list.Add(ip, "local brute force", time.Hour)
	if actions := ChallengeRouteIPs(cfg, []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: ip, Message: "brute force"}}); len(actions) != 0 {
		t.Fatalf("an address already challenged locally was routed again: %+v", actions)
	}
}
