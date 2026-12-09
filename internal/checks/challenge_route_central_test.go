package checks

import (
	"path/filepath"
	"testing"
	"testing/synctest"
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
	cfg := liveAutoBlockConfig(t)
	blocker := withBlocker(t)
	cfg.Challenge.Enabled = true
	const ip = "203.0.113.44"
	list.AddCentral(ip, "central-intel", 6*time.Hour)
	actions, blocks := ChallengeThenBlock(cfg, []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: ip, Message: "brute force"}})
	if len(actions) != 1 || actions[0].Check != "challenge_route" || actions[0].SourceIP != ip {
		t.Fatalf("a local detection was not routed over a central-only challenge: %+v", actions)
	}
	if len(blocks) != 0 || len(blocker.blocked) != 0 {
		t.Fatalf("local challenge immediately blocked the address: %+v, %v", blocks, blocker.blocked)
	}
	if !list.Contains(ip) || list.CentralOnly(ip) {
		t.Fatalf("the challenge is not local after routing: listed=%v centralOnly=%v", list.Contains(ip), list.CentralOnly(ip))
	}
}

func TestChallengeRouteCentralTimeoutUsesLocalEvidence(t *testing.T) {
	const ip = "2001:db8::44"
	for _, first := range []string{"direct", "forwarded", "claimed bot"} {
		t.Run(first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				list := routeWithRealList(t)
				cfg := &config.Config{}
				cfg.Challenge.Enabled = true
				list.AddCentral("2001:db8:0:0:0:0:0:44", "central-intel", 6*time.Hour)
				direct := alert.Finding{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: ip, Message: "direct", Timestamp: time.Now()}
				findings := []alert.Finding{direct}
				switch first {
				case "forwarded":
					findings = append([]alert.Finding{{Check: "wp_user_enumeration", SourceIP: ip, ProxiedClient: true}}, findings...)
				case "claimed bot":
					findings = append([]alert.Finding{{Check: "http_claimed_bot_unverified", SourceIP: ip}}, findings...)
				}
				if actions := ChallengeRouteIPs(cfg, findings); len(actions) != 1 || list.Count() != 1 {
					t.Fatalf("got %d actions and %d entries, want one local challenge", len(actions), list.Count())
				}
				time.Sleep(ChallengeDuration + time.Second)
				expired := list.ExpiredEntries()
				if len(expired) != 1 || expired[0].IP != ip || expired[0].Check != direct.Check || expired[0].FindingID != alert.FindingID(direct) {
					t.Fatalf("timeout = %+v, want the direct finding", expired)
				}
			})
		})
	}
}

func TestAutoBlockDoesNotSkipLocalResponseForCentralChallenge(t *testing.T) {
	const ip = "192.0.2.23"
	cfg := liveAutoBlockConfig(t)
	cfg.Challenge.Enabled = true
	blocker := withBlocker(t)
	list := routeWithRealList(t)
	list.AddCentral(ip, "central-intel", time.Hour)
	AutoBlockIPs(cfg, []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: ip}})
	if len(blocker.blocked) != 1 || blocker.blocked[0] != ip {
		t.Fatalf("blocks = %v, want the local response for %s", blocker.blocked, ip)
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

// An expiry sweep can remove a listed address before a second lookup reads
// its origin. Routing still owes the new detection its own challenge.
type sweptCentralList struct{ *challenge.IPList }

func (l sweptCentralList) Contains(ip string) bool {
	listed := l.IPList.Contains(ip)
	l.ExpiredEntries()
	return listed
}

func TestChallengeRouteDuringCentralExpiry(t *testing.T) {
	list := routeWithRealList(t)
	SetChallengeIPList(sweptCentralList{list})
	const ip = "192.0.2.45"
	list.AddCentral(ip, "central-intel", -time.Second)
	cfg := &config.Config{}
	cfg.Challenge.Enabled = true
	actions := ChallengeRouteIPs(cfg, []alert.Finding{{Check: "wp_login_bruteforce", SourceIP: ip}})
	if len(actions) != 1 || !list.Contains(ip) || list.CentralOnly(ip) {
		t.Fatalf("got %d actions, listed %t, central %t", len(actions), list.Contains(ip), list.CentralOnly(ip))
	}
}

type originAwareList struct {
	mockIPList
	centralIP string
}

func (l *originAwareList) CentralOnly(ip string) bool { return ip == l.centralIP }
func (l *originAwareList) Add(ip, reason string, duration time.Duration) {
	l.mockIPList.Add(ip, reason, duration)
	if l.centralIP == ip {
		l.centralIP = ""
	}
}

func TestChallengeRouteUsesOptionalOrigin(t *testing.T) {
	const ip = "203.0.113.46"
	list := &originAwareList{mockIPList: mockIPList{ips: map[string]bool{ip: true}}, centralIP: ip}
	withChallengeList(t, list)
	cfg := &config.Config{}
	cfg.Challenge.Enabled = true
	findings := []alert.Finding{{Check: "wp_login_bruteforce", SourceIP: ip}}
	if actions := ChallengeRouteIPs(cfg, findings); len(actions) != 1 || list.CentralOnly(ip) {
		t.Fatalf("got %d actions, central %t, want one local route", len(actions), list.CentralOnly(ip))
	}
	if actions := ChallengeRouteIPs(cfg, findings); len(actions) != 0 {
		t.Fatalf("got %d duplicate local routes", len(actions))
	}
}
