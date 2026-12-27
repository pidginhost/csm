package daemon

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// phpMyAdmin and the Joomla administrator send all their work to the script
// that also takes the password, so only a volume no person reaches acts.
func TestAdminPanelWorkIsNotABruteForce(t *testing.T) {
	defer resetAccessLogTrackerState()
	for _, uri := range []string{"/phpmyadmin/index.php?route=/lint", "/phpmyadmin/index.php", "/pma/",
		"/administrator/index.php?option=com_content&view=articles", "/administrator/index.php?option=com_login"} {
		if got := postsFinding(uri, 99); len(got) != 0 {
			t.Errorf("99 POST %s: %v, want none", uri, got)
		}
		// Both applications accept credentials on any of these addresses.
		if got := postsFinding(uri, 100); got["admin_panel_bruteforce"] != 1 {
			t.Errorf("100 POST %s: %v, want one admin_panel_bruteforce", uri, got)
		}
	}
	for _, uri := range []string{"/wp-login.php", "/wp-login%2Ephp"} {
		if got := postsFinding(uri, 10); got["wp_login_bruteforce"] != 1 {
			t.Errorf("10 POST %s: %v, want one wp_login_bruteforce", uri, got)
		}
	}
}

// Neither group nor any spelling of a front controller buys a second count.
func TestAdminPanelSpellingsShareOneCount(t *testing.T) {
	resetAccessLogTrackerState()
	defer resetAccessLogTrackerState()
	uris := []string{"/phpmyadmin/index.php?route=/sql", "/phpmyadmin/%69ndex.php", "/pma//", "/administrator/x/../index.php", "/site/administrator/?option=com_users"}
	got := map[string]int{}
	for i := range 100 {
		for _, uri := range []string{uris[i%len(uris)], "/wp-login.php"} {
			if i >= 9 && uri == "/wp-login.php" {
				continue // nine login posts stay below the login limit
			}
			for _, f := range parseAccessLogBruteForce(makeAccessLogLine("2001:db8::5", "POST", uri), &config.Config{}) {
				got[f.Check]++
			}
		}
	}
	if len(got) != 1 || got["admin_panel_bruteforce"] != 1 {
		t.Fatalf("100 mixed posts: %v, want one admin_panel_bruteforce", got)
	}
}

// The response to a flood of front controller posts: a challenge where one is
// served, else a block; and a challenged address cannot buy endless guessing
// by ignoring the page or by passing it once.
func TestAdminPanelFloodResponse(t *testing.T) {
	const ip = "203.0.113.5"
	for name, tc := range map[string]struct {
		enabled, served, passes bool
	}{
		"challenge off":                 {false, false, false},
		"challenge listener not served": {true, false, false},
		"challenge ignored":             {true, true, false},
		"challenge passed":              {true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				resetAccessLogTrackerState()
				defer resetAccessLogTrackerState()
				cfg, blocker := applyWiringSetup(t)
				cfg.Challenge.Enabled = tc.enabled
				d := New(cfg, nil, nil, "")
				previous := checks.GetChallengeIPList()
				t.Cleanup(func() { checks.SetChallengeIPList(previous) })
				checks.SetChallengeIPList(nil)
				if tc.served {
					d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
					checks.SetChallengeIPList(d.ipList)
				}
				post := func(n int) {
					for range n {
						if out := parseAccessLogBruteForce(makeAccessLogLine(ip, "POST", "/phpmyadmin/index.php?route=/sql"), cfg); len(out) > 0 {
							checks.ChallengeThenBlock(cfg, out)
						}
						time.Sleep(2 * time.Second)
					}
				}
				post(100)
				if !tc.served {
					if len(blocker.calls) != 1 || blocker.calls[0].ip != ip {
						t.Fatalf("blocks = %+v, want %s blocked at once", blocker.calls, ip)
					}
					return
				}
				if !d.ipList.Contains(ip) || len(blocker.calls) != 0 {
					t.Fatalf("listed %v, blocks %+v, want a challenge only", d.ipList.Contains(ip), blocker.calls)
				}
				if tc.passes {
					d.ipList.MarkPassed(ip)
					post(5 * 60) // ten minutes: the pass holds
					if d.ipList.Contains(ip) {
						t.Fatal("challenged again right after passing")
					}
					post(30 * 30)
					if !d.ipList.Contains(ip) || len(blocker.calls) != 0 {
						t.Fatalf("listed %v, blocks %+v, want a new challenge for an address that never stopped", d.ipList.Contains(ip), blocker.calls)
					}
					return
				}
				post(31 * 30)
				d.escalateExpiredChallenges(time.Hour)
				if len(blocker.calls) != 1 || blocker.calls[0].ip != ip {
					t.Fatalf("blocks = %+v, want the ignored challenge to end in one", blocker.calls)
				}
			})
		})
	}
}

// A listing earned through a proxy expires without a block. An address must
// not be able to flood the panel directly behind it.
func TestProxiedListingDoesNotShelterAdminPanelFlood(t *testing.T) {
	const ip = "203.0.113.5"
	synctest.Test(t, func(t *testing.T) {
		resetAccessLogTrackerState()
		defer resetAccessLogTrackerState()
		cfg, blocker := applyWiringSetup(t)
		cfg.Challenge.Enabled = true
		d := New(cfg, nil, nil, "")
		previous := checks.GetChallengeIPList()
		t.Cleanup(func() { checks.SetChallengeIPList(previous) })
		d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
		checks.SetChallengeIPList(d.ipList)

		checks.ChallengeThenBlock(cfg, []alert.Finding{{
			Severity: alert.Critical, Check: "wp_login_bruteforce", Message: "forwarded", SourceIP: ip, ProxiedClient: true, Timestamp: time.Now(),
		}})
		if !d.ipList.Contains(ip) {
			t.Fatal("the proxied finding did not list the address")
		}
		time.Sleep(25 * time.Minute)
		for range 100 {
			if out := parseAccessLogBruteForce(makeAccessLogLine(ip, "POST", "/phpmyadmin/index.php"), cfg); len(out) > 0 {
				checks.ChallengeThenBlock(cfg, out)
			}
			time.Sleep(time.Second)
		}
		time.Sleep(checks.ChallengeDuration)
		d.escalateExpiredChallenges(time.Hour)
		if len(blocker.calls) != 1 || blocker.calls[0].ip != ip {
			t.Fatalf("blocks = %+v, want %s blocked by the challenge timeout", blocker.calls, ip)
		}
	})
}
