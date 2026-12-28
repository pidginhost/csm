package checks

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// setCustomerStanding gives the listed addresses customer standing.
func setCustomerStanding(t *testing.T, ips ...string) {
	t.Helper()
	prev := customerStanding.Load()
	SetCustomerStanding(func(ip string) bool { return slices.Contains(ips, ip) })
	t.Cleanup(func() { customerStanding.Store(prev) })
}

// repeatOffender returns a live config whose next block of ip is the one
// that reaches the repeat-offender count.
func repeatOffender(t *testing.T, ip string) (*config.Config, *engineLikeBlocker) {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	cfg.AutoResponse.BlockExpiry = "1h"
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	cfg.AutoResponse.PermBlockInterval = "24h"
	setAutoResponseLive(cfg)
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-2 * time.Hour)}}})
	blocker := &engineLikeBlocker{liveBlocked: map[string]bool{}}
	prev, list := getIPBlocker(), GetChallengeIPList()
	SetIPBlocker(blocker)
	SetChallengeIPList(nil)
	t.Cleanup(func() { SetIPBlocker(prev); SetChallengeIPList(list) })
	return cfg, blocker
}

// A customer's address keeps its ordinary block however often it is
// blocked. Its blocks still count, so an address that loses its standing is
// a repeat offender at once.
func TestRepeatOffenderBlockSparesCustomers(t *testing.T) {
	const ip = "198.51.100.43"
	for _, tc := range []struct {
		name     string
		customer string
		long     int
	}{
		{"stranger", "192.0.2.1", 1},
		{"customer", ip, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, blocker := repeatOffender(t, ip)
			setCustomerStanding(t, tc.customer)
			actions := AutoBlockIPs(cfg, []alert.Finding{{
				Check: "wp_login_bruteforce", SourceIP: ip, Message: "WordPress brute force from " + ip, Timestamp: time.Now(),
			}})
			if len(blocker.tempCalls) != 1 || blocker.tempCalls[0].timeout != time.Hour {
				t.Fatalf("ordinary blocks = %+v, want one of 1h", blocker.tempCalls)
			}
			if len(blocker.promotions) != tc.long {
				t.Fatalf("30-day blocks = %+v, want %d", blocker.promotions, tc.long)
			}
			notices := 0
			for _, a := range actions {
				if strings.Contains(a.Message, "AUTO-PERMBLOCK") {
					notices++
				}
			}
			if notices != tc.long {
				t.Fatalf("30-day notices = %d, want %d: %+v", notices, tc.long, actions)
			}
			tracker := loadPermBlockTracker(cfg.StatePath)
			if len(tracker.IPs[ip]) != 2 || len(tracker.LongEnds) != tc.long {
				t.Fatalf("tracker = %+v, want 2 strikes and %d long blocks", tracker, tc.long)
			}
		})
	}
}

// A local claim on a block central intelligence placed follows the same rule.
func TestClaimedCentralBlockSparesCustomers(t *testing.T) {
	const ip = "203.0.113.70"
	for _, customer := range []bool{false, true} {
		cfg, _ := claimSetup(t)
		if customer {
			setCustomerStanding(t, ip)
		}
		centralBlockOf(t, cfg, ip)
		savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{
			ip: {time.Now().Add(-3 * time.Hour), time.Now().Add(-2 * time.Hour)},
		}})
		AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
		wantLocal(t, cfg, ip, 3)
		if long := !loadPermBlockTracker(cfg.StatePath).LongEnds[ip].IsZero(); long == customer {
			t.Errorf("customer %v: 30-day block %v", customer, long)
		}
	}
}

// With default settings an address blocked again each time its block ends
// reaches the 30-day block.
func TestRepeatOffenderReachableWithDefaults(t *testing.T) {
	const ip = "198.51.100.44"
	cfg, err := config.LoadBytes([]byte("hostname: test\nauto_response:\n  permblock: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	count, interval := PermBlockLimits(cfg)
	at := time.Now().Add(-admission.LongLifetime)
	for i := 1; ; i++ {
		_, due, strikeErr := recordPermBlockStrike(dir, ip, count, interval, at, false)
		if strikeErr != nil {
			t.Fatal(strikeErr)
		}
		if due {
			return
		}
		if i > 10 {
			t.Fatalf("%d back-to-back blocks never qualified (count %d in %s)", i, count, interval)
		}
		// Detection takes a while after each block ends.
		at = at.Add(cfg.BlockExpiryDuration() + 6*time.Hour)
	}
}
