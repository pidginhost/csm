package checks

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// claimBlocker answers a second block of a blocked address with a no-op, as
// the real engine does.
type claimBlocker struct {
	*netblockBlocker
	promoted []string
}

func (b *claimBlocker) BlockIPOutcome(ip, _ string, _ time.Duration) (firewall.BlockOutcome, error) {
	if b.IsBlocked(ip) {
		return firewall.BlockOutcomeNoop, nil
	}
	b.live[ip] = struct{}{}
	return firewall.BlockOutcomeLive, nil
}

func (b *claimBlocker) LengthenBlockWithFindingID(ip, _, _ string, _ time.Duration) (firewall.BlockOutcome, error) {
	b.promoted = append(b.promoted, ip)
	return firewall.BlockOutcomeLive, nil
}

func claimSetup(t *testing.T) (*config.Config, *claimBlocker) {
	t.Helper()
	cfg := netblockWindowConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 3
	b := &claimBlocker{netblockBlocker: newNetblockBlocker()}
	swapBlocker(t, b)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	return cfg, b
}

func centralBlockOf(t *testing.T, cfg *config.Config, ip string) {
	t.Helper()
	res, err := ApplyBlock(cfg, centralBlockRequest(ip))
	if err != nil || res.Outcome != firewall.BlockOutcomeLive {
		t.Fatalf("central block of %s: outcome=%q err=%v", ip, res.Outcome, err)
	}
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok {
		t.Fatalf("central block of %s left no claim", ip)
	}
}

func wantLocal(t *testing.T, cfg *config.Config, ip string, strikes int) {
	t.Helper()
	if c, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; ok {
		t.Fatalf("%s is still central-only: %+v", ip, c)
	}
	if got := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); got != strikes {
		t.Fatalf("%s has %d strikes, want %d", ip, got, strikes)
	}
}

func TestLocalScanBlockClaimsCentralOnlyBlock(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.70"
	centralBlockOf(t, cfg, ip)
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	wantLocal(t, cfg, ip, 1)
}

func TestPendingLocalBlockClaimsCentralOnlyBlock(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.71"
	centralBlockOf(t, cfg, ip)
	state := loadBlockState(cfg.StatePath)
	state.Pending = append(state.Pending, pendingIP{IP: ip, Reason: "WAF attack from " + ip, Check: "waf_attack_blocked", Severity: alert.Critical, QueuedAt: time.Now()})
	saveBlockState(cfg.StatePath, state)
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 1)
}

func TestLocalClaimEarnsLengthening(t *testing.T) {
	cfg, b := claimSetup(t)
	cfg.AutoResponse.PermBlockCount = 2
	const ip = "203.0.113.72"
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-time.Hour)}}})
	centralBlockOf(t, cfg, ip)
	if len(b.promoted) != 0 {
		t.Fatalf("a central-only block was lengthened: %v", b.promoted)
	}
	earliest := time.Now().Add(admission.LongLifetime)
	actions := AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	latest := time.Now().Add(admission.LongLifetime)
	if len(b.promoted) != 1 || b.promoted[0] != ip {
		t.Fatalf("promoted = %v, want the claimed address", b.promoted)
	}
	if !slices.ContainsFunc(actions, func(f alert.Finding) bool {
		return f.Message == "AUTO-PERMBLOCK: "+ip+" block lengthened to 30 days (2 temp blocks)"
	}) {
		t.Fatalf("actions = %+v, want the lengthening notice", actions)
	}
	rows := loadBlockState(cfg.StatePath).IPs
	if len(rows) != 1 || rows[0].ExpiresAt.Before(earliest) || rows[0].ExpiresAt.After(latest) {
		t.Fatalf("tracker = %+v, want the row lengthened to 30 days", rows)
	}
	if match, ok := GetThreatDB().LookupMatch(ip); !ok || match.ExpiresAt.Before(earliest) || match.ExpiresAt.After(latest) {
		t.Fatalf("threat row = %+v (found %v), want it lengthened to 30 days", match, ok)
	}
	wantLocal(t, cfg, ip, 2)
}

func TestDryRunClaimLengthensNothing(t *testing.T) {
	cfg, b := claimSetup(t)
	cfg.AutoResponse.PermBlockCount = 2
	const ip = "203.0.113.77"
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-time.Hour)}}})
	centralBlockOf(t, cfg, ip)
	dryRun := true
	cfg.AutoResponse.DryRun = &dryRun
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	if len(b.promoted) != 0 {
		t.Fatalf("dry run lengthened %v", b.promoted)
	}
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok {
		t.Fatal("dry run claimed the central block")
	}
	if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 1 {
		t.Fatalf("dry run left %d strikes, want the original strike", n)
	}
}

func TestChallengeTimeoutClaimsCentralOnlyBlock(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.73"
	centralBlockOf(t, cfg, ip)
	req := centralBlockRequest(ip)
	req.Entry, req.Source, req.EngineReason, req.Reason = admission.EntryChallengeTimeout, BlockSourceChallenge, "CSM challenge-timeout: wp brute", "challenge timeout"
	res, err := ApplyBlock(cfg, req)
	if err != nil || res.Outcome != firewall.BlockOutcomeNoop {
		t.Fatalf("timeout over a central block: outcome=%q err=%v", res.Outcome, err)
	}
	wantLocal(t, cfg, ip, 1)
}

func TestAdmissionTakenLocalClaimsCentralOnlyBlock(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		cfg, _ := claimSetup(t)
		const ip = "203.0.113.74"
		centralBlockOf(t, cfg, ip)
		fake := &fakeAdmission{executes: true, lease: 48 * time.Hour}
		if !accepted {
			fake.respondErr = &admission.Error{Reason: admission.ReasonInvalid, Detail: "refused"}
		}
		prev := getResponseAdmission()
		SetResponseAdmission(fake)
		req := centralBlockRequest(ip)
		req.Entry, req.Source, req.TTL = admission.EntryIncident, BlockSourceIncident, time.Hour
		_, err := ApplyBlock(cfg, req)
		SetResponseAdmission(prev)
		if !errors.Is(err, ErrBlockTakenByAdmission) {
			t.Fatalf("accepted=%v: err = %v, want the block left to admission", accepted, err)
		}
		if accepted {
			wantLocal(t, cfg, ip, 1)
			continue
		}
		if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok {
			t.Fatal("a request admission refused claimed the central block")
		}
	}
}

func TestNetblockCountsClaimedCentralBlock(t *testing.T) {
	cfg, b := claimSetup(t)
	addrs := []string{"198.51.100.40", "198.51.100.41", "198.51.100.42"}
	for _, ip := range addrs {
		centralBlockOf(t, cfg, ip)
	}
	AutoBlockIPs(cfg, nil)
	if len(b.subnets) != 0 {
		t.Fatalf("central-only blocks escalated to %v", b.subnets)
	}
	var local []alert.Finding
	for _, ip := range addrs {
		local = append(local, wafFinding(ip))
	}
	AutoBlockIPs(cfg, local)
	if len(b.subnets) != 1 || b.subnets[0] != "198.51.100.0/24" {
		t.Fatalf("subnets = %v, want the /24 once local detections claimed its blocks", b.subnets)
	}
}

func TestSameFindingLocalAndCentralStrikeOnce(t *testing.T) {
	t.Run("central first", func(t *testing.T) {
		cfg, _ := claimSetup(t)
		const ip = "203.0.113.75"
		centralBlockOf(t, cfg, ip)
		AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
		wantLocal(t, cfg, ip, 1)
	})
	t.Run("local first", func(t *testing.T) {
		cfg, _ := claimSetup(t)
		const ip = "203.0.113.76"
		AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
		if res, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil || res.Outcome != firewall.BlockOutcomeNoop {
			t.Fatalf("central request over a local block: outcome=%q err=%v", res.Outcome, err)
		}
		wantLocal(t, cfg, ip, 1)
	})
}
