package checks

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

const testCentralReason = "central-intel (locally corroborated)"

func centralBlockRequest(ip string) ApplyBlockRequest {
	return ApplyBlockRequest{
		IP: ip, EngineReason: testCentralReason, Reason: testCentralReason,
		TTL: 24 * time.Hour, Source: BlockSourceCentral, Entry: admission.EntryCentral,
	}
}

func TestApplyBlockCentralEarnsNoStrike(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)
	const ip = "203.0.113.60"
	for i := 0; i < 3; i++ {
		res, err := ApplyBlock(cfg, centralBlockRequest(ip))
		if err != nil || res.Outcome != firewall.BlockOutcomeLive {
			t.Fatalf("central block %d: outcome=%q err=%v", i, res.Outcome, err)
		}
		for _, f := range res.Findings {
			if f.Message != "AUTO-BLOCK: "+ip+" blocked (expires in 24h0m0s)" {
				t.Fatalf("central block %d raised %q", i, f.Message)
			}
		}
	}
	if strikes := loadPermBlockTracker(cfg.StatePath).IPs[ip]; len(strikes) != 0 {
		t.Fatalf("central-only blocks earned strikes: %v", strikes)
	}
	if len(blocker.promoted) != 0 {
		t.Fatalf("central-only blocks were lengthened: %v", blocker.promoted)
	}
	for _, row := range loadBlockState(cfg.StatePath).IPs {
		if got := row.ExpiresAt.Sub(row.BlockedAt); got != 24*time.Hour {
			t.Fatalf("central block row lasts %s, want 24h", got)
		}
	}
}

func TestApplyBlockCentralRecordsClaim(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	const ip = "203.0.113.61"
	if _, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil {
		t.Fatal(err)
	}
	state := loadBlockState(cfg.StatePath)
	if len(state.IPs) != 1 {
		t.Fatalf("tracker = %+v, want one row", state.IPs)
	}
	claims := loadCentralBlocks(cfg.StatePath)
	claim, ok := claims.IPs[ip]
	if !ok || claim.Reason != testCentralReason || !claim.BlockedAt.Equal(state.IPs[0].BlockedAt) ||
		!claim.ExpiresAt.Equal(state.IPs[0].ExpiresAt) || claim.Admission {
		t.Fatalf("claim = %+v (found %v), tracker row = %+v", claim, ok, state.IPs[0])
	}
	if !claims.only(state, time.Now())[ip] {
		t.Fatal("a fresh central block is not central-only")
	}
}

func TestApplyBlockLocalLeavesNoClaim(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	req := centralBlockRequest("203.0.113.62")
	req.Entry, req.Source = admission.EntryChallengeTimeout, BlockSourceChallenge
	if _, err := ApplyBlock(cfg, req); err != nil {
		t.Fatal(err)
	}
	if claims := loadCentralBlocks(cfg.StatePath); len(claims.IPs) != 0 {
		t.Fatalf("a local block left a central claim: %+v", claims.IPs)
	}
}

func TestApplyBlockCentralNoopLeavesNoClaim(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeNoop})
	if _, err := ApplyBlock(cfg, centralBlockRequest("203.0.113.63")); err != nil {
		t.Fatal(err)
	}
	if claims := loadCentralBlocks(cfg.StatePath); len(claims.IPs) != 0 {
		t.Fatalf("a central request over an existing block left a claim: %+v", claims.IPs)
	}
}

func TestNetblockIgnoresCentralOnlyBlocks(t *testing.T) {
	addresses := []string{"198.51.100.10", "198.51.100.20", "198.51.100.30"}
	run := func(t *testing.T, entry admission.Entry) []string {
		t.Helper()
		cfg := netblockWindowConfig(t)
		blocker := newNetblockBlocker()
		swapBlocker(t, blocker)
		t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
		for _, ip := range addresses {
			req := centralBlockRequest(ip)
			req.Entry = entry
			if _, err := ApplyBlock(cfg, req); err != nil {
				t.Fatal(err)
			}
		}
		if len(blocker.live) != len(addresses) {
			t.Fatalf("blocked = %v, want every address", blocker.live)
		}
		AutoBlockIPs(cfg, nil)
		history, err := loadNetblockHistory(cfg.StatePath)
		if err != nil {
			t.Fatal(err)
		}
		if entry == admission.EntryCentral && len(history.IPs) != 0 {
			t.Fatalf("central-only blocks entered netblock history: %v", history.IPs)
		}
		return blocker.subnets
	}
	if subnets := run(t, admission.EntryCentral); len(subnets) != 0 {
		t.Fatalf("central-only blocks escalated to %v", subnets)
	}
	if subnets := run(t, admission.EntryChallengeTimeout); len(subnets) != 1 || subnets[0] != "198.51.100.0/24" {
		t.Fatalf("control: local blocks escalated to %v, want the /24", subnets)
	}
}

func TestCentralBlocksIgnoresStaleClaim(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	const ip = "203.0.113.64"
	state := &blockState{IPs: []blockedIP{{IP: ip, Reason: testCentralReason, BlockedAt: now.Add(-time.Hour), ExpiresAt: now.Add(23 * time.Hour)}}}
	claims := &centralBlocks{IPs: map[string]centralBlock{
		ip:             {Reason: testCentralReason, BlockedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(22 * time.Hour)},
		"203.0.113.65": {Reason: testCentralReason, BlockedAt: now.Add(-time.Hour), ExpiresAt: now.Add(23 * time.Hour)},
	}}
	if only := claims.only(state, now); len(only) != 0 {
		t.Fatalf("stale claims counted as central-only: %v", only)
	}
	if err := saveCentralBlocks(dir, claims); err != nil {
		t.Fatal(err)
	}
	if kept := loadCentralBlocks(dir).IPs; len(kept) != 0 {
		t.Fatalf("stale claims survived a save: %+v", kept)
	}
}

func TestAutoBlockIPsDropsEndedClaims(t *testing.T) {
	cfg := netblockWindowConfig(t)
	cfg.AutoResponse.NetBlock = false
	blocker := newNetblockBlocker()
	swapBlocker(t, blocker)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	const ip = "203.0.113.69"
	if _, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil {
		t.Fatal(err)
	}
	delete(blocker.live, ip) // the kernel expired the block
	AutoBlockIPs(cfg, nil)
	if claims := loadCentralBlocks(cfg.StatePath); len(claims.IPs) != 0 {
		t.Fatalf("the claim of an ended block survived a cycle: %+v", claims.IPs)
	}
}

func TestCentralBlocksIgnoresExpiredClaim(t *testing.T) {
	now := time.Now()
	const ip = "203.0.113.66"
	blockedAt := now.Add(-25 * time.Hour)
	state := &blockState{IPs: []blockedIP{{IP: ip, BlockedAt: blockedAt, ExpiresAt: now.Add(-time.Hour)}}}
	claims := &centralBlocks{IPs: map[string]centralBlock{ip: {Reason: testCentralReason, BlockedAt: blockedAt, ExpiresAt: now.Add(-time.Hour)}}}
	if only := claims.only(state, now); only[ip] {
		t.Fatal("an expired claim counted as central-only")
	}
}

func TestCentralBlocksUnreadableCountsAsLocal(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)
	if err := os.WriteFile(filepath.Join(cfg.StatePath, centralBlocksFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if claims := loadCentralBlocks(cfg.StatePath); len(claims.IPs) != 0 {
		t.Fatalf("damaged claims file read as %+v", claims.IPs)
	}
	req := centralBlockRequest("203.0.113.67")
	req.Entry, req.Source = admission.EntryChallengeTimeout, BlockSourceChallenge
	if _, err := ApplyBlock(cfg, req); err != nil {
		t.Fatal(err)
	}
	if strikes := loadPermBlockTracker(cfg.StatePath).IPs[req.IP]; len(strikes) != 1 {
		t.Fatalf("a local block beside a damaged claims file earned %d strikes, want 1", len(strikes))
	}
	actions := AutoBlockIPs(cfg, []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.68", Message: "brute force"}})
	if len(blocker.calls) != 2 {
		t.Fatalf("scan blocking stopped beside a damaged claims file: calls=%+v actions=%+v", blocker.calls, actions)
	}
}
