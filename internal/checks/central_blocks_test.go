package checks

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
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
	claims.prune(state, time.Now())
	if _, held := claims.IPs[ip]; !held {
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
	claims.prune(state, now)
	if only := claims.IPs; len(only) != 0 {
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
	claims.prune(state, now)
	if _, held := claims.IPs[ip]; held {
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

// failingClaimsOS fails reads of the claims file while failing is set.
type failingClaimsOS struct {
	OS
	failing *atomic.Bool
}

func (f failingClaimsOS) ReadFile(name string) ([]byte, error) {
	if f.failing.Load() && filepath.Base(name) == centralBlocksFile {
		return nil, syscall.EIO
	}
	return f.OS.ReadFile(name)
}

func TestCentralClaimsSurviveFailedRead(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	var failing atomic.Bool
	withMockOS(t, failingClaimsOS{OS: osFS, failing: &failing})
	const held, next = "203.0.113.73", "203.0.113.74"
	if _, err := ApplyBlock(cfg, centralBlockRequest(held)); err != nil {
		t.Fatal(err)
	}
	failing.Store(true)
	if _, err := ApplyBlock(cfg, centralBlockRequest(next)); err == nil {
		t.Fatal("a claim was saved over an unread claims file")
	}
	failing.Store(false)
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[held]; !ok {
		t.Fatal("a failed read erased an earlier central claim")
	}
}

func TestCentralClaimRequiresStandingTrackerRow(t *testing.T) {
	now := time.Now()
	const ip = "203.0.113.70"
	start := now.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		rows []blockedIP
	}{
		{"expired row", []blockedIP{{IP: ip, BlockedAt: start, ExpiresAt: now}}},
		{"replaced row", []blockedIP{
			{IP: ip, BlockedAt: start, ExpiresAt: now.Add(time.Hour)},
			{IP: ip, BlockedAt: now, ExpiresAt: now.Add(time.Hour)},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cb := &centralBlocks{IPs: map[string]centralBlock{ip: {BlockedAt: start, ExpiresAt: now.Add(time.Hour)}}}
			cb.prune(&blockState{IPs: tc.rows}, now)
			if len(cb.IPs) != 0 || !cb.dirty {
				t.Fatalf("ended claim survived: %+v", cb)
			}
		})
	}
}

func TestNetblockCentralAddressSpellings(t *testing.T) {
	cfg := netblockWindowConfig(t)
	b := newNetblockBlocker()
	swapBlocker(t, b)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	for raw, canonical := range map[string]string{
		"::ffff:192.0.2.10":     "192.0.2.10",
		"2001:0db8:0:0:0:0:0:a": "2001:db8::a",
	} {
		if _, err := ApplyBlock(cfg, centralBlockRequest(raw)); err != nil {
			t.Fatal(err)
		}
		// The kernel lists an address in canonical form.
		delete(b.live, raw)
		b.live[canonical] = struct{}{}
	}
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || len(h.IPs) != 0 {
		t.Fatalf("history after central blocks = %+v, %v", h, err)
	}
}

func TestApplyBlockPrunesAbandonedCentralClaims(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	now := time.Now()
	const abandoned = "203.0.113.71"
	cb := &centralBlocks{IPs: map[string]centralBlock{abandoned: {BlockedAt: now, ExpiresAt: now.Add(time.Hour)}}}
	if err := saveCentralBlocks(cfg.StatePath, cb); err != nil {
		t.Fatal(err)
	}
	const fresh = "203.0.113.72"
	if _, err := ApplyBlock(cfg, centralBlockRequest(fresh)); err != nil {
		t.Fatal(err)
	}
	kept := loadCentralBlocks(cfg.StatePath).IPs
	if _, ok := kept[fresh]; !ok || len(kept) != 1 {
		t.Fatalf("claims = %+v, want only the newly applied block", kept)
	}
}

func TestCentralClaimsRejectPartialFile(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"ips":{"192.0.2.1":{"blocked_at":"2026-01-01T10:00:00Z","expires_at":"2026-01-02T10:00:00Z"},"192.0.2.2":null}}`)
	if err := os.WriteFile(filepath.Join(dir, centralBlocksFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadCentralBlocks(dir).IPs; len(got) != 0 {
		t.Fatalf("partially damaged file supplied ownership: %v", got)
	}
}

func TestNetblockReplacementDoesNotInheritCentralClaim(t *testing.T) {
	cfg := netblockWindowConfig(t)
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	swapBlocker(t, b)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	const ip = "192.0.2.80"
	req := centralBlockRequest(ip)
	req.FindingID = "central-evidence"
	if _, err := ApplyBlock(cfg, req); err != nil {
		t.Fatal(err)
	}
	// The operator replaced the block between scans. Membership alone
	// cannot distinguish it from the block that used to hold the address.
	replaced := time.Now()
	setAutoBlockNow(t, replaced)
	b.rows = []firewall.BlockedEntry{{IP: ip, Reason: "operator block", BlockedAt: replaced}}
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || !h.IPs[ip].Equal(replaced) {
		t.Fatalf("replacement block history = %+v, %v", h, err)
	}
	if len(loadCentralBlocks(cfg.StatePath).IPs) != 0 {
		t.Fatal("operator block retained central ownership")
	}
}

func TestFlushRemovesCentralClaims(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	if _, err := ApplyBlock(cfg, centralBlockRequest("192.0.2.81")); err != nil {
		t.Fatal(err)
	}
	if err := flushAutoBlockStateForTest(t, cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if len(loadCentralBlocks(cfg.StatePath).IPs) != 0 {
		t.Fatal("flushed block retained central ownership")
	}
}

func TestAdmissionReplacementWithSameReasonCountsAsLocal(t *testing.T) {
	cfg := netblockWindowConfig(t)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	now := time.Now()
	setAutoBlockNow(t, now)
	const ip = "192.0.2.82"
	central := AdmissionBlock{IP: ip, Reason: "CSM auto-block: ssh_brute", BlockedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), CentralOnly: true}
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	swapBlocker(t, b)
	RecordAdmissionBlocks(cfg, []AdmissionBlock{central})
	b.live[ip] = struct{}{}
	b.rows = []firewall.BlockedEntry{{IP: ip, ActionID: "original", Reason: central.Reason, BlockedAt: central.BlockedAt, ExpiresAt: central.ExpiresAt}}
	AutoBlockIPs(cfg, nil)
	if _, held := loadCentralBlocks(cfg.StatePath).IPs[ip]; !held {
		t.Fatal("standing admission block lost its claim")
	}
	b.rows[0].ActionID = "replacement"
	b.rows[0].BlockedAt = now
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || !h.IPs[ip].Equal(now) {
		t.Fatalf("replacement with same reason: history %+v, error %v", h, err)
	}
}

func TestAdmissionClaimsFollowBlockStartAcrossDeliveries(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	now := time.Now()
	const ip = "192.0.2.84"
	local := AdmissionBlock{IP: ip, BlockedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	central := local
	central.BlockedAt, central.CentralOnly = now, true
	for _, blocks := range [][]AdmissionBlock{{local, central}, {central, local}} {
		cfg.StatePath = t.TempDir()
		for _, block := range blocks {
			if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{block}); len(got) != 1 {
				t.Errorf("distinct applied block skipped: %+v", block)
			}
		}
		claims := loadCentralBlocks(cfg.StatePath)
		claims.prune(loadBlockState(cfg.StatePath), now)
		if got := claims.IPs[ip]; !got.Admission || !got.BlockedAt.Equal(now) {
			t.Fatalf("newest block lost ownership: %+v", got)
		}
	}
}

func TestCentralClaimPrecedesTrackerCommit(t *testing.T) {
	cfg := pendingTestConfig(t)
	applyBlockTestSetup(t, &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive})
	const ip = "192.0.2.85"
	previous := persistAutoBlockState
	t.Cleanup(func() { persistAutoBlockState = previous })
	called := false
	persistAutoBlockState = func(path string, state *blockState) error {
		called = true
		claims := loadCentralBlocks(path)
		claims.prune(state, time.Now())
		if _, held := claims.IPs[ip]; !held {
			t.Fatal("tracker write reached before the matching claim")
		}
		return os.ErrPermission
	}
	if _, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil {
		t.Fatal(err)
	}
	claims := loadCentralBlocks(cfg.StatePath)
	claims.prune(loadBlockState(cfg.StatePath), time.Now())
	if _, held := claims.IPs[ip]; !called || held {
		t.Fatalf("interrupted tracker commit supplied ownership: called %v, claims %v", called, claims.IPs)
	}
}

type centralDeliveryReader struct {
	EvidenceAdmission
	pending string
	err     error
}

func (r centralDeliveryReader) AdmissionBlockOwnership(rows map[string]firewall.BlockedEntry, excluded, local map[string]bool) error {
	if _, ok := rows[r.pending]; ok {
		excluded[r.pending] = true
	}
	return r.err
}

func TestNetblockWaitsForCentralDelivery(t *testing.T) {
	cfg := netblockWindowConfig(t)
	const ip, local = "192.0.2.86", "192.0.2.87"
	now := time.Now()
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	for _, addr := range []string{ip, local} {
		b.rows = append(b.rows, firewall.BlockedEntry{IP: addr, ActionID: "action-" + addr, BlockedAt: now, ExpiresAt: now.Add(time.Hour)})
		b.live[addr] = struct{}{}
	}
	swapBlocker(t, b)
	prev := getResponseAdmission()
	t.Cleanup(func() { SetResponseAdmission(prev) })
	SetResponseAdmission(AdmitFindings(centralDeliveryReader{pending: ip}))
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || len(h.IPs) != 1 || h.IPs[local].IsZero() {
		t.Fatalf("history while the central block awaits delivery: %+v, %v", h, err)
	}
	// An unavailable delivery lookup must leave the normal local fallback intact.
	SetResponseAdmission(AdmitFindings(centralDeliveryReader{err: os.ErrPermission}))
	AutoBlockIPs(cfg, nil)
	h, err = loadNetblockHistory(cfg.StatePath)
	if err != nil || len(h.IPs) != 2 || h.IPs[ip].IsZero() {
		t.Fatalf("history after delivery without a claim: %+v, %v", h, err)
	}
}

type cachedCentralReplacement struct {
	unlistedNetblockBlocker
	row firewall.BlockedEntry
}

func (b cachedCentralReplacement) BlockedEntries() ([]firewall.BlockedEntry, error) {
	return []firewall.BlockedEntry{b.row}, nil
}

func TestNetblockCountsCachedCentralReplacement(t *testing.T) {
	cfg := netblockWindowConfig(t)
	const ip = "192.0.2.88"
	b := cachedCentralReplacement{unlistedNetblockBlocker{newNetblockBlocker()}, firewall.BlockedEntry{IP: ip, Reason: "operator", BlockedAt: time.Now()}}
	swapBlocker(t, b)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	if _, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil {
		t.Fatal(err)
	}
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || h.IPs[ip].IsZero() {
		t.Fatalf("cached local replacement absent from history: %+v, %v", h, err)
	}
}
