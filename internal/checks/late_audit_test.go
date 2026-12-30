package checks

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

var errLateAudit = fmt.Errorf("%w: disk busy", firewall.ErrActionAuditPending)

func TestLateAuditDirectBlockDoesNotLoseWork(t *testing.T) {
	for _, reportOutcome := range []bool{false, true} {
		t.Run(fmt.Sprintf("outcome=%t", reportOutcome), func(t *testing.T) {
			cfg := autoBlockQueueFixture(t, func() error { return errLateAudit })
			if reportOutcome {
				SetIPBlocker(&outcomeStubBlocker{outcome: firewall.BlockOutcomeLive, err: errLateAudit})
			}
			res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: "192.0.2.10", Source: BlockSourceCentral, TTL: time.Hour})
			if !errors.Is(err, errLateAudit) || res.Outcome != firewall.BlockOutcomeLive || len(res.Findings) != 1 {
				t.Fatalf("direct block = %+v, %v", res, err)
			}
			assertAutoBlockQueueDrained(t, 0)
		})
	}
}

func TestLateAuditScanWarnsOnceAndDoesNotRetry(t *testing.T) {
	calls := 0
	cfg := autoBlockQueueFixture(t, func() error {
		calls++
		return errLateAudit
	})
	var actions []alert.Finding
	log := captureStderr(t, func() {
		actions = AutoBlockIPs(cfg, []alert.Finding{
			{Severity: alert.Critical, Check: "wp_login_bruteforce", SourceIP: "192.0.2.10", Message: "abuse"},
			{Severity: alert.Critical, Check: "wp_login_bruteforce", SourceIP: "192.0.2.11", Message: "abuse"},
		})
	})
	state := loadBlockState(cfg.StatePath)
	AutoBlockIPs(cfg, nil)
	if len(actions) != 2 || calls != 2 || state.BlocksThisHour != 2 || len(state.Pending) != 0 ||
		strings.Count(log, firewall.ErrActionAuditPending.Error()) != 1 || strings.Contains(log, "error blocking") {
		t.Fatalf("actions %d, calls %d, state %+v, log %q", len(actions), calls, state, log)
	}
	assertAutoBlockQueueDrained(t, 0)
}

func TestLateAuditBlockAndExtensionWarnOnce(t *testing.T) {
	const ip = "192.0.2.10"
	calls := 0
	cfg := autoBlockQueueFixture(t, func() error {
		calls++
		return errLateAudit
	})
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-time.Minute)}}})
	var actions []alert.Finding
	log := captureStderr(t, func() {
		actions = AutoBlockIPs(cfg, []alert.Finding{{Severity: alert.Critical, Check: "wp_login_bruteforce", SourceIP: ip, Message: "abuse"}})
	})
	if calls != 2 || len(actions) != 2 || !strings.Contains(actions[1].Message, "AUTO-PERMBLOCK") ||
		strings.Count(log, firewall.ErrActionAuditPending.Error()) != 1 {
		t.Fatalf("calls %d, actions %+v, log %q", calls, actions, log)
	}
	assertAutoBlockQueueDrained(t, 0)
}

type lateClaimBlocker struct{ *claimBlocker }

func (b lateClaimBlocker) LengthenBlockWithFindingID(ip, reason, findingID string, ttl time.Duration) (firewall.BlockOutcome, error) {
	outcome, err := b.claimBlocker.LengthenBlockWithFindingID(ip, reason, findingID, ttl)
	if err != nil {
		return outcome, err
	}
	return outcome, errLateAudit
}

func TestLateAuditLocalClaimsWarnOncePerScan(t *testing.T) {
	cfg, b := claimSetup(t)
	cfg.AutoResponse.PermBlockCount = 2
	const first, second = "192.0.2.10", "203.0.113.11"
	at := time.Now().Add(-time.Minute)
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{first: {at}, second: {at}}})
	centralBlockOf(t, cfg, first)
	centralBlockOf(t, cfg, second)
	SetIPBlocker(lateClaimBlocker{b})
	var actions []alert.Finding
	log := captureStderr(t, func() {
		actions = AutoBlockIPs(cfg, []alert.Finding{wafFinding(first), wafFinding(second)})
	})
	AutoBlockIPs(cfg, nil)
	if len(actions) != 2 || len(b.promoted) != 2 || b.promoted[0] != first || b.promoted[1] != second ||
		strings.Count(log, firewall.ErrActionAuditPending.Error()) != 1 {
		t.Fatalf("promotions %v, actions %+v, log %q", b.promoted, actions, log)
	}
	wantLocal(t, cfg, first, 2)
	wantLocal(t, cfg, second, 2)
}

func TestLateAuditReplayIsNotQueuedOrCountedAgain(t *testing.T) {
	cfg := pendingTestConfig(t)
	b := &scanAdmissionBlocker{fail: firewall.ErrActionUnknown}
	applyBlockTestSetup(t, b)
	AutoBlockIPs(cfg, []alert.Finding{{Severity: alert.Critical, Check: "wp_login_bruteforce", SourceIP: "192.0.2.14", Message: "abuse"}})
	if len(loadBlockState(cfg.StatePath).Pending) != 1 {
		t.Fatal("unknown block was not queued")
	}
	b.fail = errLateAudit // the existing action was verified with no new effect
	actions := AutoBlockIPs(cfg, nil)
	state := loadBlockState(cfg.StatePath)
	AutoBlockIPs(cfg, nil)
	if len(b.requests) != 2 || len(actions) != 0 || state.BlocksThisHour != 0 || len(state.IPs) != 0 || len(state.Pending) != 0 {
		t.Fatalf("requests %d, actions %+v, state %+v", len(b.requests), actions, state)
	}
}

func TestLateAuditSprayReplayKeepsOnlyOriginalCharge(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.MaxBlocksPerHour = 2
	setAutoBlockNow(t, time.Now())
	b := &scanAdmissionBlocker{fail: firewall.ErrActionUnknown}
	applyBlockTestSetup(t, b)
	AutoBlockIPs(cfg, []alert.Finding{loginSprayFinding("192.0.2.15")})
	if st := loadBlockState(cfg.StatePath); len(st.Pending) != 1 || st.LoginSprayBlocksThisHour != 1 {
		t.Fatalf("uncertain block lost its first reservation: %+v", st)
	}

	b.fail = errLateAudit
	actions := AutoBlockIPs(cfg, nil)
	st := loadBlockState(cfg.StatePath)
	if len(b.requests) != 2 || b.requests[0] != b.requests[1] || len(actions) != 0 ||
		len(st.Pending) != 0 || st.LoginSprayBlocksThisHour != 1 {
		t.Fatalf("replay requests %+v, actions %+v, state %+v", b.requests, actions, st)
	}
}

type lateCustomerReplay struct{ recordedSprayBlocker }

func (b *lateCustomerReplay) ReplayBlockIPRequest(req firewall.ActionRequest) (bool, error) {
	b.replays = append(b.replays, req)
	return true, errLateAudit
}

func TestLateAuditCustomerSprayRecovery(t *testing.T) {
	const ip = "192.0.2.16"
	for _, breadth := range []bool{false, true} {
		t.Run(fmt.Sprintf("breadth=%t", breadth), func(t *testing.T) {
			cfg := pendingTestConfig(t)
			cfg.AutoResponse.MaxBlocksPerHour = 2
			setAutoBlockNow(t, time.Now())
			b := &lateCustomerReplay{}
			b.fail = firewall.ErrActionUnknown
			applyBlockTestSetup(t, b)
			f := loginSprayFinding(ip)
			f.SprayBreadthOnly = breadth
			AutoBlockIPs(cfg, []alert.Finding{f})
			setCustomerStanding(t, ip)
			var actions []alert.Finding
			log := captureStderr(t, func() { actions = AutoBlockIPs(cfg, nil) })
			st := loadBlockState(cfg.StatePath)
			if len(b.requests) != 1 || len(b.replays) != 1 || b.replays[0] != b.requests[0] ||
				len(actions) != 0 || len(st.Pending) != 0 || len(st.IPs) != 0 || st.LoginSprayBlocksThisHour != 1 ||
				strings.Count(log, firewall.ErrActionAuditPending.Error()) != 1 {
				t.Fatalf("requests %d, replays %d, actions %+v, state %+v, log %q", len(b.requests), len(b.replays), actions, st, log)
			}
		})
	}
}

// A block that is live while its audit record is due is a block: recorded
// once, never queued again, and counted as live.
func TestLateAuditBlockIsRecordedOnce(t *testing.T) {
	cfg := pendingTestConfig(t)
	b := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive, err: errLateAudit}
	applyBlockTestSetup(t, b)
	live := blockOutcomeCounter().With(string(firewall.BlockOutcomeLive), BlockSourceScan)
	failed := blockOutcomeCounter().With(blockOutcomeError, BlockSourceScan)
	liveBefore, failedBefore := live.Value(), failed.Value()
	actions := AutoBlockIPs(cfg, []alert.Finding{{Severity: alert.Critical, Check: "wp_login_bruteforce", SourceIP: "192.0.2.66", Message: "confirmed attack", Timestamp: time.Now()}})
	state := loadBlockState(cfg.StatePath)
	if len(actions) != 1 || len(b.calls) != 1 || state.BlocksThisHour != 1 || len(state.IPs) != 1 || len(state.Pending) != 0 {
		t.Fatalf("actions %+v, calls %+v, state %+v", actions, b.calls, state)
	}
	if live.Value() != liveBefore+1 || failed.Value() != failedBefore {
		t.Fatalf("counted live %v, failed %v", live.Value()-liveBefore, failed.Value()-failedBefore)
	}
}

func TestLateAuditFlushCleansUp(t *testing.T) {
	withTestThreatStore(t)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	dir := t.TempDir()
	writeFirewallFlushState(t, dir, "203.0.113.20")
	saveBlockState(dir, &blockState{IPs: []blockedIP{{IP: "203.0.113.20", Reason: "r", ExpiresAt: time.Now().Add(time.Hour)}}})
	result, err := FlushAutoBlockState(dir, func() error { return errLateAudit })
	if err != nil || !result.Flushed || !bool(result.AuditPending) || len(loadBlockState(dir).IPs) != 0 {
		t.Fatalf("result %+v, %v, left %+v", result, err, loadBlockState(dir).IPs)
	}
}

func TestLateAuditPrunedSubnetCounts(t *testing.T) {
	cfg := liveAutoResponse(cfgWithExempt(t, "203.0.113.0/24"))
	b := &subnetManagerBlocker{unblockErr: errLateAudit, subnets: []firewall.SubnetEntry{
		{CIDR: "203.0.113.0/24", Automatic: true, Source: firewall.SourceAutoResponse},
	}}
	if n := PruneExemptAutoSubnets(cfg, b); n != 1 {
		t.Fatalf("pruned %d", n)
	}
}

func TestLateAuditLiftIsDone(t *testing.T) {
	const ip = "203.0.113.20"
	e := newLiftEngine()
	applyBlockTestSetup(t, lateLiftEngine{e})
	if err := e.BlockIP(ip, "central", time.Hour); err != nil {
		t.Fatal(err)
	}
	row := e.rows[ip]
	c := centralBlock{Reason: row.Reason, BlockedAt: row.BlockedAt, ExpiresAt: row.ExpiresAt}
	var err error
	log := captureStderr(t, func() { err = liftLegacyRow(c, ip, "central lift") })
	if err != nil || e.IsBlocked(ip) || strings.Count(log, firewall.ErrActionAuditPending.Error()) != 1 {
		t.Fatalf("lift: %v, blocked %t, log %q", err, e.IsBlocked(ip), log)
	}
}

type lateLiftEngine struct{ *liftEngine }

func (e lateLiftEngine) LiftBlockIfUnchanged(row firewall.BlockedEntry, reason string) error {
	if err := e.liftEngine.LiftBlockIfUnchanged(row, reason); err != nil {
		return err
	}
	return errLateAudit
}
