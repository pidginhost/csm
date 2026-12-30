package checks

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

var errLateAudit = fmt.Errorf("%w: disk busy", firewall.ErrActionAuditPending)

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
	if err := liftLegacyRow(c, ip, "central lift"); err != nil || e.IsBlocked(ip) {
		t.Fatalf("lift: %v, blocked %t", err, e.IsBlocked(ip))
	}
}

type lateLiftEngine struct{ *liftEngine }

func (e lateLiftEngine) LiftBlockIfUnchanged(row firewall.BlockedEntry, reason string) error {
	if err := e.liftEngine.LiftBlockIfUnchanged(row, reason); err != nil {
		return err
	}
	return errLateAudit
}
