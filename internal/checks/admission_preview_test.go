package checks

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

// While admission executes, a derived block longer than the lease is
// handed over as a preview with its root and lifetime, and legacy still
// applies it.
func TestLongerDerivedBlockIsPreviewedWithItsRoot(t *testing.T) {
	const week = 7 * 24 * time.Hour
	cfg := pendingTestConfig(t)
	cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "high"
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)
	a := withAdmission(t)
	a.executes = true
	f := wpBruteForce("203.0.113.92")
	_, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP: "203.0.113.92", EngineReason: "CSM incident block", Reason: "incident rung 2", TTL: week,
		Source: BlockSourceIncident, Entry: admission.EntryIncident, Check: f.Check,
		Root: realRoot(t, f), RootFinding: f,
	})
	calls := a.responses()
	if len(calls) != 1 || !calls[0].preview || !calls[0].rooted || calls[0].ttl != week {
		t.Fatalf("hand-offs = %+v; want one rooted preview of a week", calls)
	}
	if err != nil || len(blocker.calls) != 1 || blocker.calls[0].timeout != week {
		t.Fatalf("ApplyBlock = %v, engine calls %+v; want the legacy block", err, blocker.calls)
	}
}

// A spray block whose lifetime fits within the lease is still only
// previewed while admission executes: legacy keeps it and its budget.
func TestMailSprayWithinLeaseIsPreviewed(t *testing.T) {
	const ip = "203.0.113.98"
	// At the lease of pendingTestConfig and withAdmission.
	const ttl = time.Hour
	cfg := pendingTestConfig(t)
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)
	a := withAdmission(t)
	a.executes = true
	AutoBlockIPs(cfg, []alert.Finding{{Check: "smtp_bruteforce", Severity: alert.Critical, SourceIP: ip, Message: "SMTP password spray from " + ip, BlockTTL: ttl, Timestamp: time.Now()}})
	calls := a.responses()
	if len(calls) != 1 || !calls[0].preview || calls[0].ttl != ttl || calls[0].target != ip {
		t.Fatalf("hand-offs = %+v; want one spray preview of an hour", calls)
	}
	state := loadBlockState(cfg.StatePath)
	if len(blocker.calls) != 1 || blocker.calls[0].ip != ip || blocker.calls[0].timeout != ttl || len(state.IPs) != 1 {
		t.Fatalf("engine calls %+v, tracker %+v; want the legacy spray block", blocker.calls, state.IPs)
	}
}
