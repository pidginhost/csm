package learn

import (
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
)

// The audit runs only while the gate is open, so only open time can make
// it overdue. A closed gate owes no audit; reopening restarts the clock.
func TestEngineAuditOverdueCountsOnlyOpenGateTime(t *testing.T) {
	f := newAuditFixture(t)
	now := t0
	e := NewEngine(EngineConfig{Client: f.storage, Ledger: f.ledger, Bodies: f.bodies, HashGeneration: "gen1", Prefix: "prefix1", Now: func() time.Time { return now }})
	e.start()
	overdue := func() bool {
		e.refresh()
		return slices.Contains(problemKeys(e), antispam.ReasonAuditOverdue)
	}

	now = now.Add(3 * AuditOverdueAfter)
	if overdue() {
		t.Fatal("a gate closed since start reported the audit overdue")
	}
	e.SetGate(openGate)
	now = now.Add(AuditOverdueAfter - time.Minute)
	if overdue() {
		t.Fatal("overdue before a full period of open gate")
	}
	now = now.Add(2 * time.Minute)
	if !overdue() {
		t.Fatal("no audit for a full period of open gate was not reported")
	}
	e.SetGate(antispam.LearningGate{})
	if overdue() {
		t.Fatal("closing the gate kept the audit overdue")
	}
	now = now.Add(3 * AuditOverdueAfter)
	e.SetGate(openGate)
	// Audit progress from before the gate closed is older than the reopen.
	e.oldest = now.Add(-2 * AuditOverdueAfter)
	if overdue() {
		t.Fatal("reopening the gate counted the time it was closed")
	}
	now = now.Add(AuditOverdueAfter / 2)
	e.SetGate(openGate)
	now = now.Add(AuditOverdueAfter/2 + time.Minute)
	if !overdue() {
		t.Fatal("a repeated open gate restarted the clock")
	}
	e.oldest = now.Add(-time.Hour)
	if overdue() {
		t.Fatal("a recent audit rotation was reported overdue")
	}
}
