package learn

import (
	"context"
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
	e.refresh()
	e.SetGate(antispam.LearningGate{})
	if overdue() {
		t.Fatal("closing the gate kept the audit overdue")
	}
	now = now.Add(3 * AuditOverdueAfter)
	e.SetGate(openGate)
	if overdue() {
		t.Fatal("reopening the gate counted the time it was closed")
	}
	now = now.Add(AuditOverdueAfter / 3)
	e.SetGate(openGate)
	now = now.Add(AuditOverdueAfter / 3)
	e.Pause()
	e.SetGate(openGate)
	now = now.Add(AuditOverdueAfter/3 + time.Minute)
	if !overdue() {
		t.Fatal("reconciling an open gate restarted the clock")
	}
}

func TestEngineAuditOverdueWithPersistedRotation(t *testing.T) {
	for _, transition := range []string{"restart", "reopen"} {
		t.Run(transition, func(t *testing.T) {
			f := newAuditFixture(t)
			f.guard(t, digest('a'))
			now := t0
			cfg := EngineConfig{Client: f.storage, Ledger: f.ledger, Bodies: f.bodies, HashGeneration: "gen1", Prefix: "prefix1", Now: func() time.Time { return now }}
			e := NewEngine(cfg)
			e.SetGate(openGate)
			e.background(context.Background())
			e.SetGate(antispam.LearningGate{Install: true})
			now = now.Add(3 * AuditOverdueAfter)
			if transition == "restart" {
				e = NewEngine(cfg)
			}
			e.SetGate(openGate)
			opened := now
			now = now.Add(AuditOverdueAfter / 2)
			e.background(context.Background())
			stats, err := e.Stats()
			if err != nil || !stats.OldestUnchecked.Equal(t0) {
				t.Fatalf("persisted audit start = %v, want %v (err %v)", stats.OldestUnchecked, t0, err)
			}
			if slices.Contains(problemKeys(e), antispam.ReasonAuditOverdue) {
				t.Fatal("first audit turn counted time before learning resumed")
			}
			now = opened.Add(AuditOverdueAfter + time.Minute)
			if !slices.Contains(problemKeys(e), antispam.ReasonAuditOverdue) {
				t.Fatal("stalled rotation never became overdue")
			}
			// The cursor reports the start of the previous rotation.
			for range 3 {
				e.background(context.Background())
			}
			if slices.Contains(problemKeys(e), antispam.ReasonAuditOverdue) {
				t.Fatal("recent rotations did not clear the warning")
			}
		})
	}
}
