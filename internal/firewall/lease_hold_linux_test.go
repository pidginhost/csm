//go:build linux

package firewall

import (
	"testing"
	"time"
)

// While the clock is held only elapsed time counts: a wall clock past every
// expiry ends no block, range or allow. Once released, the wall clock counts
// again and the lease does not lead it.
func TestHeldClockEndsNoBlockEarly(t *testing.T) {
	// The wall reads three hours past the saved time.
	start, elapsed := time.Now(), time.Duration(0)
	at := start.Add(-3 * time.Hour).Round(0)
	dir := t.TempDir()
	writeEngineStateFile(t, dir, FirewallState{
		Blocked:    []BlockedEntry{{IP: "203.0.113.2", Reason: "auto-block", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}},
		BlockedNet: []SubnetEntry{{CIDR: "198.51.100.0/24", Reason: "auto-block", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}},
		Allowed:    []AllowedEntry{{IP: "192.0.2.7", Reason: "temporary", ExpiresAt: at.Add(time.Hour)}},
	})
	saveLease(t, checkpointEngine(dir, &leaseSteps{wall: at, elapsed: at}, &bootReading{id: leaseBootA, since: time.Hour}))
	boot := func() *Engine {
		return &Engine{statePath: dir, cfg: &FirewallConfig{}, bootClock: (&bootReading{id: leaseBootB, since: time.Minute}).read,
			expiryClock: func() time.Time { return start.Add(elapsed) }}
	}
	if got := seededTimeouts(t, boot()); len(got) != 0 {
		t.Fatalf("without a hold the wall restored %v", got)
	}
	e := boot()
	e.HoldClock(at)
	if !e.ClockHeld() {
		t.Fatal("the clock is not held")
	}
	elapsed = 10 * time.Minute
	if got := seededTimeouts(t, e); got["203.0.113.2"] != 50*time.Minute {
		t.Fatalf("restored while the clock is held = %v, want the 50m left", got)
	}
	e.mu.Lock()
	state := e.loadStateFileAtLocked(e.expiryNow())
	e.mu.Unlock()
	if len(state.Blocked) != 1 || len(state.BlockedNet) != 1 || len(state.Allowed) != 1 {
		t.Fatalf("state while the clock is held = %+v", state)
	}
	if got := e.LeaseNow(); !got.Equal(at.Add(elapsed)) {
		t.Fatalf("held lease = %v, want %v", got, at.Add(elapsed))
	}
	e.ReleaseClock()
	for range 2 {
		if got := e.LeaseNow(); e.ClockHeld() || !got.Equal(start.Add(elapsed)) {
			t.Fatalf("released lease = %v, want the wall clock %v", got, start.Add(elapsed))
		}
		e.ReleaseClock()
	}
}

// A corrected clock that is still behind what the held clock reached does
// not take the lease back.
func TestReleasedClockNeverRunsBackward(t *testing.T) {
	start, elapsed := time.Now(), time.Duration(0)
	e := &Engine{statePath: t.TempDir(), cfg: &FirewallConfig{}, expiryClock: func() time.Time { return start.Add(elapsed) }}
	ahead := start.Add(time.Hour).Round(0)
	e.HoldClock(ahead)
	elapsed = time.Minute
	e.ReleaseClock()
	elapsed = 2 * time.Minute
	if got := e.LeaseNow(); !got.Equal(ahead.Add(elapsed)) {
		t.Fatalf("lease = %v, want %v", got, ahead.Add(elapsed))
	}
}
