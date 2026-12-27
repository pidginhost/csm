//go:build linux

package daemon

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// A new boot's far-ahead clock is not used to restore timed blocks: the
// engine's clock runs from the saved time until the hold ends.
func TestFirewallStartupHoldsAFarAheadClock(t *testing.T) {
	cfg := &config.Config{Firewall: &firewall.FirewallConfig{Enabled: true}, StatePath: t.TempDir()}
	d := New(cfg, nil, nil, "")
	saved := time.Now().Add(-3 * time.Hour).Round(0)
	var held atomic.Bool
	held.Store(true)
	ops := firewallStartupOps{
		newEngine:  firewall.NewEngine,
		unproven:   func([]string) ([]string, error) { return nil, nil },
		leaseFloor: func() (time.Time, error) { return saved, nil },
		clockHold:  func() (time.Time, bool) { return saved, held.Load() },
		apply: func(e *firewall.Engine) error {
			if ahead := e.LeaseNow().Sub(saved); !e.ClockHeld() || ahead < 0 || ahead > time.Minute {
				t.Errorf("Apply ran on a clock %v past the saved time", ahead)
			}
			return nil
		},
	}
	engine, err := d.prepareFirewall(cfg.Firewall, ops)
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		releaseFirewallClock(stop, time.Millisecond, engine, ops.readClockHold)
	}()
	time.Sleep(10 * time.Millisecond)
	if !engine.ClockHeld() {
		t.Fatal("the clock was released while it cannot be trusted")
	}
	held.Store(false)
	<-done
	if ahead := engine.LeaseNow().Sub(saved); engine.ClockHeld() || ahead < 3*time.Hour {
		t.Fatalf("released clock is %v past the saved time, want the wall clock", ahead)
	}
	// Shutdown ends the wait and changes nothing.
	engine.HoldClock(saved)
	held.Store(true)
	close(stop)
	releaseFirewallClock(stop, time.Hour, engine, ops.readClockHold)
	if !engine.ClockHeld() {
		t.Fatal("shutdown released the clock")
	}
}

// The firewall asks the ledger the owner asks, so both wait for one clock.
func TestReadFirewallClockHoldFollowsTheSavedClock(t *testing.T) {
	previous := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(previous) })
	if _, held := readFirewallClockHold(); held {
		t.Fatal("held without a database")
	}
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store.SetGlobal(db)
	if _, held := readFirewallClockHold(); held {
		t.Fatal("held before the first saved time")
	}
	reg, _, err := admissionowner.Registry()
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := store.OpenAdmissionLedger(db, reg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := admissionowner.ReadClock()
	if err != nil {
		t.Skip("no boot clock")
	}
	if _, err = ledger.Tick(r); err != nil {
		t.Fatal(err)
	}
	from, held := readFirewallClockHold()
	if held || !from.Equal(r.Wall.Round(0)) {
		t.Fatalf("hold on the same boot = %v, %v", from, held)
	}
}
