//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	t.Cleanup(d.fwJournal.close)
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
		releaseFirewallClock(stop, time.Millisecond, engine.ReleaseClock, ops.readClockHold)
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
	releaseFirewallClock(stop, time.Hour, engine.ReleaseClock, ops.readClockHold)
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

// The rows a stopped hold left marked are moved before anything reads their
// expiry, at the start and again after a rollback restores them.
func TestFirewallStartupSettlesRowsOfAnEarlierHold(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	at := time.Now().Add(-3 * time.Hour).UTC().Round(0)
	marked := []firewall.BlockedEntry{{
		IP: "192.0.2.75", Reason: "operator", BlockedAt: at, ExpiresAt: at.Add(time.Hour),
		Held: firewall.HeldStamp{At: at, Until: at.Add(time.Hour)},
	}}
	settled := func(when string) {
		t.Helper()
		rows := readStartupRows(t, state)
		if len(rows) != 1 || rows[0].Held != (firewall.HeldStamp{}) || (time.Until(rows[0].ExpiresAt)-time.Hour).Abs() > time.Minute {
			t.Fatalf("%s: rows = %+v, want one that ends in an hour", when, rows)
		}
	}
	writeStartupRows(t, state, marked)
	start()
	settled("at the start")

	confirmFile, rollbackFile, legacyRollbackFile := firewallRollbackFiles(d.cfg.StatePath)
	saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: marked})
	if err := applyFirewallDeadman(confirmFile, rollbackFile, legacyRollbackFile, time.Hour, func() error {
		raw := mustRead(t, firewallStateSnapshotPath(rollbackFile))
		snapshot, _, err := firewall.DecodeStateFile(raw)
		if err != nil || len(snapshot.Blocked) != 1 || snapshot.Blocked[0].Held != marked[0].Held {
			t.Errorf("rollback did not capture the held row: %+v, %v", snapshot, err)
		}
		saveRows(t, d.fwJournal.db, firewall.FirewallState{})
		return errors.New("fixture apply failure")
	}); err == nil {
		t.Fatal("a failed apply reported success")
	}
	settled("after a rollback")
}

func TestFirewallStartupRetriesClockSettlementBeforeApply(t *testing.T) {
	unproven := false
	at := time.Now().UTC().Round(0)
	floor := at.Add(time.Hour)
	first := true
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.setBootClock = func(e *firewall.Engine, _ func() (string, time.Duration, error)) {
			e.SetBootClock(func() (string, time.Duration, error) {
				if first {
					first = false
					return "", 0, errors.New("temporary clock failure")
				}
				return "boot", time.Minute, nil
			})
		}
	})
	saved := at.Add(-2 * time.Hour)
	writeStartupRows(t, state, []firewall.BlockedEntry{{
		IP: "192.0.2.75", BlockedAt: saved, ExpiresAt: saved.Add(time.Hour),
		Held: firewall.HeldStamp{At: saved, Until: saved.Add(time.Hour)},
	}})
	ck, err := json.Marshal(map[string]any{"lease": floor, "boot_id": "boot", "since_boot": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.cfg.StatePath, "firewall", "lease.json"), ck, 0o600); err != nil {
		t.Fatal(err)
	}
	start()
	rows := readStartupRows(t, state)
	if len(rows) != 1 || !rows[0].Held.At.IsZero() || rows[0].ExpiresAt.Sub(floor.Add(time.Hour)).Abs() > time.Minute {
		t.Fatalf("restored blocks after a failed clock read = %+v, want one hour after %v", rows, floor)
	}
}

type failingRowReads struct {
	firewall.StateStore
	remaining int
}

func (s *failingRowReads) ReadFirewallState() (firewall.FirewallState, uint64, error) {
	if s.remaining > 0 {
		s.remaining--
		return firewall.FirewallState{}, 0, errRowsFault
	}
	return s.StateStore.ReadFirewallState()
}

func TestFirewallStartupRetriesHeldRowReadBeforeExpiry(t *testing.T) {
	t.Run("second read", func(t *testing.T) { startupHeldRowReads(t, 1, 1) })
	t.Run("second attempt", func(t *testing.T) { startupHeldRowReads(t, 2, 2) })
}

func startupHeldRowReads(t *testing.T, failures, wantAttempts int) {
	t.Helper()
	unproven := false
	attempts, applies := 0, 0
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.delays = []time.Duration{0}
		ops.clockHold = func() (time.Time, bool) { return time.Time{}, false }
		ops.newEngine = func(cfg *firewall.FirewallConfig, path string, rows firewall.StateStore) (*firewall.Engine, error) {
			attempts++
			if attempts == 1 {
				rows = &failingRowReads{StateStore: rows, remaining: failures}
			}
			return firewall.NewEngine(cfg, path, rows)
		}
		ops.apply = func(e *firewall.Engine) error {
			applies++
			if !e.IsBlocked("192.0.2.75") {
				t.Error("attempted to restore without the held block")
			}
			return nil
		}
	})
	at := time.Now().Add(-3 * time.Hour).UTC().Round(0)
	writeStartupRows(t, state, []firewall.BlockedEntry{{
		IP: "192.0.2.75", BlockedAt: at, ExpiresAt: at.Add(time.Hour),
		Held: firewall.HeldStamp{At: at, Until: at.Add(time.Hour)},
	}})
	start()
	if attempts != wantAttempts || applies != 1 {
		t.Errorf("startup took %d attempts and %d applies", attempts, applies)
	}
	rows, _, err := d.fwJournal.db.ReadFirewallState()
	if err != nil || len(rows.Blocked) != 1 || !rows.Blocked[0].Held.At.IsZero() ||
		(time.Until(rows.Blocked[0].ExpiresAt)-time.Hour).Abs() > time.Minute || !d.fwEngine.IsBlocked("192.0.2.75") {
		t.Fatalf("held row after a passing read error: %+v, %v", rows, err)
	}
}

// A release that fails is tried again until the blocked sets are right.
func TestReleaseFirewallClockRetries(t *testing.T) {
	calls := 0
	releaseFirewallClock(make(chan struct{}), time.Millisecond, func() error {
		if calls++; calls < 3 {
			return errors.New("fixture")
		}
		return nil
	}, func() (time.Time, bool) { return time.Time{}, false })
	if calls != 3 {
		t.Fatalf("released %d times, want 3", calls)
	}
}

func TestReleaseFirewallClockWaitsForReadableClock(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous) })
	stop := make(chan struct{})
	releaseFirewallClock(stop, time.Hour, func() error {
		t.Fatal("released a held clock without reading the saved time")
		return nil
	}, func() (time.Time, bool) {
		from, held := readFirewallClockHold()
		close(stop)
		return from, held
	})
}

// The start wires the release: once the clock is trusted the engine leaves
// the hold without another event.
func TestFirewallStartupReleasesTheHold(t *testing.T) {
	unproven, asked := false, atomic.Int64{}
	d, _, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.clockHold = func() (time.Time, bool) { return time.Now().Add(-3 * time.Hour), asked.Add(1) == 1 }
	})
	start()
	for deadline := time.Now().Add(10 * time.Second); d.fwEngine.ClockHeld(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the clock is still held")
		}
	}
	if asked.Load() < 2 {
		t.Fatal("the hold was never asked for again")
	}
}
