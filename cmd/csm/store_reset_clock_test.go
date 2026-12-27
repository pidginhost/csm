package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

type actionRecords []actionlog.Record

func (a *actionRecords) Write(r actionlog.Record) error { *a = append(*a, r); return nil }

func recordActions(t *testing.T) *actionRecords {
	t.Helper()
	got := &actionRecords{}
	actionlog.SetSink(got, "host.example.com")
	actionlog.SetDefaultActor(actionlog.CLI)
	t.Cleanup(func() { actionlog.SetSink(nil, ""); actionlog.SetDefaultActor(actionlog.Daemon) })
	return got
}

const resetClockBoot = "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"

// aheadState is a stopped host whose ledger and firewall were dated by a
// clock running back ahead of at.
func aheadState(t *testing.T, at time.Time, back time.Duration) string {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	reg, _, err := admissionowner.Registry()
	if err != nil {
		t.Fatal(err)
	}
	l, err := store.OpenAdmissionLedger(db, reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.Tick(admission.ClockReading{Wall: at.Add(back), BootID: resetClockBoot, SinceBoot: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	rows, err := json.Marshal(firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.1", BlockedAt: at.Add(back), ExpiresAt: at.Add(back + time.Hour)}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "firewall", "state.json"), rows, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func savedAdmissionClock(t *testing.T, dir string) time.Time {
	t.Helper()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	c, err := store.ReadAdmissionClock(db)
	if err != nil {
		t.Fatal(err)
	}
	return c.Now()
}

func blockExpiry(t *testing.T, dir string) time.Time {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "firewall", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s firewall.FirewallState
	if err = json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s.Blocked[0].ExpiresAt
}

// The operator sees what the reset would do, then confirms it. The saved
// time and the blocks move together, once, and the action log says so.
func TestStoreResetClock(t *testing.T) {
	log := recordActions(t)
	at := time.Now().Round(0).UTC()
	const back = 400 * 24 * time.Hour
	dir := aheadState(t, at, back)
	read := func() (admission.ClockReading, error) {
		return admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}, nil
	}
	res, err := runStoreResetClock(dir, false, read)
	if err != nil || res.Done || res.Back != back || !res.Saved.Equal(at.Add(back)) || !res.Now.Equal(at) {
		t.Fatalf("without --confirm = %+v, %v", res, err)
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at.Add(back)) || len(*log) != 0 {
		t.Fatalf("a preview changed the clock to %v or was logged: %+v", got, *log)
	}
	if res, err = runStoreResetClock(dir, true, read); err != nil || !res.Done {
		t.Fatalf("with --confirm = %+v, %v", res, err)
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at) {
		t.Fatalf("saved clock = %v, want %v", got, at)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Fatalf("block ends %v, want %v", got, at.Add(time.Hour))
	}
	if len(*log) != 1 || (*log)[0].Op != "operate.reset_clock" || (*log)[0].Actor != actionlog.CLI || (*log)[0].Result != actionlog.Applied ||
		!strings.Contains((*log)[0].Reason, at.Add(back).Format(time.RFC3339)) || !strings.Contains((*log)[0].Reason, at.Format(time.RFC3339)) {
		t.Fatalf("action log = %+v", *log)
	}
	// Repeated, it has nothing to do and moves nothing.
	if _, err = runStoreResetClock(dir, true, read); err == nil || !strings.Contains(err.Error(), "not behind") {
		t.Fatalf("repeated reset = %v", err)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) || len(*log) != 2 || (*log)[1].Result != actionlog.Refused {
		t.Fatalf("repeated reset: block ends %v, log %+v", got, *log)
	}
}

// A reset that cannot run changes nothing, and one a crash interrupted
// between the ledger and the firewall is finished by the next run.
func TestStoreResetClockFailures(t *testing.T) {
	log := recordActions(t)
	at := time.Now().Round(0).UTC()
	const back = 48 * time.Hour
	dir := aheadState(t, at, back)
	reading := admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}
	read := func() (admission.ClockReading, error) { return reading, nil }

	lock, err := state.AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runStoreResetClock(dir, true, read); err == nil || !strings.Contains(err.Error(), "daemon is running") {
		t.Fatalf("with the daemon's lock held = %v", err)
	}
	lock.Release()

	statePath := filepath.Join(dir, "firewall", "state.json")
	rows, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(statePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = runStoreResetClock(dir, true, read); err == nil {
		t.Fatal("unreadable firewall rows were accepted")
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at.Add(back)) {
		t.Fatalf("a failed reset moved the clock to %v", got)
	}
	if last := (*log)[len(*log)-1]; last.Result != actionlog.Failed || last.Error == "" {
		t.Fatalf("failed reset recorded as %+v", last)
	}
	if err = os.WriteFile(statePath, rows, 0o600); err != nil {
		t.Fatal(err)
	}

	// The ledger moved, the firewall did not.
	if err = firewall.PrepareClockReset(dir, back, at.Add(back)); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetAdmissionClockBack(db, reading); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = runStoreResetClock(dir, false, read); err == nil || !strings.Contains(err.Error(), "not behind") {
		t.Fatalf("after the crash = %v", err)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Fatalf("block ends %v, want %v", got, at.Add(time.Hour))
	}
	if _, err = runStoreResetClock("", true, read); err == nil {
		t.Fatal("an empty state path was accepted")
	}
	if _, err = runStoreResetClock(t.TempDir(), true, read); err == nil || !strings.Contains(err.Error(), "no saved admission clock") {
		t.Fatalf("without a ledger = %v", err)
	}
}
