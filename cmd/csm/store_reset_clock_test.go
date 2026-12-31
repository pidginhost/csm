package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/config"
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

func clockIsSynchronized() bool { return true }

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
	res, err := runStoreResetClock(dir, false, false, read, clockIsSynchronized)
	if err != nil || res.Done || res.Back != back || !res.Saved.Equal(at.Add(back)) || !res.Now.Equal(at) {
		t.Fatalf("without --confirm = %+v, %v", res, err)
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at.Add(back)) || len(*log) != 0 {
		t.Fatalf("a preview changed the clock to %v or was logged: %+v", got, *log)
	}
	if res, err = runStoreResetClock(dir, true, false, read, clockIsSynchronized); err != nil || !res.Done {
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
	if _, err = runStoreResetClock(dir, true, false, read, clockIsSynchronized); err == nil || !strings.Contains(err.Error(), "not behind") {
		t.Fatalf("repeated reset = %v", err)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) || len(*log) != 2 || (*log)[1].Result != actionlog.Refused {
		t.Fatalf("repeated reset: block ends %v, log %+v", got, *log)
	}
}

// A container's service can see the host's boot ID while the shell sees
// the container's. Both read the same elapsed clock. The firewall uses the
// daemon's reading to restore blocks, even when it reports clock skew.
func TestStoreResetClockDifferentBootViews(t *testing.T) {
	recordActions(t)
	at := time.Now().Round(0).UTC()
	dir := aheadState(t, at, 48*time.Hour)
	shell := admission.ClockReading{
		Wall: at, BootID: "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d", SinceBoot: 2 * time.Hour,
	}
	read := func() (admission.ClockReading, error) { return shell, nil }
	if res, err := runStoreResetClock(dir, true, false, read, clockIsSynchronized); err != nil || !res.Done {
		t.Fatalf("reset = %+v, %v", res, err)
	}
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	clock, err := store.ReadAdmissionClock(db)
	if err != nil {
		t.Fatal(err)
	}
	restart := admission.ClockReading{Wall: at.Add(time.Minute), BootID: resetClockBoot, SinceBoot: shell.SinceBoot + time.Minute}
	if left := blockExpiry(t, dir).Sub(clock.Proven(restart)); left != 59*time.Minute {
		t.Errorf("restored block has %v left, want 59m", left)
	}
	if _, tick, err := clock.Advance(restart); err != nil || tick.Degraded || tick.NewBoot || tick.Elapsed != 2*time.Hour {
		t.Errorf("first daemon reading = %+v, %v, want the time since the daemon checkpoint once", tick, err)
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
	if _, err = runStoreResetClock(dir, true, false, read, clockIsSynchronized); err == nil || !strings.Contains(err.Error(), "daemon is running") {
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
	if _, err = runStoreResetClock(dir, true, false, read, clockIsSynchronized); err == nil {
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
	if err = firewall.PrepareClockReset(dir, nil, back, at.Add(back)); err != nil {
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
	if _, err = runStoreResetClock(dir, false, false, read, clockIsSynchronized); err == nil || !strings.Contains(err.Error(), "not behind") {
		t.Fatalf("after the crash = %v", err)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Fatalf("block ends %v, want %v", got, at.Add(time.Hour))
	}
	if _, err = runStoreResetClock("", true, false, read, clockIsSynchronized); err == nil {
		t.Fatal("an empty state path was accepted")
	}
	if _, err = runStoreResetClock(t.TempDir(), true, false, read, clockIsSynchronized); err == nil || !strings.Contains(err.Error(), "no saved admission clock") {
		t.Fatalf("without a ledger = %v", err)
	}
}

// A clock nothing vouches for may itself be the wrong one: moving every
// expiry back to it would end the blocks once it is corrected. The command
// refuses it unless the operator overrides, for a host without time sync.
func TestStoreResetClockRefusesAnUnsynchronisedClock(t *testing.T) {
	log := recordActions(t)
	at := time.Now().Round(0).UTC()
	const back = 30 * 24 * time.Hour
	dir := aheadState(t, at, back)
	var asked, readAfter bool
	unsynchronised := func() bool { asked = true; return false }
	read := func() (admission.ClockReading, error) {
		readAfter = asked
		return admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}, nil
	}
	if res, err := runStoreResetClock(dir, false, false, read, unsynchronised); err != nil || res.Synchronized || res.Done {
		t.Fatalf("preview = %+v, %v", res, err)
	}
	res, err := runStoreResetClock(dir, true, false, read, unsynchronised)
	if !errors.Is(err, errClockUnsynchronized) || res.Done {
		t.Fatalf("with --confirm = %+v, %v", res, err)
	}
	// A correction between the two must be in the reading that is used.
	if !readAfter {
		t.Error("the clock was read before it was known to be synchronised")
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at.Add(back)) {
		t.Fatalf("a refused reset moved the clock to %v", got)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(back + time.Hour)) {
		t.Fatalf("a refused reset moved a block to %v", got)
	}
	if len(*log) != 1 || (*log)[0].Result != actionlog.Refused {
		t.Fatalf("action log = %+v", *log)
	}
	if res, err = runStoreResetClock(dir, true, true, read, unsynchronised); err != nil || !res.Done {
		t.Fatalf("with --force = %+v, %v", res, err)
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at) {
		t.Fatalf("saved clock = %v, want %v", got, at)
	}
	if last := (*log)[len(*log)-1]; last.Result != actionlog.Applied || !strings.Contains(last.Reason, "not synchronised") {
		t.Fatalf("a forced reset recorded as %+v", last)
	}
}

func TestStoreResetClockRefusalRecordsBothClocks(t *testing.T) {
	log := recordActions(t)
	at := time.Now().UTC()
	dir := aheadState(t, at, time.Hour)
	for _, wall := range []time.Time{at, at.Add(2 * time.Hour)} {
		read := func() (admission.ClockReading, error) {
			return admission.ClockReading{Wall: wall, BootID: resetClockBoot}, nil
		}
		if _, err := runStoreResetClock(dir, true, false, read, func() bool { return false }); err == nil {
			t.Fatal("reset succeeded")
		}
		rec := (*log)[len(*log)-1]
		if rec.Result != actionlog.Refused || strings.Contains(rec.Reason, "moved") || !strings.Contains(rec.Reason, wall.Format(time.RFC3339)) || !strings.Contains(rec.Reason, at.Add(time.Hour).Format(time.RFC3339)) {
			t.Errorf("refusal claims a move or omits a clock: %+v", rec)
		}
	}
}

func TestStoreResetClockPreviewDoesNotCreateDatabase(t *testing.T) {
	dir := t.TempDir()
	if _, err := runStoreResetClock(dir, false, false, admissionowner.ReadClock, clockIsSynchronized); err == nil {
		t.Fatal("preview accepted a missing ledger")
	}
	if _, err := os.Stat(filepath.Join(dir, "csm.db")); !os.IsNotExist(err) {
		t.Fatalf("preview created a database: %v", err)
	}
}

// A host whose rows are in the database: they move there with the clock, and
// the files older versions read follow.
func TestStoreResetClockMovesTheDatabase(t *testing.T) {
	recordActions(t)
	at := time.Now().Round(0).UTC()
	const back = 48 * time.Hour
	dir := aheadState(t, at, back)
	open := func() *store.FirewallDB {
		db, _, err := store.OpenFirewall(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	db := open()
	if err := errors.Join(db.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: at.Add(back), BootID: resetClockBoot, SinceBoot: time.Minute}), db.Close()); err != nil {
		t.Fatal(err)
	}
	read := func() (admission.ClockReading, error) {
		return admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}, nil
	}
	if res, err := runStoreResetClock(dir, true, false, read, clockIsSynchronized); err != nil || !res.Done {
		t.Fatalf("reset = %+v, %v", res, err)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Fatalf("the copy's block ends %v", got)
	}
	db = open()
	defer func() { _ = db.Close() }()
	rows, _, err := db.ReadFirewallState()
	if err != nil || !rows.Blocked[0].ExpiresAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if ck, err := db.ReadLeaseCheckpoint(); err != nil || ck == nil || !ck.Lease.Equal(at) {
		t.Fatalf("clock = %+v, %v", ck, err)
	}
}

// Damage is left to the daemon, which reports it.
func TestStoreResetClockLeavesDamageToTheDaemon(t *testing.T) {
	recordActions(t)
	at := time.Now().Round(0).UTC()
	dir := aheadState(t, at, time.Hour)
	db, _, err := store.OpenFirewall(dir, nil)
	if err == nil {
		err = db.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(dir, "firewall", "state.json")
	if err = os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() (admission.ClockReading, error) {
		return admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}, nil
	}
	if _, err = runStoreResetClock(dir, true, false, read, clockIsSynchronized); err == nil || !strings.Contains(err.Error(), "start CSM once") {
		t.Fatalf("reset over a damaged file = %v", err)
	}
	if data, err := os.ReadFile(broken); err != nil || string(data) != "{" {
		t.Fatalf("the damaged file was touched: %q, %v", data, err)
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Fatalf("the refused reset moved the clock to %v", got)
	}
}

// Run the daemon's once-only store initialisation in a separate process.
// By its first tick the time before the reset may already have passed.
func TestDaemonFinishesClockResetBeforeAdmission(t *testing.T) {
	const env = "CSM_TEST_CLOCK_RESET_DIR"
	if dir := os.Getenv(env); dir != "" {
		if err := ensureGlobalStore(&config.Config{StatePath: dir}); err != nil {
			t.Fatal(err)
		}
		if err := store.Global().Close(); err != nil {
			t.Fatal(err)
		}
		return
	}
	at := time.Now().UTC().Add(-2 * time.Hour)
	dir := aheadState(t, at, time.Hour)
	if err := firewall.PrepareClockReset(dir, nil, time.Hour, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetAdmissionClockBack(db, admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDaemonFinishesClockResetBeforeAdmission$")
	cmd.Env = append(os.Environ(), env+"="+dir)
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("startup: %v: %s", err, data)
	}
	if got := blockExpiry(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Fatalf("expiry before the first tick = %v, want %v", got, at.Add(time.Hour))
	}
}

func TestStoreResetClockUsesGlobalConfigPaths(t *testing.T) {
	const env = "CSM_TEST_RESET_CLOCK_CONFIG"
	if root := os.Getenv(env); root != "" {
		controlSocketPath = filepath.Join(root, "stopped.sock")
		os.Args = []string{"csm", "store", "reset-clock", "--config", filepath.Join(root, "csm.yaml"), "--config-dir=" + filepath.Join(root, "conf.d")}
		runStoreCLI()
		return
	}
	root := t.TempDir()
	dir := aheadState(t, time.Now(), 48*time.Hour)
	if err := os.Mkdir(filepath.Join(root, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "csm.yaml"), []byte("state_path: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreResetClockUsesGlobalConfigPaths$")
	cmd.Env = append(os.Environ(), env+"="+root)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "saved clock:") || !strings.Contains(string(out), "rerun with --confirm") {
		t.Fatalf("preview with explicit config: %v: %s", err, out)
	}
	past := aheadState(t, time.Now().Add(-48*time.Hour), time.Hour)
	if err = os.WriteFile(filepath.Join(root, "conf.d", "state.yaml"), []byte("state_path: "+past+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(os.Args[0], "-test.run=^TestStoreResetClockUsesGlobalConfigPaths$")
	cmd.Env = append(os.Environ(), env+"="+root)
	out, err = cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not behind") || !strings.Contains(string(out), savedAdmissionClock(t, past).Format(time.RFC3339)) || !strings.Contains(string(out), "system clock:") {
		t.Fatalf("preview with a past clock in the drop-in: %v: %s", err, out)
	}
}

func TestStoreResetClockKeepsMarkerUntilLedgerCanBeChecked(t *testing.T) {
	recordActions(t)
	at := time.Now().UTC().Round(0)
	const back = time.Hour
	dir := aheadState(t, at, back)
	read := func() (admission.ClockReading, error) { return admission.ClockReading{Wall: at}, nil }
	result, err := runStoreResetClock(dir, true, false, read, clockIsSynchronized)
	if err == nil || result.Done {
		t.Fatalf("malformed clock reading applied: %+v, %v", result, err)
	}
	if pending, err := firewall.ClockResetPending(dir); err != nil || !pending {
		t.Fatalf("missing marker after a failed ledger write: %t, %v", pending, err)
	}
	if _, err := runStoreResetClock(dir, false, false, read, clockIsSynchronized); err != nil {
		t.Fatal(err)
	}
	if pending, err := firewall.ClockResetPending(dir); err != nil || pending {
		t.Fatalf("did not abandon uncommitted reset: %t, %v", pending, err)
	}
	if !savedAdmissionClock(t, dir).Equal(at.Add(back)) || !blockExpiry(t, dir).Equal(at.Add(back+time.Hour)) {
		t.Fatal("failed ledger write moved the saved clock or expiry")
	}
}

func TestStoreResetClockRefusesLinkedMissingFirewall(t *testing.T) {
	recordActions(t)
	at := time.Now().Round(0).UTC()
	dir := aheadState(t, at, time.Hour)
	fw := filepath.Join(dir, "firewall")
	if err := os.Rename(fw, fw+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fw+".missing", fw); err != nil {
		t.Fatal(err)
	}
	read := func() (admission.ClockReading, error) {
		return admission.ClockReading{Wall: at, BootID: resetClockBoot, SinceBoot: time.Hour}, nil
	}
	if res, err := runStoreResetClock(dir, true, false, read, clockIsSynchronized); err == nil || res.Done {
		t.Errorf("reset with unavailable firewall: %+v, %v", res, err)
	}
	if got := savedAdmissionClock(t, dir); !got.Equal(at.Add(time.Hour)) {
		t.Errorf("ledger moved to %v", got)
	}
}
