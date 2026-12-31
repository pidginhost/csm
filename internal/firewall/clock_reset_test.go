package firewall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// clockResetDir is a state directory whose rows were written while the clock
// was years ahead, and the state it must become when set back.
func clockResetDir(t *testing.T, at time.Time, back time.Duration) (string, FirewallState, FirewallState) {
	t.Helper()
	wrong := at.Add(back)
	before := FirewallState{
		Blocked: []BlockedEntry{
			{IP: "192.0.2.1", Reason: "ahead", BlockedAt: wrong.Add(-time.Hour), ExpiresAt: wrong.Add(time.Hour), ActionID: "act_1"},
			{IP: "192.0.2.2", Reason: "before the clock went wrong", BlockedAt: at.Add(-time.Hour), ExpiresAt: at.Add(time.Hour)},
			{IP: "192.0.2.3", Reason: "permanent", BlockedAt: at.Add(-time.Hour)},
		},
		BlockedNet: []SubnetEntry{
			{CIDR: "198.51.100.0/25", Reason: "admission", BlockedAt: wrong, ExpiresAt: wrong.Add(time.Hour), ActionID: "act_2"},
			{CIDR: "198.51.100.128/25", Reason: "legacy, right clock", BlockedAt: at.Add(-time.Minute), ExpiresAt: at.Add(time.Hour)},
			{CIDR: "203.0.113.0/24", Reason: "legacy, wrong clock", BlockedAt: wrong, ExpiresAt: wrong.Add(time.Hour)},
		},
		Allowed:     []AllowedEntry{{IP: "192.0.2.9", Reason: "temporary", ExpiresAt: at.Add(time.Hour)}},
		PortAllowed: []PortAllowEntry{{IP: "192.0.2.8", Port: 22, Proto: "tcp"}},
	}
	after := FirewallState{Allowed: before.Allowed, PortAllowed: before.PortAllowed}
	after.Blocked = append(after.Blocked, before.Blocked...)
	after.BlockedNet = append(after.BlockedNet, before.BlockedNet...)
	after.Blocked[0].BlockedAt, after.Blocked[0].ExpiresAt = at.Add(-time.Hour), at.Add(time.Hour)
	for _, i := range []int{0, 2} {
		after.BlockedNet[i].BlockedAt, after.BlockedNet[i].ExpiresAt = at, at.Add(time.Hour)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeClockResetFile(t, dir, "state.json", before)
	writeClockResetFile(t, dir, leaseCheckpointFile, LeaseCheckpoint{Lease: wrong, BootID: "boot", SinceBoot: time.Minute})
	return dir, before, after
}

func writeClockResetFile(t *testing.T, dir, name string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "firewall", name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantClockReset(t *testing.T, what, dir string, state FirewallState, lease time.Time) {
	t.Helper()
	var got FirewallState
	var ck LeaseCheckpoint
	for name, v := range map[string]any{"state.json": &got, leaseCheckpointFile: &ck} {
		data, err := os.ReadFile(filepath.Join(dir, "firewall", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(got, state) {
		t.Errorf("%s: state = %+v\nwant %+v", what, got, state)
	}
	if want := (LeaseCheckpoint{Lease: lease, BootID: "boot", SinceBoot: time.Minute}); ck != want {
		t.Errorf("%s: lease = %+v, want %+v", what, ck, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "firewall", clockResetFile)); !os.IsNotExist(err) {
		t.Errorf("%s: the marker is left: %v", what, err)
	}
}

// Setting the clock back moves every block dated on the wrong clock by the
// same amount as the ledger, and leaves one from before it, whichever step a crash interrupts, and only once.
func TestClockResetSurvivesACrashAtEachStep(t *testing.T) {
	const back = 5 * 365 * 24 * time.Hour
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	mark := at.Add(back)
	for _, step := range []string{"none", "after the ledger", "after the state", "after the lease"} {
		dir, _, after := clockResetDir(t, at, back)
		if err := PrepareClockReset(dir, nil, back, mark); err != nil {
			t.Fatal(err)
		}
		switch step {
		case "after the state":
			writeClockResetFile(t, dir, "state.json", after)
		case "after the lease":
			writeClockResetFile(t, dir, "state.json", after)
			writeClockResetFile(t, dir, leaseCheckpointFile, LeaseCheckpoint{Lease: at, BootID: "boot", SinceBoot: time.Minute})
		}
		for range 2 {
			if err := FinishClockReset(dir, nil, at); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
		}
		wantClockReset(t, step, dir, after, at)
	}
	// The ledger never moved: neither do the rows.
	dir, before, _ := clockResetDir(t, at, back)
	if err := PrepareClockReset(dir, nil, back, mark); err != nil {
		t.Fatal(err)
	}
	if err := FinishClockReset(dir, nil, mark); err != nil {
		t.Fatal(err)
	}
	wantClockReset(t, "ledger not moved", dir, before, mark)
}

// Without a firewall there is nothing to move, and rows that cannot be read
// stop the command before anything changed.
func TestClockResetRefusesUnreadableRows(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	empty := t.TempDir()
	if err := PrepareClockReset(empty, nil, time.Hour, at); err != nil {
		t.Fatal(err)
	}
	if err := FinishClockReset(empty, nil, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
		t.Fatalf("a host without a firewall got %v, %v", entries, err)
	}
	dir, _, _ := clockResetDir(t, at, time.Hour)
	if err := os.WriteFile(filepath.Join(dir, "firewall", "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareClockReset(dir, nil, time.Hour, at); err == nil {
		t.Fatal("damaged rows were accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "firewall", clockResetFile)); !os.IsNotExist(err) {
		t.Fatalf("a refused reset left a marker: %v", err)
	}
	// Rows alone, before the first lease checkpoint.
	dir, _, after := clockResetDir(t, at, 2*time.Hour)
	if err := os.Remove(filepath.Join(dir, "firewall", leaseCheckpointFile)); err != nil {
		t.Fatal(err)
	}
	if err := PrepareClockReset(dir, nil, 2*time.Hour, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := FinishClockReset(dir, nil, at); err != nil {
		t.Fatal(err)
	}
	var got FirewallState
	data, err := os.ReadFile(filepath.Join(dir, "firewall", "state.json"))
	if err == nil {
		err = json.Unmarshal(data, &got)
	}
	if err != nil || !reflect.DeepEqual(got.Blocked[0], after.Blocked[0]) {
		t.Fatalf("rows without a lease = %+v, %v", got, err)
	}
}

// A row still marked from a hold on the clock that ran ahead moves whole: a
// deadline left behind would keep the block until the wrong date.
func TestClockResetMovesTheHeldMark(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	const back = 400 * 24 * time.Hour
	dir, before, after := clockResetDir(t, at, back)
	stamp := func(at time.Time) HeldStamp { return HeldStamp{At: at, Until: at.Add(time.Hour)} }
	before.BlockedNet[2].Held, after.BlockedNet[2].Held = stamp(at.Add(back)), stamp(at)
	before.Blocked[1].Held, after.Blocked[1].Held = stamp(at.Add(back)), stamp(at)
	writeClockResetFile(t, dir, "state.json", before)
	if err := PrepareClockReset(dir, nil, back, at.Add(back)); err != nil {
		t.Fatal(err)
	}
	if err := FinishClockReset(dir, nil, at); err != nil {
		t.Fatal(err)
	}
	wantClockReset(t, "marked rows", dir, after, at)
}

func TestClockResetMovesPendingRollbackOnce(t *testing.T) {
	at := time.Now().UTC()
	const back = 48 * time.Hour
	dir, before, after := clockResetDir(t, at, back)
	const snapshot = "rollback.nft.state.json"
	before.Blocked[0].Reason = "prior block"
	after.Blocked[0].Reason = "prior block"
	writeClockResetFile(t, dir, snapshot, before)
	if err := PrepareClockReset(dir, nil, back, at.Add(back)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "firewall", clockResetFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err = FinishClockReset(dir, nil, at); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "firewall", snapshot))
		if err != nil {
			t.Fatal(err)
		}
		var state FirewallState
		if err = json.Unmarshal(got, &state); err != nil || !reflect.DeepEqual(state, after) {
			t.Fatalf("rollback rows after reset = %+v, %v, want %+v", state, err, after)
		}
	}
}

func TestPrepareClockResetRefusesDanglingLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "absent"), filepath.Join(dir, "firewall")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareClockReset(dir, nil, time.Hour, time.Now()); err == nil {
		t.Fatal("treated an unavailable firewall as missing")
	}
}
