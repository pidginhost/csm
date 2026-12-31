package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

const resetBack = 30 * time.Minute

var resetMark = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func ledgerMoved() (time.Time, error) { return resetMark.Add(-resetBack), nil }

// resetRows are the rows of a host whose clock ran ahead, moved back or not.
func resetRows(back time.Duration, extra ...string) firewall.FirewallState {
	s := firewall.FirewallState{
		Blocked:    []firewall.BlockedEntry{{IP: "192.0.2.50", ActionID: "act_two", BlockedAt: resetMark.Add(-back), ExpiresAt: resetMark.Add(time.Hour - back)}, {IP: "192.0.2.51", Reason: "permanent", BlockedAt: resetMark.Add(-time.Hour)}},
		BlockedNet: []firewall.SubnetEntry{{CIDR: "198.51.100.0/24", BlockedAt: resetMark.Add(-back), ExpiresAt: resetMark.Add(2*time.Hour - back)}},
		Allowed:    []firewall.AllowedEntry{},
	}
	for _, ip := range extra {
		s.Blocked = append(s.Blocked, firewall.BlockedEntry{IP: ip, ActionID: "act_three", BlockedAt: resetMark.Add(-back), ExpiresAt: resetMark.Add(3*time.Hour - back)})
	}
	return s
}

func resetClock(back time.Duration) firewall.LeaseCheckpoint {
	return firewall.LeaseCheckpoint{Lease: resetMark.Add(-back), BootID: "boot", SinceBoot: time.Minute}
}

// newResetHost is a switched host with resetRows and resetClock saved.
func newResetHost(t *testing.T) (settleHost, *FirewallDB) {
	t.Helper()
	h := settleHost{path: t.TempDir()}
	h.dir = filepath.Join(h.path, "firewall")
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SaveLeaseCheckpoint(resetClock(0)); err != nil {
		t.Fatal(err)
	}
	h.save(t, d, resetRows(0))
	return h, d
}

func (h settleHost) save(t *testing.T, d *FirewallDB, state firewall.FirewallState) {
	t.Helper()
	revision, err := d.FirewallRevision()
	if err == nil {
		_, err = d.ReplaceFirewallState(revision, state)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// olderMarker makes a marker as 4.26 writes it: from the files alone.
func (h settleHost) olderMarker(t *testing.T) {
	t.Helper()
	if err := firewall.PrepareClockReset(h.path, nil, resetBack, resetMark); err != nil {
		t.Fatal(err)
	}
}

// olderFinish is how 4.26 finishes a reset: on the files, without a stamp.
func (h settleHost) olderFinish(t *testing.T) {
	t.Helper()
	before := filesOf(t, h.dir)
	// The released finisher ignores fields added with the database.
	if data, ok := before["clock_reset.json"]; ok {
		var marker map[string]json.RawMessage
		if err := json.Unmarshal([]byte(data), &marker); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"revision", "saved_lease", "moved"} {
			delete(marker, field)
		}
		legacy, err := json.Marshal(marker)
		h.write(t, "clock_reset.json", legacy, err)
	}
	if err := firewall.FinishClockReset(h.path, nil, resetMark.Add(-resetBack)); err != nil {
		t.Fatal(err)
	}
	for name, data := range filesOf(t, h.dir) {
		if !strings.HasSuffix(name, ".json") || reflect.DeepEqual(before[name], data) {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(data), &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, "copy")
		plain, err := json.Marshal(fields)
		h.write(t, name, plain, err)
	}
	// It goes on with what its files hold now.
	files, err := h.files(t)
	if err != nil || files.stateErr != nil || !files.state.Blocked[0].ExpiresAt.Equal(resetMark.Add(time.Hour-resetBack)) || !files.lease.Lease.Equal(resetMark.Add(-resetBack)) {
		t.Fatalf("the older version goes on with %+v, %v", files, err)
	}
}

// wantReset opens the host as a start does and compares rows and clock, in
// the database and in the copies.
func (h settleHost) wantReset(t *testing.T, rows firewall.FirewallState, clock firewall.LeaseCheckpoint) FirewallSettled {
	t.Helper()
	d, settled, err := OpenFirewall(h.path, ledgerMoved)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	got, _, err := d.ReadFirewallState()
	if err != nil || !reflect.DeepEqual(got, rows) {
		t.Fatalf("rows = %+v, %v\nwant %+v", got, err, rows)
	}
	ck, err := d.ReadLeaseCheckpoint()
	if err != nil || ck == nil || *ck != clock {
		t.Fatalf("clock = %+v, %v; want %+v", ck, err, clock)
	}
	files, err := h.files(t)
	if err != nil || files.stateStamp == nil || files.leaseStamp == nil || !reflect.DeepEqual(files.state, rows) || *files.lease != clock {
		t.Fatalf("copies = %+v, %v", files, err)
	}
	if pending, err := firewall.ClockResetPending(h.path); err != nil || pending {
		t.Fatalf("still pending = %t, %v", pending, err)
	}
	return settled
}

var errCrash = errors.New("crash")

// crashingStore stops the reset before or after its nth save.
type crashingStore struct {
	*FirewallDB
	at    int
	after bool
	saves int
}

func (c *crashingStore) save(commit func() error) error {
	c.saves++
	if c.saves == c.at && !c.after {
		return errCrash
	}
	if err := commit(); err != nil {
		return err
	}
	if c.saves == c.at {
		return errCrash
	}
	return nil
}

func (c *crashingStore) SaveLeaseCheckpoint(ck firewall.LeaseCheckpoint) error {
	return c.save(func() error { return c.FirewallDB.SaveLeaseCheckpoint(ck) })
}

// Simulate a reset interrupted when the clock and rows were still saved
// separately. Both versions must also be able to resume that partial step.
func (c *crashingStore) ResetFirewallClock(revision uint64, s firewall.FirewallState, ck *firewall.LeaseCheckpoint) error {
	if ck != nil {
		if err := c.SaveLeaseCheckpoint(*ck); err != nil {
			return err
		}
	}
	return c.save(func() error {
		_, err := c.ReplaceFirewallState(revision, s)
		return err
	})
}

// Whichever version starts a reset, and wherever it is interrupted, the next
// start of either version finishes it: every timed row and the clock move
// exactly once.
func TestClockResetMovesOnceAcrossVersions(t *testing.T) {
	for _, marker := range []string{"this", "older"} {
		for _, finisher := range []string{"this", "older"} {
			for _, copies := range []string{"written", "failing"} {
				for at := 1; at <= 3; at++ { // the third save is never reached: no crash
					for _, after := range []bool{false, true} {
						name := marker + " starts, " + finisher + " finishes, copies " + copies
						t.Run(name, func(t *testing.T) {
							h, d := newResetHost(t)
							if marker == "this" {
								if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
									t.Fatal(err)
								}
							} else {
								h.olderMarker(t)
							}
							if copies == "failing" {
								firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errors.New("disk full") }
								t.Cleanup(func() { firewallCopyWrite = nil })
							}
							err := firewall.FinishClockReset(h.path, &crashingStore{FirewallDB: d, at: at, after: after}, resetMark.Add(-resetBack))
							if (err != nil) != (at <= 2) || err != nil && !errors.Is(err, errCrash) {
								t.Fatalf("save %d: finish = %v", at, err)
							}
							if err = d.Close(); err != nil {
								t.Fatal(err)
							}
							firewallCopyWrite = nil
							if finisher == "older" {
								h.olderFinish(t)
							}
							h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
							h.wantReset(t, resetRows(resetBack), resetClock(resetBack)) // and stays there
						})
					}
				}
			}
		}
	}
}

// An older version can reset the clock without changing a row. If its copy was
// behind, the rows it never saw stay and move too.
func TestOlderClockResetKeepsRowsItsCopyLacked(t *testing.T) {
	for _, crash := range []int{0, 1, 2} {
		h, d := newResetHost(t)
		firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errors.New("disk full") }
		t.Cleanup(func() { firewallCopyWrite = nil })
		later := resetClock(0)
		later.Lease, later.SinceBoot = later.Lease.Add(time.Minute), 2*time.Minute
		if err := d.SaveLeaseCheckpoint(later); err != nil {
			t.Fatal(err)
		}
		h.save(t, d, resetRows(0, "192.0.2.52"))
		firewallCopyWrite = nil
		h.olderMarker(t)
		if crash > 0 {
			err := firewall.FinishClockReset(h.path, &crashingStore{FirewallDB: d, at: crash, after: true}, resetMark.Add(-resetBack))
			if !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		later.Lease = later.Lease.Add(-resetBack)
		settled := h.wantReset(t, resetRows(resetBack, "192.0.2.52"), later)
		if settled.Imported || settled.Recovered != nil {
			t.Fatalf("crash %d: the outdated copy was used: %+v", crash, settled)
		}
	}
}

// The older version also changed the lists before its reset: its file wins.
// The clock it left alone still moves in the database.
func TestOlderClockResetWithItsOwnRows(t *testing.T) {
	for _, crash := range []bool{false, true} {
		for _, finisher := range []string{"this", "older"} {
			h, d := newResetHost(t)
			data, err := json.Marshal(resetRows(0, "192.0.2.53"))
			h.write(t, "state.json", data, err)
			h.olderMarker(t)
			if crash {
				if err := firewall.FinishClockReset(h.path, &crashingStore{FirewallDB: d, at: 1, after: true}, resetMark.Add(-resetBack)); !errors.Is(err, errCrash) {
					t.Fatal(err)
				}
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if finisher == "older" {
				h.olderFinish(t)
			}
			if settled := h.wantReset(t, resetRows(resetBack, "192.0.2.53"), resetClock(resetBack)); !settled.Imported {
				t.Fatalf("settled = %+v", settled)
			}
		}
	}
}

// It only saved its own clock. The clock moves in its file, the rows here.
func TestOlderClockResetWithItsOwnClock(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	own := resetClock(0)
	own.BootID = "later boot"
	data, err := json.Marshal(own)
	h.write(t, "lease.json", data, err)
	h.olderMarker(t)
	own.Lease = own.Lease.Add(-resetBack)
	h.wantReset(t, resetRows(resetBack), own)
}

// A damaged clock file is no one's: the saved clock moves.
func TestOlderClockResetWithADamagedClock(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.write(t, "lease.json", []byte(`{"boot_id":"boot"}`), nil)
	h.olderMarker(t)
	h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
}

// With the database lost, the copy is moved and is still known as our copy.
func TestClockResetOnTheCopyOfALostDatabase(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		h, d := newResetHost(t)
		if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if damaged {
			damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return putFirst(tx.Bucket(firewallRowBuckets[0]), []byte("{}")) })
		} else if err := os.Remove(filepath.Join(h.dir, FirewallJournalName)); err != nil {
			t.Fatal(err)
		}
		if settled := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); settled.Recovered == nil {
			t.Fatalf("the loss is not reported: %+v", settled)
		}
	}
}

// The ledger never moved, so nothing here does.
func TestPreparedClockResetIsDropped(t *testing.T) {
	h, d := newResetHost(t)
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
		t.Fatal(err)
	}
	if err := firewall.FinishClockReset(h.path, d, resetMark); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.wantReset(t, resetRows(0), resetClock(0))
}

// The marker names the copies for an older version. Without current ones it
// would finish the reset on rows that are not the saved ones.
func TestPrepareClockResetNeedsCurrentCopies(t *testing.T) {
	for name, spoil := range map[string]func(settleHost, *FirewallDB){
		"missing rows":  func(h settleHost, _ *FirewallDB) { _ = os.Remove(filepath.Join(h.dir, "state.json")) },
		"missing clock": func(h settleHost, _ *FirewallDB) { _ = os.Remove(filepath.Join(h.dir, "lease.json")) },
		"outdated": func(h settleHost, d *FirewallDB) {
			firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errors.New("disk full") }
			h.save(t, d, resetRows(0, "192.0.2.52"))
			firewallCopyWrite = nil
		},
		"outdated clock": func(h settleHost, d *FirewallDB) {
			firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errors.New("disk full") }
			if err := d.SaveLeaseCheckpoint(testClock(5)); err != nil {
				t.Fatal(err)
			}
			firewallCopyWrite = nil
		},
	} {
		h, d := newResetHost(t)
		spoil(h, d)
		if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err == nil {
			t.Errorf("%s: prepared", name)
		}
		if pending, err := firewall.ClockResetPending(h.path); err != nil || pending {
			t.Errorf("%s: pending = %t, %v", name, pending, err)
		}
		if err := errors.Join(d.RefreshCopy(), firewall.PrepareClockReset(h.path, d, resetBack, resetMark), d.Close()); err != nil {
			t.Errorf("%s: after the copies were written: %v", name, err)
		}
	}
}

// The command and the start of the daemon finish a reset before the ledger
// ticks, without settling anything else.
func TestFinishFirewallClockReset(t *testing.T) {
	h, d := newResetHost(t)
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
		t.Fatal(err)
	}
	if err := FinishFirewallClockReset(h.path, ledgerMoved); !errors.Is(err, firewall.ErrStateHeld) {
		t.Fatalf("finished beside the daemon: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := FinishFirewallClockReset(h.path, noMark); err == nil {
		t.Fatal("finished without the ledger's clock")
	}
	if err := FinishFirewallClockReset(h.path, ledgerMoved); err != nil {
		t.Fatal(err)
	}
	if pending, err := firewall.ClockResetPending(h.path); err != nil || pending {
		t.Fatalf("pending = %t, %v", pending, err)
	}
	h.wantReset(t, resetRows(resetBack), resetClock(resetBack))

	// A host that was never switched is moved on its files and stays so.
	old := newSettleHost(t, "absent")
	data, err := json.Marshal(resetRows(0))
	old.write(t, "state.json", data, err)
	old.olderMarker(t)
	if err := FinishFirewallClockReset(old.path, ledgerMoved); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(old.dir, FirewallJournalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a database was made: %v", err)
	}
	if rows, err := ReadFirewallRows(old.path); err != nil || !reflect.DeepEqual(rows, resetRows(resetBack)) {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
}

// Damage is for settling to report, not for the reset to write over.
func TestClockResetLeavesUnreadableRowsAlone(t *testing.T) {
	h, d := newResetHost(t)
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.write(t, "state.json", []byte("{broken"), nil)
	if err := FinishFirewallClockReset(h.path, ledgerMoved); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(h.dir, "state.json")); err != nil || string(data) != "{broken" {
		t.Fatalf("state.json = %q, %v", data, err)
	}
	if settled := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); len(settled.SetAside) != 1 {
		t.Fatalf("settled = %+v", settled)
	}
}

// 4.26 answers "{}" by removing state.json, which would no longer tell the
// next start that the rows are gone. Other content stays as it is.
func TestSettleRewritesAnEmptyWindow(t *testing.T) {
	for snapshot, rewritten := range map[string]bool{"{}": true, "": false, `{"blocked":[{"ip":"192.0.2.50"}]}`: false, "{broken": false} {
		h, d := newResetHost(t)
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		h.write(t, "rollback.nft.state.json", []byte(snapshot), nil)
		h.wantReset(t, resetRows(0), resetClock(0))
		data, err := os.ReadFile(filepath.Join(h.dir, "rollback.nft.state.json"))
		if err != nil || (string(data) != snapshot) != rewritten {
			t.Fatalf("%q became %q, %v", snapshot, data, err)
		}
		if !rewritten {
			continue
		}
		// 4.26 rolls the window back: it copies what the snapshot holds.
		h.write(t, "state.json", data, nil)
		h.wantReset(t, firewall.FirewallState{}, resetClock(0))
	}
}

// Rows of an open window move with the reset, once.
func TestClockResetMovesTheWindow(t *testing.T) {
	h, d := newResetHost(t)
	window := filepath.Join(h.dir, "rollback.nft.state.json")
	data, err := json.Marshal(resetRows(0))
	h.write(t, "rollback.nft.state.json", data, err)
	if err = firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
		t.Fatal(err)
	}
	for at := 1; at <= 2; at++ {
		if err = firewall.FinishClockReset(h.path, &crashingStore{FirewallDB: d, at: 1, after: true}, resetMark.Add(-resetBack)); !errors.Is(err, errCrash) {
			t.Fatalf("finish %d = %v", at, err)
		}
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
	data, err = os.ReadFile(window)
	if err != nil {
		t.Fatal(err)
	}
	if rows, ours, err := firewall.DecodeStateFile(data); err != nil || ours != nil || !reflect.DeepEqual(rows, resetRows(resetBack)) {
		t.Fatalf("window = %+v, stamp %v, %v", rows, ours, err)
	}
}

func (h settleHost) files(t *testing.T) (firewallFiles, error) {
	t.Helper()
	root, err := openFirewallDir(h.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	return readFirewallFiles(root)
}

// Settling keeps the clock of a database whose rows are damaged. A reset it
// did not take part in must not be undone that way.
func TestClockResetHoldsBesideADamagedDatabase(t *testing.T) {
	for _, early := range []bool{true, false} {
		h, d := newResetHost(t)
		if err := errors.Join(firewall.PrepareClockReset(h.path, d, resetBack, resetMark), d.Close()); err != nil {
			t.Fatal(err)
		}
		damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error {
			b := tx.Bucket(firewallRowBuckets[0])
			k, _ := b.Cursor().First()
			return b.Put(k, []byte("{"))
		})
		if early { // as the daemon does before the ledger's clock ticks
			if err := FinishFirewallClockReset(h.path, ledgerMoved); err != nil {
				t.Fatal(err)
			}
		}
		if got := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); got.Recovered == nil {
			t.Fatalf("early %t: the damage was not reported: %+v", early, got)
		}
	}
}
