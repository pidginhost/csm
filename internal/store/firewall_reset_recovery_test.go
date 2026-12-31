package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

// A sync error can arrive after the new pages became visible. Even then the
// database must show the rows and checkpoint from the same side of the reset.
func TestClockResetCommitsRowsWithClock(t *testing.T) {
	for _, published := range []bool{false, true} {
		h, d := newResetHost(t)
		if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
			t.Fatal(err)
		}
		t.Run(map[bool]string{true: "published", false: "refused"}[published], func(t *testing.T) {
			hookBoltUpdate(t, func(db *bolt.DB, fn func(*bolt.Tx) error) error {
				if published {
					if err := db.Update(fn); err != nil {
						return err
					}
				}
				return errCrash
			})
			if err := firewall.FinishClockReset(h.path, d, resetMark.Add(-resetBack)); !errors.Is(err, errCrash) {
				t.Fatalf("commit error = %v", err)
			}
			back := time.Duration(0)
			if published {
				back = resetBack
			}
			rows, _, rowsErr := d.ReadFirewallState()
			clock, clockErr := d.ReadLeaseCheckpoint()
			if rowsErr != nil || clockErr != nil || clock == nil || *clock != resetClock(back) || !reflect.DeepEqual(rows, resetRows(back)) {
				t.Errorf("inconsistent commit: %+v, %v, %+v, %v", rows, rowsErr, clock, clockErr)
			}
		})
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
	}
}

func TestClockResetKeepsRecoveryPending(t *testing.T) {
	h, d := newResetHost(t)
	if err := errors.Join(d.Close(), os.Remove(filepath.Join(h.dir, FirewallJournalName))); err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errCrash }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if _, _, err := OpenFirewall(h.path, noMark); !errors.Is(err, errCrash) {
		t.Fatalf("interrupted import: %v", err)
	}
	h.olderMarker(t)
	if err := FinishFirewallClockReset(h.path, ledgerMoved); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenFirewall(h.path, ledgerMoved); !errors.Is(err, errCrash) {
		t.Fatalf("unfinished recovery allowed changes: %v", err)
	}
	firewallCopyWrite = nil
	if got := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); got.Recovered == nil {
		t.Fatalf("lost recovery report: %+v", got)
	}
}

func TestClockResetKeepsFreshHost(t *testing.T) {
	h := newSettleHost(t, "absent")
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	h.olderMarker(t)
	if err = errors.Join(d.Close(), FinishFirewallClockReset(h.path, ledgerMoved)); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadFirewallRows(h.path); !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Fatalf("reset turned a fresh host into saved empty lists: %v", err)
	}
}

func TestClockResetKeepsDamagedFiles(t *testing.T) {
	for _, brokenCopy := range []bool{false, true} {
		h, d := newResetHost(t)
		h.olderMarker(t)
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		h.write(t, FirewallJournalName, nil, nil)
		if brokenCopy {
			h.write(t, firewallStateCopy, []byte("{"), nil)
		}
		if err := FinishFirewallClockReset(h.path, ledgerMoved); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(filepath.Join(h.dir, FirewallJournalName)); err != nil || info.Size() != 0 {
			t.Errorf("early reset changed the truncated database: %v, %v", info, err)
		}
		if !brokenCopy {
			if found := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); len(found.SetAside) != 1 || found.Recovered == nil {
				t.Errorf("lost damaged database: %+v", found)
			}
			continue
		}
		if found := h.wantReset(t, firewall.FirewallState{}, resetClock(resetBack)); len(found.SetAside) != 2 || !found.StartedEmpty {
			t.Errorf("lost damaged files: %+v", found)
		}
	}
}

func TestClockResetUsesReadableClockBesideDamagedRows(t *testing.T) {
	for _, mode := range []string{"absent", "behind", "damaged"} {
		t.Run(mode, func(t *testing.T) {
			h, d := newResetHost(t)
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "absent":
				if err := os.Remove(filepath.Join(h.dir, firewallLeaseCopy)); err != nil {
					t.Fatal(err)
				}
			case "behind":
				data, err := firewall.EncodeLeaseCopy(resetClock(time.Minute), "prior", 1)
				h.write(t, firewallLeaseCopy, data, err)
			case "damaged":
				h.write(t, firewallLeaseCopy, []byte("{"), nil)
			}
			h.olderMarker(t)
			damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return putFirst(tx.Bucket(firewallRowBuckets[0]), []byte("{}")) })
			for range 2 {
				if err := FinishFirewallClockReset(h.path, ledgerMoved); err != nil {
					t.Fatal(err)
				}
			}
			if got := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); got.Recovered == nil {
				t.Fatalf("damage not reported: %+v", got)
			}
			if mode == "damaged" {
				m, err := filepath.Glob(filepath.Join(h.dir, firewallLeaseCopy+".unreadable-*"))
				if err != nil || len(m) != 1 {
					t.Fatalf("damaged clock lost: %v, %v", m, err)
				}
			}
		})
	}
}

func TestClockResetKeepsOldMarkerClockForOlderFinisher(t *testing.T) {
	h, d := newResetHost(t)
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errCrash }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if err := d.SaveLeaseCheckpoint(resetClock(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	h.olderMarker(t)
	if err := errors.Join(firewall.FinishClockReset(h.path, d, resetMark.Add(-resetBack)), d.Close()); err != nil {
		t.Fatal(err)
	}
	// The older version only knows the original lease field.
	raw, err := os.ReadFile(filepath.Join(h.dir, "clock_reset.json"))
	if err != nil {
		t.Fatal(err)
	}
	var marker struct{ Lease firewall.LeaseCheckpoint }
	if err := json.Unmarshal(raw, &marker); err != nil || marker.Lease != resetClock(0) {
		t.Fatalf("older version can no longer identify its clock: %+v, %v", marker, err)
	}
	firewallCopyWrite = nil
	h.olderFinish(t)
	h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
}

func TestClockResetAfterEitherCopyFails(t *testing.T) {
	for _, file := range []string{firewallStateCopy, firewallLeaseCopy} {
		for _, older := range []bool{false, true} {
			h, d := newResetHost(t)
			if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
				t.Fatal(err)
			}
			firewallCopyWrite = func(root *safepath.Dir, name string, data []byte) error {
				if name == file {
					return errCrash
				}
				return writeFirewallCopy(root, name, data)
			}
			t.Cleanup(func() { firewallCopyWrite = nil })
			err := firewall.FinishClockReset(h.path, d, resetMark.Add(-resetBack))
			firewallCopyWrite = nil
			if !errors.Is(d.CopyError(), errCrash) || err != nil {
				t.Fatalf("failed %s: %v, %v", file, err, d.CopyError())
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if pending, err := firewall.ClockResetPending(h.path); !pending || err != nil {
				t.Fatalf("discarded marker: %v, %v", pending, err)
			}
			if older {
				h.olderFinish(t)
			}
			h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
		}
	}
}

func TestClockResetAfterLossOfBothClockFiles(t *testing.T) {
	h, d := newResetHost(t)
	if err := errors.Join(firewall.PrepareClockReset(h.path, d, resetBack, resetMark), d.Close()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FirewallJournalName, firewallLeaseCopy} {
		if err := os.Remove(filepath.Join(h.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); got.Recovered == nil {
		t.Fatalf("damage not reported: %+v", got)
	}
}

func TestClockResetWithDirectoryForRows(t *testing.T) {
	h, d := newResetHost(t)
	h.olderMarker(t)
	path := filepath.Join(h.dir, firewallStateCopy)
	if err := errors.Join(d.Close(), os.Remove(path), os.Mkdir(path, 0o700)); err != nil {
		t.Fatal(err)
	}
	if got := h.wantReset(t, resetRows(resetBack), resetClock(resetBack)); len(got.SetAside) != 1 {
		t.Fatalf("damage not reported: %+v", got)
	}
}

func TestClockResetRefusesLinkedRollback(t *testing.T) {
	h, d := newResetHost(t)
	defer func() { _ = d.Close() }()
	if err := os.Symlink(firewallStateCopy, filepath.Join(h.dir, "rollback.nft.state.json")); err != nil {
		t.Fatal(err)
	}
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err == nil {
		t.Fatal("prepared a reset on a linked rollback")
	}
}

func TestClockResetRefusesOtherRowsAtSameRevision(t *testing.T) {
	h, d := newResetHost(t)
	defer func() { _ = d.Close() }()
	rev, err := d.FirewallRevision()
	if err != nil {
		t.Fatal(err)
	}
	data, err := firewall.EncodeStateCopy(resetRows(0, "192.0.2.54"), "earlier", rev)
	h.write(t, firewallStateCopy, data, err)
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err == nil {
		t.Fatal("prepared a reset on a different set of rows")
	}
}

func TestSettleDropsStampFromOldWindow(t *testing.T) {
	h, d := newResetHost(t)
	data, err := os.ReadFile(filepath.Join(h.dir, firewallStateCopy))
	h.write(t, "rollback.nft.state.json", data, err)
	h.save(t, d, resetRows(0, "192.0.2.55"))
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	h.wantReset(t, resetRows(0, "192.0.2.55"), resetClock(0))
	data, err = os.ReadFile(filepath.Join(h.dir, "rollback.nft.state.json"))
	h.write(t, firewallStateCopy, data, err)
	if got := h.wantReset(t, resetRows(0), resetClock(0)); !got.Imported {
		t.Fatalf("older rollback ignored: %+v", got)
	}
}

func TestClockResetRecoversRecordedClockAfterDatabaseLoss(t *testing.T) {
	h, d := newResetHost(t)
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errCrash }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if err := d.SaveLeaseCheckpoint(resetClock(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	h.olderMarker(t)
	// The newer version recorded the database clock and then stopped.
	err := firewall.FinishClockReset(h.path, &crashingStore{FirewallDB: d, at: 1}, resetMark.Add(-resetBack))
	if !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	firewallCopyWrite = nil
	if err := errors.Join(d.Close(), os.Remove(filepath.Join(h.dir, FirewallJournalName))); err != nil {
		t.Fatal(err)
	}
	if got := h.wantReset(t, resetRows(resetBack), resetClock(resetBack-time.Minute)); got.Recovered == nil {
		t.Fatal("lost the recovery report")
	}
}

func TestClockResetDoesNotForgetAMoveWhenLedgerCatchesUp(t *testing.T) {
	h, d := newResetHost(t)
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errCrash }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if err := firewall.FinishClockReset(h.path, d, resetMark.Add(-resetBack)); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := FinishFirewallClockReset(h.path, func() (time.Time, error) { return resetMark.Add(time.Second), nil }); err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = nil
	if pending, err := firewall.ClockResetPending(h.path); err != nil || !pending {
		t.Fatalf("forgot the completed move while both copies were behind: %t, %v", pending, err)
	}
	if err := os.Remove(filepath.Join(h.dir, FirewallJournalName)); err != nil {
		t.Fatal(err)
	}
	if err := FinishFirewallClockReset(h.path, func() (time.Time, error) { return resetMark.Add(time.Second), nil }); err != nil {
		t.Fatal(err)
	}
	h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
}

func TestClockResetRequiresDurableCopies(t *testing.T) {
	h, d := newResetHost(t)
	firewallCopyWrite = func(root *safepath.Dir, name string, data []byte) error {
		if err := writeFirewallCopy(root, name, data); err != nil {
			return err
		}
		return errCrash
	}
	t.Cleanup(func() { firewallCopyWrite = nil })
	if err := d.RefreshCopy(); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	if err := firewall.PrepareClockReset(h.path, d, resetBack, resetMark); err == nil {
		t.Error("prepared with a failed sync")
	}
	write := firewallCopyWrite
	firewallCopyWrite = nil
	if err := errors.Join(d.RefreshCopy(), firewall.PrepareClockReset(h.path, d, resetBack, resetMark)); err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = write
	if err := firewall.FinishClockReset(h.path, d, resetMark.Add(-resetBack)); err != nil {
		t.Fatal(err)
	}
	if pending, err := firewall.ClockResetPending(h.path); !pending || err != nil {
		t.Errorf("dropped the marker after failed copy sync: %t, %v", pending, err)
	}
	firewallCopyWrite = nil
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.wantReset(t, resetRows(resetBack), resetClock(resetBack))
}
