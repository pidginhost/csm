//go:build linux

package store

import (
	"errors"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

type interruptedStateRead struct {
	*FirewallDB
	fail bool
}

func (s *interruptedStateRead) ReadFirewallState() (firewall.FirewallState, uint64, error) {
	if s.fail {
		s.fail = false
		return firewall.FirewallState{}, 0, syscall.EIO
	}
	return s.FirewallDB.ReadFirewallState()
}

// The engine's cached view has one block. An unconfirmed change to the
// allows must put both original blocks back, including their action IDs.
func TestUnconfirmedAllowRemovalRestoresRawRows(t *testing.T) {
	h := newSettleHost(t, "rows")
	db, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	prior := firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{
			{IP: "192.0.2.50", ActionID: "act_one"},
			{IP: "192.0.2.50", ActionID: "act_two"},
		},
		// The second source keeps the address allowed without a kernel edit.
		Allowed: []firewall.AllowedEntry{
			{IP: "192.0.2.51", Source: firewall.SourceCLI},
			{IP: "192.0.2.51", Source: firewall.SourceWhitelist},
		},
	}
	before, err := db.ReplaceFirewallState(settleRevision, prior)
	if err != nil {
		t.Fatal(err)
	}
	e, err := firewall.NewEngine(&firewall.FirewallConfig{}, h.path, db)
	if err != nil {
		t.Fatal(err)
	}
	writes := 0
	hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		if updateErr := b.Update(fn); updateErr != nil {
			return updateErr
		}
		writes++
		if writes == 1 {
			return syscall.EIO
		}
		return nil
	})
	err = e.RemoveAllowIPBySource("192.0.2.51", firewall.SourceCLI)
	if !errors.Is(err, firewall.ErrStateCommitUncertain) || writes != 2 {
		t.Fatalf("allow removal = %v after %d writes", err, writes)
	}
	if got, rev, err := db.ReadFirewallState(); err != nil || rev != before+2 || !reflect.DeepEqual(got, prior) {
		t.Fatalf("restored revision %d = %+v, %v", rev, got, err)
	}
	if got, stamp := readStateCopy(t, h.dir); stamp == nil || stamp.Revision != before+2 || !reflect.DeepEqual(got, prior) {
		t.Fatal("the stamped copy lost the original rows")
	}
}

// Use a real engine mutation which needs no kernel sets. The next process
// must still find each original action, even when two share an address.
func TestUnconfirmedFirewallChangeOnRestart(t *testing.T) {
	for _, mode := range []string{"not committed", "visible", "interrupted read"} {
		t.Run(mode, func(t *testing.T) {
			h := newSettleHost(t, "rows")
			db, _, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			at := testClock(5).Lease
			prior := oneBlock("first")
			prior.Blocked[0].Held = firewall.HeldStamp{At: at}
			prior.Blocked[0].BlockedAt = at
			prior.Blocked[0].ActionID = "act_one"
			prior.Blocked = append(prior.Blocked, firewall.BlockedEntry{IP: "192.0.2.50", ActionID: "act_two"})
			before, err := db.ReplaceFirewallState(settleRevision, prior)
			if err != nil {
				t.Fatal(err)
			}
			state := &interruptedStateRead{FirewallDB: db}
			e, err := firewall.NewEngine(&firewall.FirewallConfig{}, h.path, state)
			if err != nil {
				t.Fatal(err)
			}
			e.SetBootClock(func() (string, time.Duration, error) { return "boot", time.Hour, nil })
			failed := false
			hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
				if failed {
					return b.Update(fn)
				}
				txErr := b.Update(func(tx *bolt.Tx) error {
					if writeErr := fn(tx); writeErr != nil {
						return writeErr
					}
					m, readErr := readFirewallMeta(tx)
					if readErr != nil || m.Revision == before {
						return readErr // clock checkpoint
					}
					failed = true
					if mode == "not committed" {
						return syscall.ENOSPC
					}
					return nil
				})
				if failed && txErr == nil {
					state.fail = mode == "interrupted read"
					return syscall.EIO
				}
				return txErr
			})
			if err = e.SettleHeldRows(); !failed || !errors.Is(err, firewall.ErrStateCommitUncertain) {
				t.Fatalf("moving held rows = %v", err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			db, got, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			rows, revision, err := db.ReadFirewallState()
			if err != nil || got.Imported || !reflect.DeepEqual(rows, prior) {
				t.Errorf("restart kept %d rows, want both original actions and the held mark: %v", len(rows.Blocked), err)
			}
			if copy, stamp := readStateCopy(t, h.dir); !reflect.DeepEqual(copy, prior) || stamp == nil || stamp.Revision != revision {
				t.Error("the copy does not match the previous rows at the current revision")
			}
			if ck, readErr := db.ReadLeaseCheckpoint(); readErr != nil || ck == nil || ck.SinceBoot != time.Hour {
				t.Errorf("checkpoint = %+v, %v", ck, readErr)
			}
			// Startup retries the move before asking the ledger which
			// actions are proven. It must still ask about both of them.
			restarted, err := firewall.NewEngine(&firewall.FirewallConfig{}, h.path, db)
			if err != nil {
				t.Fatal(err)
			}
			restarted.SetBootClock(func() (string, time.Duration, error) { return "boot", 2 * time.Hour, nil })
			if err = restarted.SettleHeldRows(); err != nil {
				t.Fatal(err)
			}
			if ids, readErr := restarted.BlockActionIDsForStartup(); readErr != nil || !reflect.DeepEqual(ids, []string{"act_one", "act_two"}) {
				t.Errorf("actions for the ledger after retry = %v, %v", ids, readErr)
			}
			moved, _, err := db.ReadFirewallState()
			if err != nil || len(moved.Blocked) != 2 || !moved.Blocked[0].Held.At.IsZero() ||
				!moved.Blocked[0].BlockedAt.After(at) || moved.Blocked[1] != prior.Blocked[1] || !reflect.DeepEqual(moved.Allowed, prior.Allowed) {
				t.Errorf("retry did not move only the held timer: %+v, %v", moved, err)
			}
		})
	}
}
