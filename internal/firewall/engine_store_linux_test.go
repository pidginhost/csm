//go:build linux

package firewall

import (
	"errors"
	"os"
	"testing"
	"time"
)

// stateStoreWith changes single answers of a working store.
type stateStoreWith struct {
	StateStore
	read    func() error                                      // fails reads
	replace func(uint64, FirewallState) (uint64, error, bool) // true: this is the answer
}

func (s stateStoreWith) ReadFirewallState() (FirewallState, uint64, error) {
	if s.read != nil {
		if err := s.read(); err != nil {
			return FirewallState{}, 0, err
		}
	}
	return s.StateStore.ReadFirewallState()
}

func (s stateStoreWith) FirewallRevision() (uint64, error) {
	if s.read != nil {
		if err := s.read(); err != nil {
			return 0, err
		}
	}
	return s.StateStore.FirewallRevision()
}

func (s stateStoreWith) ReplaceFirewallState(expected uint64, state FirewallState) (uint64, error) {
	if s.replace != nil {
		if revision, err, done := s.replace(expected, state); done {
			return revision, err
		}
	}
	return s.StateStore.ReplaceFirewallState(expected, state)
}

// A rollback can put other rows back while a change is being prepared. The
// change was built from the rows before it and must not write those again.
func TestRollbackDuringChangeIsRefused(t *testing.T) {
	for _, reread := range []bool{false, true} {
		conn, sent := nftConnCapturingRules(t)
		e := newBlockedSetWireTestEngine(t, conn)
		if err := e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.1", Reason: "before"}); err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		prior := e.loadStateFile()
		next := copyFirewallState(prior)
		next.Blocked = append(next.Blocked, BlockedEntry{IP: "192.0.2.2", Reason: "change"})
		store := e.stateStore()
		_, revision, err := store.ReadFirewallState()
		if err != nil {
			t.Fatal(err)
		}
		restored := FirewallState{Blocked: []BlockedEntry{{IP: "192.0.2.9", Reason: "restored"}}}
		if _, err = store.ReplaceFirewallState(revision, restored); err != nil {
			t.Fatal(err)
		}
		if reread {
			// A lookup in the middle of the change must not hide it.
			_ = e.loadStateFile()
		}
		err = e.persistFirewallIntent(prior, next)
		e.mu.Unlock()
		if !errors.Is(err, ErrStateConflict) || len(*sent) != 0 {
			t.Fatalf("reread %v: change = %v, %d messages sent", reread, err, len(*sent))
		}
		if e.IsBlocked("192.0.2.1") || e.IsBlocked("192.0.2.2") || !e.IsBlocked("192.0.2.9") {
			t.Fatalf("reread %v: the restored rows did not stand", reread)
		}
		if err = e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.3", Reason: "next change"}); err != nil {
			t.Fatalf("reread %v: the next change = %v", reread, err)
		}
	}
}

// A commit without an answer may or may not have happened. Both ways the
// rows from before the change stand afterwards.
func TestUncertainCommitRestoresPriorRows(t *testing.T) {
	for _, visible := range []bool{false, true} {
		e := &Engine{statePath: t.TempDir()}
		if err := e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.1", Reason: "before"}); err != nil {
			t.Fatal(err)
		}
		inner, calls := e.stateStore(), 0
		e.state = stateStoreWith{StateStore: inner, replace: func(expected uint64, state FirewallState) (uint64, error, bool) {
			calls++
			if calls > 1 {
				return 0, nil, false
			}
			if visible {
				if _, err := inner.ReplaceFirewallState(expected, state); err != nil {
					t.Fatal(err)
				}
			}
			return 0, ErrStateCommitUncertain, true
		}}
		e.mu.Lock()
		prior := e.loadStateFile()
		next := copyFirewallState(prior)
		next.Blocked = append(next.Blocked, BlockedEntry{IP: "192.0.2.2", Reason: "change", BlockedAt: time.Now()})
		err := e.persistFirewallIntent(prior, next)
		e.mu.Unlock()
		if !errors.Is(err, ErrStateCommitUncertain) {
			t.Fatalf("visible %v: change = %v", visible, err)
		}
		saved, _, err := inner.ReadFirewallState()
		if err != nil || len(saved.Blocked) != 1 || saved.Blocked[0].IP != "192.0.2.1" {
			t.Fatalf("visible %v: rows = %+v, %v", visible, saved, err)
		}
		if !e.IsBlocked("192.0.2.1") || e.IsBlocked("192.0.2.2") {
			t.Fatalf("visible %v: the engine does not show the saved rows", visible)
		}
	}
}

// A database that stops answering must not empty the running firewall.
func TestUnreadableStoreKeepsRunningState(t *testing.T) {
	e := &Engine{statePath: t.TempDir()}
	if err := e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.1", Reason: "before"}); err != nil {
		t.Fatal(err)
	}
	fault := ErrStateCorrupt
	e.state = stateStoreWith{StateStore: e.stateStore(), read: func() error { return fault }, replace: func(uint64, FirewallState) (uint64, error, bool) { return 0, fault, fault != nil }}
	if !e.IsBlocked("192.0.2.1") {
		t.Fatal("a failed read dropped a block")
	}
	if err := e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.2", Reason: "refused"}); !errors.Is(err, ErrStateCorrupt) {
		t.Fatalf("change on an unreadable store = %v", err)
	}
	if !e.IsBlocked("192.0.2.1") || e.IsBlocked("192.0.2.2") {
		t.Fatal("a refused change altered the running state")
	}
	fault = nil
	if err := e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.2", Reason: "again"}); err != nil {
		t.Fatal(err)
	}
	if !e.IsBlocked("192.0.2.1") || !e.IsBlocked("192.0.2.2") {
		t.Fatal("the store answers again and a block is missing")
	}
}

func TestEngineNeedsAStore(t *testing.T) {
	if e, err := NewEngine(&FirewallConfig{}, t.TempDir(), nil); err == nil || e != nil {
		t.Fatalf("engine without a store = %v, %v", e, err)
	}
	prev := defaultStateStore
	t.Cleanup(func() { defaultStateStore = prev })
	defaultStateStore = func(string) StateStore { return noStateStore{} }
	dir := t.TempDir()
	e := &Engine{statePath: dir}
	if err := e.saveBlockedEntry(BlockedEntry{IP: "192.0.2.1"}); err == nil {
		t.Fatal("a change without a store reported success")
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Fatalf("files = %v, %v", left, err)
	}
}
