//go:build linux

package firewall

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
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

// Reading again to open the journal or find the current revision cannot
// repair a change already built from missing rows.
func TestFailedLoadCannotBecomeAWrite(t *testing.T) {
	for _, mode := range []string{"cold", "cached", "journal"} {
		t.Run(mode, func(t *testing.T) {
			f := newJournalFixture(t)
			e, inner := f.e, f.e.stateStore()
			if mode != "journal" {
				e.journalOn = false
			}
			_, revision, err := inner.ReadFirewallState()
			if err != nil {
				t.Fatal(err)
			}
			failures := 1
			if mode == "cached" {
				if !e.IsBlocked(journalBlocked) {
					t.Fatal("block not cached")
				}
				failures++ // both the revision check and the full read
			}
			fault := errors.New("temporary read failure")
			e.state = stateStoreWith{StateStore: inner, read: func() error {
				if failures > 0 {
					failures--
					return fault
				}
				return nil
			}}
			change := func() error { return e.AllowIPPort(journalFree, 443, "tcp", "operator", SourceCLI) }
			if err := change(); !errors.Is(err, fault) {
				t.Errorf("first change = %v, want the read error", err)
			}
			if got, err := inner.FirewallRevision(); err != nil || got != revision || f.sends != 0 {
				t.Fatalf("revision %d, want %d, error %v, sends %d", got, revision, err, f.sends)
			}
			if err := change(); err != nil {
				t.Fatal(err)
			}
			if rows := f.j.saved(); !hasBlock(rows, journalBlocked) || len(rows.PortAllowed) != 2 {
				t.Fatalf("retry lost rows: %+v", rows)
			}
		})
	}
}

func TestRollbackAfterAnEmptyLoadWins(t *testing.T) {
	e := &Engine{statePath: t.TempDir()}
	prior := e.loadStateFile()
	next := copyFirewallState(prior)
	next.Allowed = []AllowedEntry{{IP: journalFree}}
	if _, err := e.stateStore().ReplaceFirewallState(0, FirewallState{Blocked: []BlockedEntry{{IP: journalBlocked}}}); err != nil {
		t.Fatal(err)
	}
	_ = e.loadStateFile()
	if err := e.persistFirewallIntent(prior, next); !errors.Is(err, ErrStateConflict) || !e.IsBlocked(journalBlocked) {
		t.Fatalf("change built on an empty store = %v, restored block lost", err)
	}
}

// A rejected compare-and-swap before the kernel does not leave an
// interrupted action, even when the rollback changed the very same IP.
func TestRollbackConflictClosesJournalIntent(t *testing.T) {
	f := newJournalFixture(t)
	inner := f.e.stateStore()
	f.e.state = stateStoreWith{StateStore: inner, replace: func(expected uint64, _ FirewallState) (uint64, error, bool) {
		if _, err := inner.ReplaceFirewallState(expected, FirewallState{}); err != nil {
			t.Fatal(err)
		}
		return 0, nil, false
	}}
	err := f.e.AllowIP(journalBlocked, "operator", SourceCLI)
	rec := f.j.last(t)
	if !errors.Is(err, ErrStateConflict) || f.sends != 0 || rec.Phase != JournalFailed || f.j.saved().rowCount() != 0 {
		t.Fatalf("change = %v, sends %d, phase %s, rows %+v", err, f.sends, rec.Phase, f.j.saved())
	}
}

// Unlike an initial conflict, a conflict restoring a failed batch cannot
// settle the action. The rules may already have changed.
func TestRollbackConflictAfterKernelSend(t *testing.T) {
	run := func(t *testing.T, f *journalFixture, call func(*Engine) error) {
		t.Helper()
		f.beforeSend = func() {
			replaceDuringSend(t, f.e)
		}
		f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }
		err := call(f.e)
		if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.Is(err, ErrStateConflict) ||
			f.sends != 1 || f.j.last(t).Phase != JournalUnknown {
			t.Errorf("error %v, sends %d, outcome %s", err, f.sends, f.j.last(t).Phase)
		}
		if saved := f.j.saved(); saved.rowCount() != 1 || !hasBlock(saved, "192.0.2.201") {
			t.Errorf("rollback overwritten: %+v", saved)
		}
	}
	for _, tc := range journalCases {
		if tc.kernel {
			t.Run(tc.name, func(t *testing.T) { run(t, newJournalFixture(t), tc.call) })
		}
	}
	t.Run("undo", func(t *testing.T) {
		f := newUndoFixture(t)
		if err := f.e.AllowIP(journalBlocked, "office", SourceCLI); err != nil {
			t.Fatal(err)
		}
		id := f.j.last(t).Request.ID
		f.sends = 0
		run(t, f, func(e *Engine) error {
			_, err := e.UndoJournaled(id)
			return err
		})
	})
}

func replaceDuringSend(t *testing.T, e *Engine) {
	t.Helper()
	store := e.stateStore()
	revision, err := store.FirewallRevision()
	if err != nil {
		t.Fatal(err)
	}
	state := FirewallState{Blocked: []BlockedEntry{{IP: "192.0.2.201"}}}
	if _, err := store.ReplaceFirewallState(revision, state); err != nil {
		t.Fatal(err)
	}
}

func TestRollbackConflictSavingPrefixProof(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/24")
	f.onFlush = func() {
		f.nets = append(f.nets, m.Net)
		replaceDuringSend(t, f.e)
	}
	results, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(results) != 1 || results[0].Effect != BlockUnknown ||
		!errors.Is(results[0].Err, ErrBlockBatchState) || !errors.Is(results[0].Err, ErrStateConflict) ||
		f.sends != 1 || !f.e.IsBlocked("192.0.2.201") || f.e.IsSubnetBlocked(m.Net.String()) {
		t.Fatalf("results %+v, error %v, sends %d", results, err, f.sends)
	}
}

func TestRollbackCaptureHoldsEngineUntilTheSnapshotReturns(t *testing.T) {
	e := &Engine{}
	failed := errors.New("snapshot failed")
	err := e.CaptureRuleset(func() error {
		if e.mu.TryLock() {
			e.mu.Unlock()
			t.Error("another change could run during capture")
		}
		return failed
	})
	if !errors.Is(err, failed) || !e.mu.TryLock() {
		t.Fatalf("capture lost its error or kept the engine locked: %v", err)
	}
	e.mu.Unlock()
}

func TestApplyRefusesReplacedRowsDuringTableDiscovery(t *testing.T) {
	e, sent := runningTableEngine(t, t.TempDir())
	if err := e.saveBlockedEntry(BlockedEntry{IP: journalBlocked}); err != nil {
		t.Fatal(err)
	}
	list := e.listTables
	e.listTables = func() ([]*nftables.Table, error) {
		replaceDuringSend(t, e)
		return list()
	}
	if err := e.Apply(); !errors.Is(err, ErrStateConflict) || len(*sent) != 0 {
		t.Fatalf("apply after rollback = %v, %d messages", err, len(*sent))
	}
	e.listTables = list
	if err := e.Apply(); err != nil || len(newSetElemTimeouts(t, *sent, "blocked_ips")) != 1 ||
		e.IsBlocked(journalBlocked) || !e.IsBlocked("192.0.2.201") {
		t.Fatalf("retry after rollback = %v, %d messages", err, len(*sent))
	}
}

func TestFailedLoadStillRefusedAfterRecovery(t *testing.T) {
	e := &Engine{statePath: t.TempDir()}
	if err := e.saveBlockedEntry(BlockedEntry{IP: journalBlocked}); err != nil {
		t.Fatal(err)
	}
	inner := e.stateStore()
	e.state = stateStoreWith{StateStore: inner, read: func() error { return syscall.EIO }}
	stale := e.loadStateFile()
	stale.Blocked = nil
	e.state = inner
	_ = e.loadStateFile()
	if err := e.saveState(&stale); !errors.Is(err, ErrStateConflict) || !e.IsBlocked(journalBlocked) {
		t.Fatalf("failed snapshot became writable: %v", err)
	}
}

// A later rollback can have exactly the requested contents. Matching the
// contents alone must not grant the engine ownership of its revision.
func TestRollbackWinsAfterUnconfirmedCommit(t *testing.T) {
	f := newJournalFixture(t)
	inner := f.e.stateStore()
	var restored uint64
	f.e.state = stateStoreWith{StateStore: inner, replace: func(expected uint64, rows FirewallState) (uint64, error, bool) {
		if restored != 0 {
			return 0, nil, false
		}
		rev, err := inner.ReplaceFirewallState(expected, rows)
		if err != nil {
			t.Fatal(err)
		}
		if restored, err = inner.ReplaceFirewallState(rev, rows); err != nil {
			t.Fatal(err)
		}
		return 0, ErrStateCommitUncertain, true
	}}
	err := f.e.AllowIP(journalBlocked, "operator", SourceCLI)
	rows, revision, readErr := inner.ReadFirewallState()
	if !errors.Is(err, ErrStateCommitUncertain) || readErr != nil || revision != restored || !hasAllow(rows, journalBlocked) || f.sends != 0 {
		t.Fatalf("change = %v, revision %d, want %d, read %v, rows %+v, sends %d", err, revision, restored, readErr, rows, f.sends)
	}
}

func TestRollbackDiscardsExpiredCleanupRows(t *testing.T) {
	e := &Engine{statePath: t.TempDir()}
	inner := e.stateStore()
	rev, err := inner.ReplaceFirewallState(0, FirewallState{Allowed: []AllowedEntry{{IP: journalFree, ExpiresAt: time.Unix(1, 0)}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.loadStateFile(); len(got.Allowed) != 0 || len(e.expiredRows.Allowed) != 1 {
		t.Fatal("expiry did not retain the old cleanup row")
	}
	if _, err := inner.ReplaceFirewallState(rev, FirewallState{}); err != nil {
		t.Fatal(err)
	}
	prior, ok := e.loadStateFileRawLocked()
	if !ok {
		t.Fatal("reading restored rows")
	}
	next := copyFirewallState(prior)
	next.Blocked = []BlockedEntry{{IP: journalBlocked}}
	if err := e.persistFirewallIntent(prior, next); err != nil {
		t.Fatal(err)
	}
	if saved, _, err := inner.ReadFirewallState(); err != nil || len(saved.Allowed) != 0 || !hasBlock(saved, journalBlocked) {
		t.Fatalf("save after rollback = %+v, %v", saved, err)
	}
}

func TestApplyDoesNotReplaceRunningRulesWithAStaleCache(t *testing.T) {
	e, sent := runningTableEngine(t, t.TempDir())
	if err := e.saveBlockedEntry(BlockedEntry{IP: journalBlocked}); err != nil {
		t.Fatal(err)
	}
	inner := e.stateStore()
	if _, err := inner.ReplaceFirewallState(e.stateRevision, FirewallState{Blocked: []BlockedEntry{{IP: journalFree}}}); err != nil {
		t.Fatal(err)
	}
	e.state = stateStoreWith{StateStore: inner, read: func() error { return ErrStateCorrupt }}
	if err := e.Apply(); !errors.Is(err, ErrStateCorrupt) || len(*sent) != 0 {
		t.Fatalf("Apply with stale rows = %v, %d messages", err, len(*sent))
	}
	if !e.IsBlocked(journalBlocked) {
		t.Fatal("a failed refresh discarded the held rows")
	}
}
