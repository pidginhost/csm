//go:build linux

package firewall

import (
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/pidginhost/csm/internal/actionlog"
)

// newUndoFixture is a journal fixture whose kernel holds the saved rows.
func newUndoFixture(t *testing.T) *journalFixture {
	t.Helper()
	f := newJournalFixture(t)
	f.kernelFollows()
	return f
}

func (f *journalFixture) kernelFollows() {
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if f.err != nil {
			return nil, f.err
		}
		f.kernelHolds(f.j.saved())
		dump := f.e.liveBlockedDump
		f.kernelFollows()
		return dump(set)
	}
}

// sameSavedRows ignores what an undo changes on purpose: a restored block
// belongs to the operator, whoever placed it first.
func sameSavedRows(a, b FirewallState) bool {
	rows := func(s FirewallState) JournalRows {
		s = copyFirewallState(s)
		for i := range s.Blocked {
			s.Blocked[i].ActionID, s.Blocked[i].Automatic = "", false
		}
		for i := range s.BlockedNet {
			s.BlockedNet[i].ActionID, s.BlockedNet[i].Automatic = "", false
		}
		return JournalRows(s)
	}
	return rows(a).same(rows(b))
}

// Undo puts back exactly the rows from before, and undoing that undo puts
// back the change.
func TestUndoJournaled(t *testing.T) {
	cases := slices.Clone(journalCases)
	cases = append(cases,
		journalCase{"allow over a block", "allow", true, func(e *Engine) error { return e.AllowIP(journalBlocked, "office", SourceCLI) },
			func(s FirewallState) bool { return hasAllow(s, journalBlocked) && !hasBlock(s, journalBlocked) }},
		journalCase{"block over a timed block", "block", true, func(e *Engine) error { return e.BlockIPForce(journalBlocked, "abuse", SourceCLI, 0) },
			func(s FirewallState) bool { return s.Blocked[0].Reason == "abuse" }},
		journalCase{"allow over an allow", "allow", false, func(e *Engine) error { return e.AllowIP(journalAllowed, "new office", SourceCLI) },
			func(s FirewallState) bool { return s.Allowed[0].Reason == "new office" }},
	)
	for _, tc := range cases {
		if tc.operation == "flush" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			f := newUndoFixture(t)
			before := f.j.saved()
			if err := tc.call(f.e); err != nil {
				t.Fatal(err)
			}
			first, changed := f.j.last(t).Request.ID, f.j.saved()
			f.sink.records = nil
			f.sends = 0
			undo, err := f.e.UndoJournaled(first)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.j.saved(); !sameSavedRows(got, before) || (f.sends > 0) != tc.kernel {
				t.Fatalf("restored %+v with %d sends, want %+v", got, f.sends, before)
			}
			if undo.Request.UndoOf != first || undo.Phase != JournalApplied || undo.Request.Actor != string(actionlog.CLI) || f.j.records[first].UndoneBy != undo.Request.ID {
				t.Fatalf("undo record %+v", undo)
			}
			if stored := f.j.last(t); undo.Version != stored.Version || !undo.UpdatedAt.Equal(stored.UpdatedAt) || undo.AuditPending {
				t.Fatalf("returned an unfinished undo: version %d, saved version %d", undo.Version, stored.Version)
			}
			if len(f.sink.records) != 1 || f.sink.records[0].UndoOf != first || f.sink.records[0].ActionID != undo.Request.ID {
				t.Fatalf("action log %+v", f.sink.records)
			}
			if phase, detail := undo.verdict(f.j.saved(), f.at, f.at); phase != JournalApplied {
				t.Fatalf("the undo reads back as %s: %s", phase, detail)
			}
			if _, err := f.e.UndoJournaled(first); !errors.Is(err, ErrActionUndone) {
				t.Fatalf("undone twice: %v", err)
			}
			if _, err := f.e.UndoJournaled(undo.Request.ID); err != nil {
				t.Fatal(err)
			}
			if got := f.j.saved(); !sameSavedRows(got, changed) {
				t.Fatalf("redone %+v, want %+v", got, changed)
			}
		})
	}
}

func TestUndoJournaledRefusals(t *testing.T) {
	block := func(e *Engine) error { return e.BlockIPForce(journalFree, "abuse", SourceCLI, time.Hour) }
	unblock := func(e *Engine) error { return e.UnblockIP(journalBlocked) }
	for _, tc := range []struct {
		name  string
		call  func(*Engine) error
		then  func(*testing.T, *journalFixture, *JournalRecord)
		stale bool
		want  string
	}{
		{name: "flush", call: func(e *Engine) error { return e.FlushBlocked() }, want: "cannot be undone"},
		{name: "open", call: block, then: func(_ *testing.T, _ *journalFixture, r *JournalRecord) { r.Phase = JournalUnknown }, want: "not settled"},
		{name: "failed", call: block, then: func(_ *testing.T, _ *journalFixture, r *JournalRecord) { r.Phase = JournalFailed }, want: "did not take effect"},
		{name: "superseded", call: block, then: func(_ *testing.T, _ *journalFixture, r *JournalRecord) { r.Phase = JournalSuperseded }, want: "outcome is not known"},
		{name: "no change", call: func(e *Engine) error { return e.UnblockIP(journalFree) }, want: "changed nothing"},
		{name: "row changed", call: block, then: func(t *testing.T, f *journalFixture, _ *JournalRecord) {
			if err := f.e.PromoteToPermanentBlock(journalFree, "repeat"); err != nil {
				t.Fatal(err)
			}
		}, stale: true},
		{name: "blocked and released again", call: unblock, then: func(t *testing.T, f *journalFixture, _ *JournalRecord) {
			if err := errors.Join(f.e.BlockIPForce(journalBlocked, "abuse", SourceCLI, 0), f.e.UnblockIP(journalBlocked)); err != nil {
				t.Fatal(err)
			}
		}, stale: true},
		{name: "flushed since", call: unblock, then: func(t *testing.T, f *journalFixture, _ *JournalRecord) {
			if err := f.e.FlushBlocked(); err != nil {
				t.Fatal(err)
			}
		}, stale: true},
		{name: "allowed since", call: unblock, then: func(t *testing.T, f *journalFixture, _ *JournalRecord) {
			if err := f.e.AllowIP(journalBlocked, "office", SourceCLI); err != nil {
				t.Fatal(err)
			}
		}, stale: true},
		{name: "blocked since", call: func(e *Engine) error { return e.RemoveAllowIP(journalAllowed) }, then: func(t *testing.T, f *journalFixture, _ *JournalRecord) {
			if err := f.e.BlockIPForce(journalAllowed, "abuse", SourceCLI, 0); err != nil {
				t.Fatal(err)
			}
		}, stale: true},
		{name: "ended", call: block, then: func(_ *testing.T, f *journalFixture, _ *JournalRecord) { f.at = f.at.Add(2 * time.Hour) }, want: "nothing left to undo"},
		{name: "protected now", call: unblock, then: func(_ *testing.T, f *journalFixture, _ *JournalRecord) {
			f.e.cfg.InfraIPs = append(f.e.cfg.InfraIPs, journalBlocked)
		}, want: "infra"},
		{name: "limit reached", call: unblock, then: func(t *testing.T, f *journalFixture, _ *JournalRecord) {
			f.e.cfg.DenyTempIPLimit = 1
			if err := block(f.e); err != nil {
				t.Fatal(err)
			}
		}, want: "temporary deny limit reached"},
		{name: "silent kernel", call: block, then: func(_ *testing.T, f *journalFixture, _ *JournalRecord) { f.err = errors.New("no answer") }, want: "no answer"},
		{name: "journal write fails", call: block, then: func(_ *testing.T, f *journalFixture, _ *JournalRecord) { f.j.beginErr = errors.New("disk full") }, want: "disk full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := tc.call(f.e); err != nil {
				t.Fatal(err)
			}
			rec := f.j.records[f.j.last(t).Request.ID]
			if tc.then != nil {
				tc.then(t, f, rec)
			}
			before, records := f.j.saved(), len(f.j.order)
			f.sends = 0
			_, err := f.e.UndoJournaled(rec.Request.ID)
			if err == nil || errors.Is(err, ErrActionStale) != tc.stale || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
			if got := f.j.saved(); !sameSavedRows(got, before) || len(f.j.order) != records || f.sends != 0 || rec.UndoneBy != "" {
				t.Fatalf("a refused undo changed something: %+v, %d sends", got, f.sends)
			}
		})
	}
	f := newUndoFixture(t)
	if _, err := f.e.UndoJournaled("missing"); !errors.Is(err, ErrActionMissing) {
		t.Fatal(err)
	}
	f.e.AttachJournal(nil)
	if _, err := f.e.UndoJournaled("missing"); !errors.Is(err, ErrJournalUnavailable) {
		t.Fatal(err)
	}
}

// Undoing the later change first makes the earlier one current again.
func TestUndoInReverseOrder(t *testing.T) {
	f := newUndoFixture(t)
	start := f.j.saved()
	if err := errors.Join(f.e.BlockIPForce(journalFree, "abuse", SourceCLI, time.Hour), f.e.UnblockIP(journalFree)); err != nil {
		t.Fatal(err)
	}
	block, unblock := f.j.order[0], f.j.order[1]
	if _, err := f.e.UndoJournaled(block); !errors.Is(err, ErrActionStale) {
		t.Fatalf("undid the earlier change first: %v", err)
	}
	for _, id := range []string{unblock, block} {
		if _, err := f.e.UndoJournaled(id); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.j.saved(); !sameSavedRows(got, start) {
		t.Fatalf("%+v", got)
	}
}

// A restored block would drop traffic before the newer port allow.
// Undoing that port change first makes the release current again.
func TestUndoRespectsALaterPortAllow(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.UnblockIP(journalBlocked); err != nil {
		t.Fatal(err)
	}
	release := f.j.last(t).Request.ID
	if err := f.e.AllowIPPort(journalBlocked, 443, "tcp", "office", SourceCLI); err != nil {
		t.Fatal(err)
	}
	port := f.j.last(t).Request.ID
	f.sends = 0
	if _, err := f.e.UndoJournaled(release); !errors.Is(err, ErrActionStale) ||
		f.sends != 0 || hasBlock(f.j.saved(), journalBlocked) || f.j.records[release].UndoneBy != "" {
		t.Fatalf("restored a block over a later port allow: %v, %d sends", err, f.sends)
	}
	if _, err := f.e.UndoJournaled(port); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.UndoJournaled(release); err != nil || !hasBlock(f.j.saved(), journalBlocked) {
		t.Fatalf("failed to restore after undoing the port change: %v", err)
	}
}

// A conditional release consumes one row. Other decisions for that
// range, including the ledger's unsettled rows, still have their owners.
func TestUndoPreservesOtherRangeOwners(t *testing.T) {
	for _, kind := range []string{"confirmed", "unverified", "expired"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			state := f.j.saved()
			original := state.BlockedNet[0]
			other := SubnetEntry{CIDR: original.CIDR, Reason: "other", ActionID: "ledger",
				BlockedAt: f.at, ExpiresAt: f.at.Add(time.Hour), Unverified: kind == "unverified"}
			if kind == "expired" {
				other.ExpiresAt = f.at
			}
			state.BlockedNet = append(state.BlockedNet, other)
			writeEngineStateFile(t, f.e.statePath, state)
			if err := f.e.UnblockSubnetIfUnchanged(original); err != nil {
				t.Fatal(err)
			}
			undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !JournalRows(f.j.saved()).same(JournalRows(state)) || undo.Request.Reason != original.Reason || undo.Request.TTL != 0 {
				t.Fatalf("undo changed another owner: %+v, request %+v", f.j.saved().BlockedNet, undo.Request)
			}
			redo, err := f.e.UndoJournaled(undo.Request.ID)
			left := f.j.saved().BlockedNet
			if err != nil || len(left) != 1 || !sameSubnetEntry(left[0], other) || redo.Request.Operation != "unblock_subnet" {
				t.Fatalf("redo changed another owner: %+v, %s, %v", left, redo.Request.Operation, err)
			}
		})
	}
}

// A redo is a new decision. Its effect can end before the operator tries
// the older ID, leaving the same empty address behind.
func TestUndoCountsOnlyCanceledPairs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps int
		stale bool
	}{
		{"undone", 1, false},
		{"redone", 2, true},
		{"redo undone", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := f.e.UnblockIP(journalBlocked); err != nil {
				t.Fatal(err)
			}
			first := f.j.last(t).Request.ID
			if err := f.e.BlockIPForce(journalBlocked, "new", SourceCLI, time.Minute); err != nil {
				t.Fatal(err)
			}
			for range tc.steps {
				if _, err := f.e.UndoJournaled(f.j.last(t).Request.ID); err != nil {
					t.Fatal(err)
				}
			}
			f.at = f.at.Add(2 * time.Minute)
			f.sends = 0
			_, err := f.e.UndoJournaled(first)
			if tc.stale {
				if !errors.Is(err, ErrActionStale) || f.sends != 0 || f.j.records[first].UndoneBy != "" {
					t.Fatalf("undid a release after a redo: %v, %d sends", err, f.sends)
				}
			} else if err != nil || !hasBlock(f.j.saved(), journalBlocked) {
				t.Fatalf("failed to restore the previous block: %v", err)
			}
		})
	}
}

func TestUndoAfterAnUncertainRedo(t *testing.T) {
	for _, phase := range []string{JournalFailed, JournalUnknown, JournalSuperseded} {
		t.Run(phase, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := f.e.UnblockIP(journalBlocked); err != nil {
				t.Fatal(err)
			}
			first := f.j.last(t).Request.ID
			if err := f.e.AllowIP(journalBlocked, "office", SourceCLI); err != nil {
				t.Fatal(err)
			}
			undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err != nil {
				t.Fatal(err)
			}
			f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, errors.New("reply lost") }
			if _, err = f.e.UndoJournaled(undo.Request.ID); err == nil || f.j.last(t).Phase != JournalUnknown {
				t.Fatalf("redo did not lose its reply: %v", err)
			}
			f.answer = nil
			f.j.records[f.j.last(t).Request.ID].Phase = phase
			f.sends = 0
			_, err = f.e.UndoJournaled(first)
			if phase == JournalFailed {
				if err != nil || !hasBlock(f.j.saved(), journalBlocked) {
					t.Fatalf("a rejected redo prevented undo: %v", err)
				}
			} else if !errors.Is(err, ErrActionStale) || f.sends != 0 {
				t.Fatalf("undid through a %s redo: %v, %d sends", phase, err, f.sends)
			}
		})
	}
}

// The address a block pushed out returns only if it is still free.
func TestUndoRestoresTheEvictedBlock(t *testing.T) {
	for _, tc := range []struct {
		name string
		then func(*journalFixture) error
		back bool
	}{
		{"free", func(*journalFixture) error { return nil }, true},
		{"expired", func(f *journalFixture) error { f.at = f.at.Add(time.Hour); return nil }, false},
		{"allowed since", func(f *journalFixture) error { return f.e.AllowIP(journalBlocked, "office", SourceCLI) }, false},
		{"port allowed since", func(f *journalFixture) error { return f.e.AllowIPPort(journalBlocked, 443, "tcp", "office", SourceCLI) }, false},
		{"explicitly released", func(f *journalFixture) error { return f.e.UnblockIP(journalBlocked) }, false},
		{"protected now", func(f *journalFixture) error {
			f.e.cfg.InfraIPs = append(f.e.cfg.InfraIPs, journalBlocked)
			return nil
		}, false},
		{"allow undone", func(f *journalFixture) error {
			if err := f.e.AllowIP(journalBlocked, "office", SourceCLI); err != nil {
				return err
			}
			_, err := f.e.UndoJournaled(f.j.order[len(f.j.order)-1])
			return err
		}, false},
		{"blocked and released since", func(f *journalFixture) error {
			f.e.cfg.DenyTempIPLimit = 0
			return errors.Join(f.e.BlockIPForce(journalBlocked, "abuse", SourceCLI, time.Hour), f.e.UnblockIP(journalBlocked))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUndoFixture(t)
			f.e.cfg.DenyTempIPLimit = 1
			until := f.j.saved().Blocked[0].ExpiresAt
			if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 2*time.Hour); err != nil {
				t.Fatal(err)
			}
			rec := f.j.last(t)
			if rec.Evicted != journalBlocked {
				t.Fatalf("fixture evicted %q", rec.Evicted)
			}
			if err := tc.then(f); err != nil {
				t.Fatal(err)
			}
			undo, err := f.e.UndoJournaled(rec.Request.ID)
			if err != nil {
				t.Fatal(err)
			}
			if (undo.Evicted == journalBlocked) != tc.back {
				t.Fatalf("undo recorded %q as the returned address", undo.Evicted)
			}
			got := f.j.saved()
			if hasBlock(got, journalFree) || hasBlock(got, journalBlocked) != tc.back || tc.back && !got.Blocked[0].ExpiresAt.Equal(until) {
				t.Fatalf("%+v", got.Blocked)
			}
		})
	}
}

// Redo removes the returned block. An intervening replacement can leave
// identical rows, particularly on a clock that has not advanced.
func TestRedoRefusesAReplacedVictim(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockIPForce(journalBlocked, "old", SourceCLI, time.Hour); err != nil {
		t.Fatal(err)
	}
	f.e.cfg.DenyTempIPLimit = 1
	if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.e.UnblockIP(journalBlocked), f.e.BlockIPForce(journalBlocked, "old", SourceCLI, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !undo.After.same(journalRows(f.j.saved(), undo.Request, undo.Evicted)) {
		t.Fatal("fixture did not recreate the same row")
	}
	f.sends = 0
	if _, err := f.e.UndoJournaled(undo.Request.ID); !errors.Is(err, ErrActionStale) || f.sends != 0 {
		t.Fatalf("redo removed the replacement: %v, %d sends", err, f.sends)
	}
}

func TestUndoEvictionWithPreexistingTargetAllow(t *testing.T) {
	f := newUndoFixture(t)
	f.e.cfg.DenyTempIPLimit = 1
	if err := f.e.BlockIPForce(journalAllowed, "abuse", SourceCLI, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	if _, err := f.e.UndoJournaled(id); err != nil {
		t.Fatal(err)
	}
	got := f.j.saved()
	if !hasAllow(got, journalAllowed) || hasBlock(got, journalAllowed) || !hasBlock(got, journalBlocked) {
		t.Fatalf("wrong target or returned address: %+v", got)
	}
}

func TestUndoRequiresSavedEvidence(t *testing.T) {
	for _, kind := range []string{"missing file", "unreadable file", "duplicate alias", "unverified address", "unverified range", "unverified after expiry"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			state := f.j.saved()
			switch kind {
			case "unverified address":
				state.Blocked[0].ActionID, state.Blocked[0].Unverified = "automatic", true
			case "unverified range":
				state.BlockedNet[0].ActionID, state.BlockedNet[0].Unverified = "automatic", true
			}
			writeEngineStateFile(t, f.e.statePath, state)
			var err error
			switch kind {
			case "unverified range":
				err = f.e.UnblockSubnet(state.BlockedNet[0].CIDR)
			case "duplicate alias":
				err = f.e.BlockIPForce(journalFree, "original", SourceCLI, 0)
			default:
				err = f.e.UnblockIP(journalBlocked)
			}
			if err != nil {
				t.Fatal(err)
			}
			state = f.j.saved()
			switch kind {
			case "missing file":
				if err = os.Remove(f.j.path); err != nil {
					t.Fatal(err)
				}
			case "unreadable file":
				f.e.clearStateCacheLocked()
				if err = os.WriteFile(f.j.path, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "duplicate alias":
				state.Blocked = append(state.Blocked, BlockedEntry{IP: "::ffff:" + journalFree, Reason: "other"})
				writeEngineStateFile(t, f.e.statePath, state)
			case "unverified after expiry":
				state.Blocked = append(state.Blocked, BlockedEntry{IP: journalBlocked, ActionID: "other", Unverified: true, ExpiresAt: f.at})
				writeEngineStateFile(t, f.e.statePath, state)
			}
			raw, readErr := os.ReadFile(f.j.path)
			id := f.j.last(t).Request.ID
			f.sends = 0
			_, err = f.e.UndoJournaled(id)
			after, afterErr := os.ReadFile(f.j.path)
			if err == nil || f.sends != 0 || len(f.j.order) != 1 || string(raw) != string(after) ||
				errors.Is(readErr, os.ErrNotExist) != errors.Is(afterErr, os.ErrNotExist) {
				t.Fatalf("unsafe undo: err %v, %d sends, %d records, file error %v", err, f.sends, len(f.j.order), afterErr)
			}
		})
	}
}

func TestUndoRefusesIrreversibleOperationsWithoutSummary(t *testing.T) {
	for _, operation := range []string{"flush", "apply", "restore_ruleset"} {
		r := JournalRecord{Phase: JournalApplied, Request: ActionRequest{ID: "a", Operation: operation},
			Before: JournalRows{Blocked: []BlockedEntry{{IP: journalFree}}}}
		if err := r.undoable(); err == nil || !strings.Contains(err.Error(), "cannot be undone") {
			t.Errorf("%s was undoable without a summary: %v", operation, err)
		}
	}
}

// One kernel batch: a rejected undo leaves the change as it was, and the
// undo can be tried again.
func TestUndoKernelFailure(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.AllowIP(journalBlocked, "office", SourceCLI); err != nil {
		t.Fatal(err)
	}
	id, changed := f.j.last(t).Request.ID, f.j.saved()
	f.sends = 0
	f.answer = rejectBatch(22)
	if _, err := f.e.UndoJournaled(id); err == nil {
		t.Fatal("a rejected undo succeeded")
	}
	if got := f.j.saved(); !sameSavedRows(got, changed) || f.sends != 1 || f.j.last(t).Phase != JournalFailed || f.j.records[id].UndoneBy != "" {
		t.Fatalf("%+v after %d sends, %+v", got, f.sends, f.j.last(t))
	}
	f.answer = nil
	if _, err := f.e.UndoJournaled(id); err != nil {
		t.Fatal(err)
	}
}

func TestUndoAuditPendingIsDone(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, time.Hour); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	var freed []string
	f.e.SetOperatorReleaseHook(func(ip string, kind ReleaseKind) {
		if kind == ReleaseOperator {
			freed = append(freed, ip)
		}
	})
	f.sink.err = errors.New("disk busy")
	undo, err := f.e.UndoJournaled(id)
	if !errors.Is(err, ErrActionAuditPending) || undo.Phase != JournalApplied || !undo.AuditPending || hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("%+v, %v", undo, err)
	}
	if !slices.Equal(freed, []string{journalFree}) {
		t.Fatalf("released %v", freed)
	}
	if _, err := f.e.UndoJournaled(id); !errors.Is(err, ErrActionUndone) {
		t.Fatal(err)
	}
}

func TestRedoReleasesTheReturnedAddress(t *testing.T) {
	f := newUndoFixture(t)
	f.e.cfg.DenyTempIPLimit = 1
	if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	var released []string
	f.e.SetOperatorReleaseHook(func(ip string, kind ReleaseKind) {
		if kind != ReleaseOperator || f.e.IsBlocked(ip) {
			t.Errorf("release of %s, kind %v", ip, kind)
		}
		released = append(released, ip)
	})
	undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.answer = rejectBatch(22)
	if _, err = f.e.UndoJournaled(undo.Request.ID); err == nil || !slices.Equal(released, []string{journalFree}) {
		t.Fatalf("rejected redo: %v, released %v", err, released)
	}
	f.answer = nil
	f.sink.err = errors.New("busy")
	redo, err := f.e.UndoJournaled(undo.Request.ID)
	if !errors.Is(err, ErrActionAuditPending) || redo.Phase != JournalApplied ||
		!slices.Equal(released, []string{journalFree, journalBlocked}) {
		t.Fatalf("redo: %v, released %v", err, released)
	}
	f.sink.records, f.sink.err = nil, nil
	if err := f.e.SettleOpenActions(); err != nil {
		t.Fatal(err)
	}
	if len(f.sink.records) != 2 || !slices.Equal(released, []string{journalFree, journalBlocked}) {
		t.Fatalf("audit retry: %d records, released %v", len(f.sink.records), released)
	}
	for _, entry := range f.sink.records {
		if entry.ActionID != redo.Request.ID || entry.UndoOf != undo.Request.ID {
			t.Errorf("missing redo link on %s: %q, %q", entry.Target, entry.ActionID, entry.UndoOf)
		}
	}
}

// State from older versions can spell an address differently.
func TestUndoFindsOtherSpelling(t *testing.T) {
	f := newUndoFixture(t)
	const long, short = "2001:0db8:0000:0000:0000:0000:0000:0005", "2001:db8::5"
	if err := f.e.BlockIPForce(long, "abuse", SourceCLI, 0); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	state := f.j.saved()
	i := slices.IndexFunc(state.Blocked, func(r BlockedEntry) bool { return net.ParseIP(r.IP).Equal(net.ParseIP(short)) })
	state.Blocked[i].IP = long
	writeEngineStateFile(t, f.e.statePath, state)
	if _, err := f.e.UndoJournaled(id); err != nil {
		t.Fatal(err)
	}
	if got := f.j.saved(); len(got.Blocked) != 1 || got.Blocked[0].IP != journalBlocked {
		t.Fatalf("%+v", got.Blocked)
	}
}

func TestUndoConcurrentRunsOnce(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 0); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { _, errs[i] = f.e.UndoJournaled(id) })
	}
	wg.Wait()
	done := 0
	for _, err := range errs {
		if err == nil {
			done++
		} else if !errors.Is(err, ErrActionUndone) {
			t.Error(err)
		}
	}
	if done != 1 || len(f.j.order) != 2 {
		t.Fatalf("%d undos ran, %d records", done, len(f.j.order))
	}
}

// An undo a crash interrupted settles from both kinds of rows it touches.
func TestUndoSettlesAfterALostReply(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.AllowIP(journalBlocked, "office", SourceCLI); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, errors.New("reply lost") }
	if _, err := f.e.UndoJournaled(id); err == nil {
		t.Fatal("a lost reply counted as done")
	}
	undo := f.j.last(t)
	if undo.Phase != JournalUnknown {
		t.Fatalf("%+v", undo)
	}
	// The saved rows went back to the allow; the kernel took the undo.
	applied := f.j.saved()
	applied.Allowed = applied.Allowed[:1]
	f.kernelHolds(applied)
	if err := f.e.SettleOpenActions(); err != nil {
		t.Fatal(err)
	}
	if got := f.j.records[undo.Request.ID]; !got.Open() {
		t.Fatalf("settled against the allow set: %+v", got)
	}
	f.kernelFollows()
	if err := f.e.SettleOpenActions(); err != nil {
		t.Fatal(err)
	}
	if got := f.j.records[undo.Request.ID]; got.Phase != JournalFailed {
		t.Fatalf("%+v", got)
	}
}

// Whatever leaves an address unblocked or allowed releases it, so a pending
// automatic block does not come back over the operator's undo.
func TestUndoReleasesTheAddress(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ip    string
		setup func(*Engine) error
		want  bool
	}{
		{"unblock", journalFree, func(e *Engine) error { return e.BlockIPForce(journalFree, "abuse", SourceCLI, 0) }, true},
		{"allow", journalAllowed, func(e *Engine) error { return e.RemoveAllowIP(journalAllowed) }, true},
		{"timed allow", journalFree, func(e *Engine) error {
			return errors.Join(e.TempAllowIP(journalFree, "visit", SourceCLI, time.Hour), e.RemoveAllowIP(journalFree))
		}, true},
		{"block", journalBlocked, func(e *Engine) error { return e.UnblockIP(journalBlocked) }, false},
		{"remove allow", journalFree, func(e *Engine) error { return e.AllowIP(journalFree, "office", SourceCLI) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := tc.setup(f.e); err != nil {
				t.Fatal(err)
			}
			var freed []string
			f.e.SetOperatorReleaseHook(func(ip string, _ ReleaseKind) { freed = append(freed, ip) })
			if _, err := f.e.UndoJournaled(f.j.last(t).Request.ID); err != nil {
				t.Fatal(err)
			}
			if got := slices.Equal(freed, []string{tc.ip}); got != tc.want || !tc.want && len(freed) != 0 {
				t.Fatalf("released %v", freed)
			}
		})
	}
}
