//go:build linux

package firewall

import (
	"errors"
	"net"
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

// The address a block pushed out returns only if it is still free.
func TestUndoRestoresTheEvictedBlock(t *testing.T) {
	for _, tc := range []struct {
		name string
		then func(*Engine) error
		back bool
	}{
		{"free", func(*Engine) error { return nil }, true},
		{"allowed since", func(e *Engine) error { return e.AllowIP(journalBlocked, "office", SourceCLI) }, false},
		{"blocked and released since", func(e *Engine) error {
			e.cfg.DenyTempIPLimit = 0
			return errors.Join(e.BlockIPForce(journalBlocked, "abuse", SourceCLI, time.Hour), e.UnblockIP(journalBlocked))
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
			if err := tc.then(f.e); err != nil {
				t.Fatal(err)
			}
			if _, err := f.e.UndoJournaled(rec.Request.ID); err != nil {
				t.Fatal(err)
			}
			got := f.j.saved()
			if hasBlock(got, journalFree) || hasBlock(got, journalBlocked) != tc.back || tc.back && !got.Blocked[0].ExpiresAt.Equal(until) {
				t.Fatalf("%+v", got.Blocked)
			}
		})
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
	if !errors.Is(err, ErrActionAuditPending) || undo.Phase != JournalApplied || hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("%+v, %v", undo, err)
	}
	if !slices.Equal(freed, []string{journalFree}) {
		t.Fatalf("released %v", freed)
	}
	if _, err := f.e.UndoJournaled(id); !errors.Is(err, ErrActionUndone) {
		t.Fatal(err)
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
