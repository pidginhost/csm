//go:build linux

package firewall

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/nftables"
)

// openAction saves the rows a case leaves and an intent without an outcome,
// as a lost kernel reply or a failed outcome write does.
func openAction(t *testing.T, f *journalFixture, tc journalCase) string {
	t.Helper()
	if err := tc.call(f.e); err != nil {
		t.Fatal(err)
	}
	rec := f.j.records[f.j.order[len(f.j.order)-1]]
	rec.Phase, rec.Detail, rec.AuditPending = JournalUnknown, "no answer", false
	f.e.openActions = true
	f.sink.records = nil
	return rec.Request.ID
}

// kernelHolds makes every set dump answer with what state asks for.
func (f *journalFixture) kernelHolds(state FirewallState) {
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if f.err != nil {
			return nil, f.err
		}
		ip := func(address string) nftables.SetElement {
			_, key, err := f.e.resolveIPSet(address, f.e.setBlocked, f.e.setBlocked6)
			if err != nil {
				panic(err)
			}
			return nftables.SetElement{Key: key}
		}
		var out []nftables.SetElement
		switch set {
		case f.e.setBlocked:
			for _, row := range state.Blocked {
				out = append(out, ip(row.IP))
			}
		case f.e.setAllowed:
			for _, row := range state.Allowed {
				out = append(out, ip(row.IP))
			}
		case f.e.setBlockedNet:
			out, _ = subnetIntervalElements(state.BlockedNet, true, f.at, f.at)
		}
		return out, nil
	}
}

func TestSettleOpenActions(t *testing.T) {
	for _, tc := range journalCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newJournalFixture(t)
			before := f.j.saved()
			id := openAction(t, f, tc)

			f.err = errors.New("kernel does not answer")
			f.kernelHolds(f.j.saved())
			if err := f.e.SettleOpenActions(); tc.kernel != errors.Is(err, ErrActionUnknown) || tc.kernel != f.j.records[id].Open() {
				t.Fatalf("silent kernel: %v, %+v", err, f.j.records[id])
			}
			f.err = nil
			if tc.kernel && tc.operation != "promote" { // a longer block changes no membership
				f.kernelHolds(before)
				if err := f.e.SettleOpenActions(); err != nil || !f.j.records[id].Open() || len(f.sink.records) != 0 {
					t.Fatalf("disagreeing kernel: %v, %+v", err, f.j.records[id])
				}
			}
			f.kernelHolds(f.j.saved())
			if err := f.e.SettleOpenActions(); err != nil {
				t.Fatal(err)
			}
			if rec := f.j.records[id]; rec.Phase != JournalApplied || rec.AuditPending || len(f.sink.records) != 1 {
				t.Fatalf("agreeing kernel: %+v, %d log records", rec, len(f.sink.records))
			}
		})
	}
}

// An unclear address holds back only itself, and only while the kernel is
// silent. The next change to it settles it first.
func TestUnclearTargetDoesNotHoldOthers(t *testing.T) {
	f := newJournalFixture(t)
	id := openAction(t, f, journalCases[0])
	saved := f.j.saved()
	f.kernelHolds(saved)
	f.err = errors.New("kernel does not answer")
	if err := f.e.UnblockIP(journalFree); !errors.Is(err, ErrActionUnknown) || !hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("change to the unclear address: %v", err)
	}
	if err := f.e.UnblockIP(journalBlocked); err != nil {
		t.Fatalf("change to another address: %v", err)
	}
	f.err = nil
	if err := f.e.UnblockIP(journalFree); err != nil || f.j.records[id].Phase != JournalApplied || hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("after an answer: %v, %+v", err, f.j.records[id])
	}
	if last := f.j.last(t); last.Request.Operation != "unblock" || last.Phase != JournalApplied || len(last.Before.Blocked) != 1 {
		t.Fatalf("new change %+v", last)
	}
}

func TestAuditRetriedOnTick(t *testing.T) {
	f := newJournalFixture(t)
	f.sink.err = errors.New("disk busy")
	for _, call := range []func() error{
		func() error { return f.e.BlockIPForce(journalFree, "abuse", SourceCLI, time.Hour) },
		func() error { return f.e.UnblockIP(journalBlocked) },
	} {
		if err := call(); !errors.Is(err, ErrActionAuditPending) {
			t.Fatal(err)
		}
	}
	if err := f.e.SettleOpenActions(); err == nil || f.e.JournalError() == nil {
		t.Fatalf("still busy: %v, status %v", err, f.e.JournalError())
	}
	f.sink.err = nil
	if err := f.e.SettleOpenActions(); err != nil || f.e.JournalError() != nil {
		t.Fatalf("log is back: %v, status %v", err, f.e.JournalError())
	}
	var ids []string
	for _, rec := range f.sink.records {
		ids = append(ids, rec.ActionID)
	}
	if !slices.Equal(ids, f.j.order) {
		t.Fatalf("logged %v, want %v once each", ids, f.j.order)
	}
}
