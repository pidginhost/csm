//go:build linux

package firewall

import (
	"errors"
	"net"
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
		case f.e.setBlocked, f.e.setBlocked6:
			for _, row := range state.Blocked {
				el := ip(row.IP)
				if (len(el.Key) == 4) != (set == f.e.setBlocked) {
					continue
				}
				if !row.ExpiresAt.IsZero() {
					el.Timeout = row.ExpiresAt.Sub(row.BlockedAt)
					el.Expires = row.ExpiresAt.Sub(f.at)
				}
				out = append(out, el)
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
			if tc.kernel {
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

func TestSettleChecksBlockLifetime(t *testing.T) {
	for _, ttl := range []time.Duration{0, time.Hour / 2, time.Hour * 2} {
		t.Run(ttl.String(), func(t *testing.T) {
			f := newJournalFixture(t)
			id := openAction(t, f, journalCases[0])
			f.live[journalFree] = ttl
			if err := f.e.SettleOpenActions(); err != nil || !f.j.records[id].Open() {
				t.Fatalf("settled against a different lifetime: %v, %+v", err, f.j.records[id])
			}
			f.live[journalFree] = time.Hour
			if err := f.e.SettleOpenActions(); err != nil || f.j.records[id].Phase != JournalApplied {
				t.Fatalf("matching lifetime: %v, %+v", err, f.j.records[id])
			}
		})
	}
}

func TestSettleSuppressedEviction(t *testing.T) {
	f := newJournalFixture(t)
	victim := BlockedEntry{IP: "2001:0db8::8", ActionID: "ledger", BlockedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}
	before := FirewallState{Blocked: []BlockedEntry{victim}}
	after := FirewallState{Blocked: []BlockedEntry{{IP: journalFree}}}
	writeEngineStateFile(t, f.e.statePath, before)
	rec := newJournalRecord(ActionRequest{ID: "replace", Operation: "block", Target: journalFree}, "2001:db8::8", before, after, f.at)
	if err := f.j.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	f.kernelHolds(FirewallState{})
	if err := f.e.SettleOpenActions(); err != nil || !f.j.last(t).Open() {
		t.Fatalf("missing eviction victim: %v, phase %s", err, f.j.last(t).Phase)
	}
	// A failed ledger write can suppress the victim in memory. That
	// explains its absence from the kernel without changing the saved rows.
	f.e.mu.Lock()
	f.e.suppressFailedBlockActionsLocked([]string{victim.ActionID})
	f.e.mu.Unlock()
	if err := f.e.SettleOpenActions(); err != nil || f.j.last(t).Phase != JournalFailed ||
		len(f.sink.records) != 1 || !slices.EqualFunc(f.j.saved().Blocked, before.Blocked, SameBlockedEntry) {
		t.Fatalf("suppressed victim: %v, phase %s, %d audits, rows %+v", err, f.j.last(t).Phase, len(f.sink.records), f.j.saved().Blocked)
	}
}

func TestSettleFlushChecksEveryElementAndEachIntent(t *testing.T) {
	f := newJournalFixture(t)
	state := f.j.saved()
	for _, id := range []string{"same", "other"} {
		before := state
		if id == "other" {
			before.Blocked = []BlockedEntry{{IP: journalFree}}
		}
		rec := newJournalRecord(ActionRequest{ID: id, Operation: "flush"}, "", before, FirewallState{}, f.at)
		if err := f.j.BeginFirewallAction(rec); err != nil {
			t.Fatal(err)
		}
	}
	var reads int
	dump := f.e.liveBlockedDump
	mapped, ipv4 := true, false
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		reads++
		if !ipv4 && set == f.e.setBlocked {
			return nil, nil
		}
		if mapped && set == f.e.setBlocked6 {
			// A mapped key does not enforce an IPv4 block but is still
			// part of the set a flush must have emptied.
			return []nftables.SetElement{{Key: net.ParseIP(journalBlocked).To16()}}, nil
		}
		return dump(set)
	}
	if err := f.e.SettleOpenActions(); err != nil || len(f.sink.records) != 0 || !f.j.records["same"].Open() || !f.j.records["other"].Open() {
		t.Fatalf("wrong address family: %v, %d audits", err, len(f.sink.records))
	}
	ipv4, reads = true, 0
	if err := f.e.SettleOpenActions(); err != nil || len(f.sink.records) != 0 || !f.j.records["same"].Open() || !f.j.records["other"].Open() {
		t.Errorf("extra element: %v, %d audits", err, len(f.sink.records))
	}
	mapped = false
	if err := f.e.SettleOpenActions(); err != nil || reads != 4 || len(f.sink.records) != 2 ||
		f.j.records["same"].Phase != JournalFailed || f.j.records["other"].Phase != JournalSuperseded {
		t.Fatalf("matching sets: %v, %d reads, %d audits, phases %s and %s", err, reads, len(f.sink.records), f.j.records["same"].Phase, f.j.records["other"].Phase)
	}
}

func TestSettleChecksRangeOverlap(t *testing.T) {
	f := newJournalFixture(t)
	tc := journalCases[slices.IndexFunc(journalCases, func(c journalCase) bool { return c.operation == "unblock_subnet" })]
	id := openAction(t, f, tc)
	// The range is no longer fully covered but half of it is still live.
	f.kernelHolds(FirewallState{BlockedNet: []SubnetEntry{{CIDR: "198.51.100.64/29"}}})
	if err := f.e.SettleOpenActions(); err != nil || !f.j.records[id].Open() {
		t.Fatalf("settled against partial coverage: %v, %+v", err, f.j.records[id])
	}
	f.kernelHolds(FirewallState{BlockedNet: []SubnetEntry{{CIDR: "198.51.100.80/29"}}})
	if err := f.e.SettleOpenActions(); err != nil || f.j.records[id].Phase != JournalApplied {
		t.Fatalf("unrelated range affected settlement: %v, %+v", err, f.j.records[id])
	}
}

func TestSettleRangeUsesOwnerClock(t *testing.T) {
	for _, owner := range []string{"", "ledger"} {
		f := newJournalFixture(t)
		f.e.SetLeaseFloor(f.at.Add(2 * time.Hour))
		// Expiry could remove a ledger range from the saved list. A range
		// on wall time cannot have expired yet.
		row := SubnetEntry{CIDR: journalRange, ExpiresAt: f.at.Add(time.Hour), ActionID: owner}
		rec := newJournalRecord(ActionRequest{ID: "remove", Operation: "unblock_subnet", Target: journalRange}, "",
			FirewallState{BlockedNet: []SubnetEntry{row}}, FirewallState{}, f.at)
		if err := f.j.BeginFirewallAction(rec); err != nil {
			t.Fatal(err)
		}
		f.kernelHolds(f.j.saved())
		want := JournalApplied
		if owner != "" {
			want = JournalSuperseded
		}
		if err := f.e.SettleOpenActions(); err != nil || f.j.last(t).Phase != want {
			t.Errorf("owner %q: %v, got %s, want %s", owner, err, f.j.last(t).Phase, want)
		}
	}
}

func TestSettleRemoveAllowOnlyNeedsAllowedSet(t *testing.T) {
	f := newJournalFixture(t)
	tc := journalCases[slices.IndexFunc(journalCases, func(c journalCase) bool { return c.operation == "remove_allow" })]
	id := openAction(t, f, tc)
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set != f.e.setAllowed {
			return nil, errors.New("unrelated set unavailable")
		}
		return nil, nil
	}
	if err := f.e.UnblockIP(journalAllowed); err != nil || f.j.records[id].Phase != JournalApplied {
		t.Fatalf("unrelated probe stopped an unblock: %v, %+v", err, f.j.records[id])
	}
}

type unreadableActions struct {
	*memJournal
	fault error
}

func (j unreadableActions) OpenFirewallActions() ([]JournalRecord, error) {
	if j.fault != nil {
		return nil, j.fault
	}
	return j.memJournal.OpenFirewallActions()
}

// Once Apply has installed the saved state, neither a failed journal read
// nor a failed outcome write may let a second comparison change its verdict.
func TestSettleKeepsCrashRowsOnJournalFault(t *testing.T) {
	for _, fault := range []string{"opening", "comparing", "listing after apply", "finishing"} {
		t.Run(fault, func(t *testing.T) {
			f := newJournalFixture(t)
			id := openAction(t, f, journalCases[0])
			unavailable := unreadableActions{f.j, errors.New("unreadable index")}
			switch fault {
			case "opening":
				f.e.AttachJournal(nil)
			case "comparing":
				f.e.AttachJournal(unavailable)
			}
			s, err := f.e.CompareOpenActions(false)
			if errors.Is(err, unavailable.fault) != (fault == "comparing") {
				t.Fatalf("comparing: %v", err)
			}
			moved := f.j.saved()
			for i := range moved.Blocked {
				moved.Blocked[i].BlockedAt = f.at.Add(time.Second)
			}
			writeEngineStateFile(t, f.e.statePath, moved)
			f.kernelHolds(moved)
			switch fault {
			case "listing after apply":
				f.e.AttachJournal(unavailable)
			case "finishing":
				f.j.finishErr = errors.New("disk full")
			}
			err = f.e.FinishOpenActions(s)
			if fault != "opening" && err == nil {
				t.Fatal("journal error was not reported")
			}
			if !f.j.records[id].Open() {
				t.Fatal("closed while journal was unavailable")
			}
			f.j.finishErr = nil
			if fault != "finishing" {
				f.e.AttachJournal(f.j)
			}
			if err := f.e.SettleOpenActions(); err != nil || f.j.records[id].Phase != JournalApplied ||
				len(f.sink.records) != 1 || f.sink.records[0].ActionID != id {
				t.Fatalf("after recovery: %v, %+v, audits %+v", err, f.j.records[id], f.sink.records)
			}
		})
	}
}

type unreadableAudits struct {
	*memJournal
	fault error
}

func (j unreadableAudits) UndeliveredFirewallActions() ([]JournalRecord, error) {
	if j.fault != nil {
		return nil, j.fault
	}
	return j.memJournal.UndeliveredFirewallActions()
}

func TestSettleAuditListRecovery(t *testing.T) {
	f := newJournalFixture(t)
	j := &unreadableAudits{f.j, errors.New("unreadable audit list")}
	f.e.AttachJournal(j)
	if err := f.e.SettleOpenActions(); !errors.Is(err, j.fault) || !errors.Is(f.e.JournalError(), j.fault) {
		t.Fatalf("audit list: %v, status: %v", err, f.e.JournalError())
	}
	j.fault = nil
	if err := f.e.SettleOpenActions(); err != nil || f.e.JournalError() != nil {
		t.Fatalf("recovered empty audit list: %v, status: %v", err, f.e.JournalError())
	}
}

func TestSettleJournalReadFaultInStatus(t *testing.T) {
	f := newJournalFixture(t)
	fault := errors.New("open actions unreadable")
	j := &unreadableActions{f.j, fault}
	f.e.AttachJournal(j)
	if err := f.e.SettleOpenActions(); !errors.Is(err, fault) || !errors.Is(f.e.JournalError(), fault) {
		t.Fatalf("read: %v, status: %v", err, f.e.JournalError())
	}
	j.fault = nil
	if err := f.e.SettleOpenActions(); err != nil || f.e.JournalError() != nil {
		t.Fatalf("recovered read: %v, status: %v", err, f.e.JournalError())
	}
	// Reading an empty list says nothing about a failed intent write.
	f.j.beginErr = errors.New("disk full")
	if err := f.e.BlockIP(journalFree, "abuse", time.Hour); !errors.Is(err, ErrJournalUnavailable) {
		t.Fatal(err)
	}
	if err := f.e.SettleOpenActions(); err != nil || !errors.Is(f.e.JournalError(), f.j.beginErr) {
		t.Fatalf("read after write fault: %v, status: %v", err, f.e.JournalError())
	}
}

// An unreadable open list need not prevent a new intent from being saved.
// The startup snapshot predates that intent and says nothing about it.
func TestSettleDelayedListExcludesNewAction(t *testing.T) {
	f := newJournalFixture(t)
	id := openAction(t, f, journalCases[0])
	fault := errors.New("list failed")
	f.e.AttachJournal(unreadableActions{f.j, fault})
	s, err := f.e.CompareOpenActions(false)
	if !errors.Is(err, fault) || !errors.Is(f.e.FinishOpenActions(s), fault) {
		t.Fatal("expected journal read failures")
	}
	f.j.finishErr = errors.New("outcome lost")
	if err := f.e.UnblockIP(journalBlocked); !errors.Is(err, ErrActionAuditPending) {
		t.Fatal(err)
	}
	later := f.j.last(t).Request.ID
	f.j.finishErr = nil
	f.e.AttachJournal(f.j)
	f.err = errors.New("no kernel reply")
	f.kernelHolds(f.j.saved())
	if err := f.e.SettleOpenActions(); !errors.Is(err, ErrActionUnknown) ||
		f.j.records[id].Phase != JournalApplied || !f.j.records[later].Open() {
		t.Fatalf("heartbeat: %v, startup %s, new %s", err, f.j.records[id].Phase, f.j.records[later].Phase)
	}
	f.err = nil
	if err := f.e.SettleOpenActions(); err != nil || f.j.records[later].Phase != JournalApplied {
		t.Fatalf("after reply: %v, new %s", err, f.j.records[later].Phase)
	}
}

// Neither Apply can list open actions. The first installed the block and
// the second installed its removal. The final rows alone cannot prove both.
func TestSettleDelayedListAcrossReapply(t *testing.T) {
	f := newJournalFixture(t)
	block := openAction(t, f, journalCases[0])
	j := &unreadableActions{f.j, errors.New("list failed")}
	f.e.AttachJournal(j)
	s, err := f.e.CompareOpenActions(false)
	if !errors.Is(err, j.fault) || !errors.Is(f.e.FinishOpenActions(s), j.fault) {
		t.Fatal("expected journal read failures")
	}
	f.j.finishErr = errors.New("outcome lost")
	if err := f.e.UnblockIP(journalFree); !errors.Is(err, ErrActionAuditPending) {
		t.Fatal(err)
	}
	unblock := f.j.last(t).Request.ID
	f.j.finishErr = nil
	engine, _ := runningTableEngine(t, f.e.statePath)
	f.e.conn, f.e.listTables, f.e.readRuleset = engine.conn, engine.listTables, engine.readRuleset
	if err := f.e.Apply(); err != nil || !f.j.records[block].Open() || !f.j.records[unblock].Open() {
		t.Fatalf("reapply: %v, block %s, unblock %s", err, f.j.records[block].Phase, f.j.records[unblock].Phase)
	}
	j.fault = nil
	f.e.liveBlockedDump = func(*nftables.Set) ([]nftables.SetElement, error) {
		t.Fatal("queried the kernel for an outcome already proven by Apply")
		return nil, nil
	}
	if err := f.e.SettleOpenActions(); err != nil || f.j.records[block].Phase != JournalApplied ||
		f.j.records[unblock].Phase != JournalApplied || hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("recovery: %v, block %s, unblock %s", err, f.j.records[block].Phase, f.j.records[unblock].Phase)
	}
}

func TestSettleUnrelatedTargetDoesNotRetryAudits(t *testing.T) {
	f := newJournalFixture(t)
	id := openAction(t, f, journalCases[0])
	s, err := f.e.CompareOpenActions(false)
	if err != nil {
		t.Fatal(err)
	}
	f.j.finishErr = errors.New("outcome lost")
	if err := f.e.FinishOpenActions(s); !errors.Is(err, f.j.finishErr) {
		t.Fatal(err)
	}
	f.j.finishErr = nil
	if err := f.e.UnblockIP(journalBlocked); err != nil || !f.j.records[id].Open() || len(f.sink.records) != 1 {
		t.Fatalf("unrelated unblock: %v, %s, audits %d", err, f.j.records[id].Phase, len(f.sink.records))
	}
	if err := f.e.UnblockIP(journalFree); err != nil || f.j.records[id].Phase != JournalApplied ||
		len(f.sink.records) != 3 || f.sink.records[1].ActionID != id {
		t.Fatalf("same address: %v, %s, audits %+v", err, f.j.records[id].Phase, f.sink.records)
	}
}

// A live read before an unblock proves the old block. A journal write
// fault must neither prevent the unblock nor turn that proof into a failure.
func TestSettleKeepsLiveProofAcrossUnblock(t *testing.T) {
	f := newJournalFixture(t)
	if err := f.e.FinishOpenActions(nil); err != nil {
		t.Fatal(err)
	}
	id := openAction(t, f, journalCases[0])
	f.kernelHolds(f.j.saved())
	f.j.finishErr = errors.New("write failed")
	if err := f.e.UnblockIP(journalFree); !errors.Is(err, ErrActionAuditPending) || hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("unblock: %v", err)
	}
	unblock := f.j.last(t).Request.ID
	f.j.finishErr = nil
	f.kernelHolds(f.j.saved())
	if err := f.e.SettleOpenActions(); err != nil || f.j.records[id].Phase != JournalApplied ||
		f.j.records[unblock].Phase != JournalApplied || len(f.sink.records) != 2 {
		t.Fatalf("heartbeat: %v, block %s, unblock %s, %d log entries", err, f.j.records[id].Phase, f.j.records[unblock].Phase, len(f.sink.records))
	}
}

func TestJournalReapplySettlesInterruptedChange(t *testing.T) {
	f := newJournalFixture(t)
	if err := f.e.FinishOpenActions(nil); err != nil {
		t.Fatal(err)
	}
	id := openAction(t, f, journalCases[0])
	f.e.listTables = func() ([]*nftables.Table, error) {
		return nil, errors.New("list failed")
	}
	if err := f.e.Apply(); err == nil || !f.j.records[id].Open() {
		t.Fatalf("failed restart: %v, phase %s", err, f.j.records[id].Phase)
	}
	engine, _ := runningTableEngine(t, f.e.statePath)
	f.e.conn, f.e.listTables, f.e.readRuleset = engine.conn, engine.listTables, engine.readRuleset
	if err := f.e.Apply(); err != nil || f.j.records[id].Phase != JournalApplied || f.j.records[id].AuditPending {
		t.Fatalf("successful restart: %v, phase %s, pending %t", err, f.j.records[id].Phase, f.j.records[id].AuditPending)
	}
}

func TestJournalSuccessfulApplyWithLostOutcome(t *testing.T) {
	f := newJournalFixture(t)
	engine, _ := runningTableEngine(t, f.e.statePath)
	engine.AttachJournal(f.j)
	s, err := engine.CompareOpenActions(false)
	if err != nil {
		t.Fatal(err)
	}
	f.j.finishErr = errors.New("write failed")
	if err := engine.Apply(); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	f.j.finishErr = nil
	if err := engine.FinishOpenActions(s); err != nil {
		t.Fatal(err)
	}
	if err := engine.SettleOpenActions(); err != nil || f.j.records[id].Phase != JournalApplied ||
		len(f.sink.records) != 1 || f.sink.records[0].ActionID != id {
		t.Fatalf("this apply was not superseded: %v, phase %s, audits %+v", err, f.j.records[id].Phase, f.sink.records)
	}
}

// A failed startup attempt can leave a ruleset action after the one
// comparison. Only rulesets that predate the successful retry are replaced.
func TestSettleDelayedListAfterStartupRetry(t *testing.T) {
	f := newJournalFixture(t)
	s, err := f.e.CompareOpenActions(false)
	if err != nil {
		t.Fatal(err)
	}
	first := ActionRequest{ID: "first", Operation: "apply", Target: "csm"}
	if err := f.j.BeginFirewallAction(newJournalRecord(first, "", FirewallState{}, FirewallState{}, f.at)); err != nil {
		t.Fatal(err)
	}
	j := &unreadableActions{f.j, errors.New("list failed")}
	f.e.AttachJournal(j)
	if err := f.e.FinishOpenActions(s); !errors.Is(err, j.fault) {
		t.Fatalf("finishing retry: %v", err)
	}
	noReply := errors.New("no answer")
	if err, _ := f.e.RestoreRuleset("", func() error { return noReply }); !errors.Is(err, noReply) {
		t.Fatal(err)
	}
	j.fault = nil
	if err := f.e.SettleOpenActions(); err != nil || f.j.records["first"].Phase != JournalSuperseded ||
		f.j.last(t).Phase != JournalUnknown {
		t.Fatalf("after recovery: %v, earlier %s, later %s", err, f.j.records["first"].Phase, f.j.last(t).Phase)
	}
}

func TestSettleAuditAckFailureDoesNotRepeatInOnePass(t *testing.T) {
	f := newJournalFixture(t)
	id := openAction(t, f, journalCases[0])
	f.kernelHolds(f.j.saved())
	f.j.ackErr = errors.New("ack failed")
	if err := f.e.SettleOpenActions(); !errors.Is(err, f.j.ackErr) || len(f.sink.records) != 1 || !f.j.records[id].AuditPending {
		t.Fatalf("failed ack: %v, %d records, pending %t", err, len(f.sink.records), f.j.records[id].AuditPending)
	}
	f.j.ackErr = nil
	if err := f.e.SettleOpenActions(); err != nil || len(f.sink.records) != 2 || f.j.records[id].AuditPending ||
		f.sink.records[0].ActionVersion != f.sink.records[1].ActionVersion {
		t.Fatalf("retry: %v, audits %+v", err, f.sink.records)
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
