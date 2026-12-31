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

// A restart has a caller to warn, and must still settle the changes whose
// rows it just installed. Startup and rollback handle their own warnings.
func TestJournalRestartWarnsAfterInstallingRows(t *testing.T) {
	f := newJournalFixture(t)
	if err := f.e.FinishOpenActions(nil); err != nil {
		t.Fatal(err)
	}
	id := openAction(t, f, journalCases[0])
	engine, sent := stateAsideEngine(t, f.e.statePath)
	f.e.conn, f.e.listTables, f.e.readRuleset = engine.conn, engine.listTables, engine.readRuleset
	f.j.ackErr = syscall.ENOSPC
	err := f.e.Apply()
	rec := f.j.last(t)
	if !errors.Is(err, ErrActionAuditPending) || !errors.Is(err, syscall.ENOSPC) || len(*sent) == 0 ||
		rec.Request.Operation != "apply" || rec.Phase != JournalApplied || !rec.AuditPending || f.j.records[id].Phase != JournalApplied {
		t.Fatalf("restart: %v, sent %d messages, apply %s, pending %t, prior block %s", err, len(*sent), rec.Phase, rec.AuditPending, f.j.records[id].Phase)
	}
	f.j.ackErr = nil
	count := len(*sent)
	if err := f.e.SettleOpenActions(); err != nil || len(*sent) != count || f.j.records[rec.Request.ID].AuditPending || f.j.records[id].AuditPending {
		t.Fatalf("retry: %v, sent %d more messages", err, len(*sent)-count)
	}
}

func TestJournalRetryRecordsFinalTimeout(t *testing.T) {
	for _, delay := range []bool{false, true} {
		name := "immediate"
		if delay {
			name = "after recovery"
		}
		t.Run(name, func(t *testing.T) { checkJournalRetryTimeout(t, delay) })
	}
}

func checkJournalRetryTimeout(t *testing.T, delay bool) {
	t.Helper()
	f := newJournalFixture(t)
	f.e.cfg.DenyTempIPLimit = 1
	f.answer = func(req []netlink.Message) ([]netlink.Message, error) {
		f.at = f.at.Add(time.Second)
		f.answer = nil
		return rejectBatch(syscall.ENOENT)(req)
	}
	if delay {
		f.j.finishErr = syscall.ENOSPC
	}
	err := f.e.BlockIPForce(journalFree, "temporary", SourceCLI, time.Minute)
	if delay {
		if !errors.Is(err, ErrActionAuditPending) || len(f.sink.records) != 0 {
			t.Fatalf("outcome failure: %v, %d log entries", err, len(f.sink.records))
		}
		f.j.finishErr = nil
		f.kernelHolds(f.j.saved())
		err = f.e.SettleOpenActions()
	}
	if err != nil {
		t.Fatal(err)
	}
	sent := newSetElemTimeouts(t, f.sent, "blocked_ips")
	rec, audit := f.j.last(t), auditLines(t, f.e)
	if f.sends != 2 || len(sent) != 2 || sent[1] == nil || *sent[1] != 59*time.Second ||
		rec.AppliedTTL == nil || *rec.AppliedTTL != *sent[1] || len(audit) != 2 || audit[1].Duration != "59s" {
		t.Fatalf("sent %v, recorded %v, audit %+v", sent, rec.AppliedTTL, audit)
	}
}

func TestJournalExtensionReportsTimeoutSent(t *testing.T) {
	for _, mode := range []string{"journal", "unattached", "no intent"} {
		t.Run(mode, func(t *testing.T) {
			f := newJournalFixture(t)
			switch mode {
			case "no intent":
				f.j.beginErr = syscall.ENOSPC
			case "unattached":
				f.e.journalOn = false
			}
			write := writeFirewallStateJSON
			t.Cleanup(func() { writeFirewallStateJSON = write })
			writeFirewallStateJSON = func(path string, perm os.FileMode, state any) error {
				f.at = f.at.Add(time.Second)
				return write(path, perm, state)
			}
			outcome, err := f.e.LengthenBlockWithFindingID(journalBlocked, "repeat", "f1", 2*time.Hour)
			if mode == "no intent" {
				if !errors.Is(err, ErrJournalUnavailable) || outcome != BlockOutcomeNoop || f.sends != 0 {
					t.Fatalf("extension without intent: %s, %v, %d sends", outcome, err, f.sends)
				}
				return
			}
			if err != nil || outcome != BlockOutcomeLive {
				t.Fatalf("extension: %s, %v", outcome, err)
			}
			sent, audit := newSetElemTimeouts(t, f.sent, "blocked_ips"), auditLines(t, f.e)
			if len(sent) != 1 || sent[0] == nil || *sent[0] != 2*time.Hour-time.Second ||
				len(audit) != 1 || audit[0].Duration != "1h59m59s" ||
				len(f.sink.records) != 1 || f.sink.records[0].ActorDetail != "expires in 2h0m0s" {
				t.Fatalf("sent %v, audit %+v, actions %+v", sent, audit, f.sink.records)
			}
			if mode == "journal" {
				if got := f.j.last(t).AppliedTTL; got == nil || *got != *sent[0] {
					t.Fatalf("sent %s, recorded %v", *sent[0], got)
				}
			}
		})
	}
}

// Undo rewrites both interval sets. Do not lose live coverage that was
// never in the saved union, even if it is outside the requested range.
func TestJournalRangeUndoPreservesLiveCoverage(t *testing.T) {
	for _, change := range []string{"overlap", "other family", "no reply"} {
		t.Run(change, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := f.e.BlockSubnet(journalRange, "visit", time.Hour); err != nil {
				t.Fatal(err)
			}
			id := f.j.last(t).Request.ID
			before := f.j.saved()
			live := copyFirewallState(before)
			want := ErrActionStale
			switch change {
			case "overlap":
				live.BlockedNet[len(live.BlockedNet)-1].CIDR = "203.0.113.64/27"
			case "other family":
				live.BlockedNet = append(live.BlockedNet, SubnetEntry{CIDR: "2001:db8::/64"})
			case "no reply":
				want = ErrActionUnknown
				f.err = syscall.ETIMEDOUT
			}
			v4, v6 := subnetIntervalElements(live.BlockedNet, true, f.at, f.at)
			f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
				if set == f.e.setBlockedNet6 {
					return v6, f.err
				}
				return v4, f.err
			}
			f.sends = 0
			_, err := f.e.UndoJournaled(id)
			if !errors.Is(err, want) || len(f.j.order) != 1 || f.sends != 0 || !JournalRows(before).same(JournalRows(f.j.saved())) {
				t.Fatalf("undo: %v, %d intents, %d sends, rows %+v", err, len(f.j.order), f.sends, f.j.saved())
			}
		})
	}
}

// A flush and a block can each erase the only evidence of the other.
// Check first, but a failed dump must never hold up every address.
func TestJournalFlushSettlesBlockChanges(t *testing.T) {
	for _, tc := range []struct {
		name       string
		flushFirst bool
		readErr    error
	}{
		{"block first", false, nil},
		{"flush first", true, nil},
		{"unconfirmed block", false, syscall.ETIMEDOUT},
		{"unconfirmed flush", true, syscall.ETIMEDOUT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUndoFixture(t)
			first, second := func() error { return f.e.BlockIPForce(journalFree, "temporary", SourceCLI, time.Hour) }, f.e.FlushBlocked
			if tc.flushFirst {
				first, second = second, first
			}
			f.j.finishErr = syscall.ENOSPC
			if err := first(); !errors.Is(err, ErrActionAuditPending) {
				t.Fatal(err)
			}
			id := f.j.last(t).Request.ID
			f.j.finishErr, f.err = nil, tc.readErr
			if err := second(); err != nil || f.j.last(t).Phase != JournalApplied || f.sends != 2 {
				t.Fatalf("second change: %v, phase %s, %d sends", err, f.j.last(t).Phase, f.sends)
			}
			if tc.readErr != nil {
				if !f.j.records[id].Open() || len(f.sink.records) != 1 || f.sink.records[0].ActionID != f.j.last(t).Request.ID {
					t.Fatalf("without a reply: first %s, audits %+v", f.j.records[id].Phase, f.sink.records)
				}
				return
			}
			if err := f.e.SettleOpenActions(); err != nil || f.j.records[id].Phase != JournalApplied ||
				len(f.sink.records) != 2 || f.sink.records[0].ActionID != id || f.sends != 2 {
				t.Fatalf("recovery: %v, first %s, %d sends, audits %+v", err, f.j.records[id].Phase, f.sends, f.sink.records)
			}
		})
	}
}

func TestJournalUndoIntentFaultInStatus(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.UnblockIP(journalBlocked); err != nil {
		t.Fatal(err)
	}
	id := f.j.last(t).Request.ID
	for _, conflict := range []error{ErrActionUndone, ErrActionMissing} {
		f.j.beginErr = conflict
		if _, err := f.e.UndoJournaled(id); !errors.Is(err, conflict) || f.e.JournalError() != nil {
			t.Fatalf("undo conflict: %v, status %v", err, f.e.JournalError())
		}
	}
	f.j.beginErr = syscall.ENOSPC
	if _, err := f.e.UndoJournaled(id); !errors.Is(err, syscall.ENOSPC) || !errors.Is(f.e.JournalError(), syscall.ENOSPC) ||
		len(f.j.order) != 1 || f.sends != 1 || hasBlock(f.j.saved(), journalBlocked) {
		t.Fatalf("failed undo: %v, status %v, %d sends", err, f.e.JournalError(), f.sends)
	}
	f.j.beginErr = nil
	if _, err := f.e.UndoJournaled(id); err != nil || f.e.JournalError() != nil || !hasBlock(f.j.saved(), journalBlocked) {
		t.Fatalf("undo after recovery: %v, status %v", err, f.e.JournalError())
	}
}

func TestJournalUndoPreservesNewLiveDecision(t *testing.T) {
	for _, kind := range []string{"new block", "changed lifetime", "new allow", "block after allow removal"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			var err error
			switch kind {
			case "changed lifetime":
				err = f.e.BlockIPForce(journalBlocked, "new", SourceCLI, 2*time.Hour)
			case "block after allow removal":
				err = f.e.RemoveAllowIP(journalAllowed)
			default:
				err = f.e.UnblockIP(journalBlocked)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := f.j.saved()
			rec := f.j.last(t)
			live := FirewallState{}
			if kind == "new allow" {
				live.Allowed = []AllowedEntry{{IP: rec.Request.Target}}
			} else {
				live.Blocked = []BlockedEntry{{IP: rec.Request.Target}}
			}
			f.kernelHolds(live)
			f.sends = 0
			_, err = f.e.UndoJournaled(rec.Request.ID)
			if !errors.Is(err, ErrActionStale) || len(f.j.order) != 1 || f.sends != 0 || !JournalRows(before).same(JournalRows(f.j.saved())) {
				t.Fatalf("undo: %v, %d intents, %d sends, rows %+v", err, len(f.j.order), f.sends, f.j.saved())
			}
		})
	}
}

// A clock release can happen between a successful mutation and the next
// opportunity to write its outcome. The adjusted rows still prove it.
func TestJournalSettlementAcrossClockRelease(t *testing.T) {
	for _, kind := range []string{"block", "range", "remove allow"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			f.e.HoldClock(f.at.Add(-2 * time.Hour))
			f.j.finishErr = syscall.ENOSPC
			var err error
			want := JournalApplied
			switch kind {
			case "block":
				err = f.e.BlockIPForce(journalFree, "held", SourceCLI, time.Hour)
			case "range":
				err = f.e.BlockSubnet(journalRange, "held", time.Hour)
			case "remove allow":
				s := f.j.saved()
				s.Allowed[0].ExpiresAt = f.at.Add(time.Minute)
				writeEngineStateFile(t, f.e.statePath, s)
				err = f.e.RemoveAllowIP(journalAllowed)
				want = JournalSuperseded // wall expiry could also explain its absence
			}
			if !errors.Is(err, ErrActionAuditPending) {
				t.Fatal(err)
			}
			f.j.finishErr = nil
			f.at = f.at.Add(2 * time.Minute)
			if kind != "remove allow" {
				if err = f.e.ReleaseClock(); err != nil {
					t.Fatal(err)
				}
			}
			id := f.j.last(t).Request.ID
			s, err := f.e.CompareOpenActions()
			if err != nil || s.verdicts[id].phase != want {
				t.Errorf("restart: %v, got %+v, want %s", err, s.verdicts[id], want)
			}
			f.sends = 0
			if err := f.e.SettleOpenActions(); err != nil || f.j.last(t).Phase != want || f.sends != 0 {
				t.Fatalf("heartbeat: %v, got %s, want %s, %d sends", err, f.j.last(t).Phase, want, f.sends)
			}
		})
	}
}
