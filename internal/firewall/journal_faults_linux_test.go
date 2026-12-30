//go:build linux

package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"github.com/pidginhost/csm/internal/actionlog"
)

type interruptedBegin struct {
	*memJournal
	cause error
}

func (j interruptedBegin) BeginFirewallAction(rec JournalRecord) error {
	if err := j.memJournal.BeginFirewallAction(rec); err != nil {
		return err
	}
	panic(j.cause)
}

func TestJournalInterruptedBeginDoesNotReportSuccess(t *testing.T) {
	f := newJournalFixture(t)
	stop := errors.New("interrupted during begin")
	f.e.AttachJournal(interruptedBegin{f.j, stop})
	releases := 0
	f.e.SetOperatorReleaseHook(func(string, ReleaseKind) { releases++ })
	func() {
		defer func() {
			if got := recover(); got != stop {
				t.Fatalf("interruption = %v", got)
			}
		}()
		_ = f.e.UnblockIP(journalBlocked)
	}()
	if f.j.last(t).Phase != JournalPlanned || f.sends != 0 || !hasBlock(f.j.saved(), journalBlocked) || releases != 0 {
		t.Fatalf("unblock %+v, %d sends, %d releases", f.j.last(t), f.sends, releases)
	}
	assertNoMutationAudit(t, f.e.statePath)
}

// A panic unwinds deferred calls with the named error still nil. Leave
// the intent open for recovery instead of publishing a successful change.
func TestJournalInterruptedMutationStaysOpen(t *testing.T) {
	for _, tc := range journalCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newJournalFixture(t)
			releases := 0
			f.e.SetOperatorReleaseHook(func(string, ReleaseKind) { releases++ })
			write := writeFirewallStateJSON
			t.Cleanup(func() { writeFirewallStateJSON = write })
			stop := errors.New("interrupted before state write")
			writeFirewallStateJSON = func(string, os.FileMode, any) error { panic(stop) }
			func() {
				defer func() {
					if got := recover(); got != stop {
						t.Fatalf("interruption = %v", got)
					}
				}()
				_ = tc.call(f.e)
			}()
			rec := f.j.last(t)
			if releases != 0 {
				t.Errorf("release hook ran %d times before the state write", releases)
			}
			if rec.Phase != JournalPlanned || f.j.calls != 1 || f.sends != 0 || tc.changed(f.j.saved()) || len(f.sink.records) != 0 {
				t.Fatalf("phase %s, %d journal calls, %d sends, actions %+v", rec.Phase, f.j.calls, f.sends, f.sink.records)
			}
			assertNoMutationAudit(t, f.e.statePath)
		})
	}
}

func TestJournalStateWriteFailure(t *testing.T) {
	for _, tc := range journalCases {
		for _, fault := range []string{"before rename", "after rename"} {
			t.Run(tc.name+"/"+fault, func(t *testing.T) {
				f := newJournalFixture(t)
				write := writeFirewallStateJSON
				t.Cleanup(func() { writeFirewallStateJSON = write })
				writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
					writeFirewallStateJSON = write
					if fault == "before rename" {
						return syscall.ENOSPC
					}
					if err := write(path, mode, state); err != nil {
						return err
					}
					return syscall.EIO
				}
				err := tc.call(f.e)
				if err == nil || errors.Is(err, ErrActionAuditPending) || f.sends != 0 {
					t.Fatalf("error %v, %d sends", err, f.sends)
				}
				// Only the state-only port operations leave a visible but
				// unconfirmed write in place for a later durability check.
				visible := !tc.kernel && fault == "after rename"
				phase := JournalFailed
				if visible {
					phase = JournalUnknown
				}
				rec := f.j.last(t)
				if rec.Phase != phase || rec.Detail != err.Error() || tc.changed(f.j.atFinish) != visible ||
					len(f.sink.records) != 1 || f.sink.records[0].Error != err.Error() {
					t.Fatalf("phase %s, detail %q, change visible %t, action log %+v", rec.Phase, rec.Detail, tc.changed(f.j.atFinish), f.sink.records)
				}
				assertNoMutationAudit(t, f.e.statePath)
			})
		}
	}
}

// A rejected batch can leave the new rows on disk. Even seeing the old
// rows again is not proof of a restore if the directory sync failed.
func TestJournalRestoreMustBeDurable(t *testing.T) {
	for _, tc := range journalCases {
		if !tc.kernel {
			continue
		}
		for _, fault := range []string{"write", "sync", "intent and restore sync"} {
			t.Run(tc.name+"/"+fault, func(t *testing.T) {
				f := newJournalFixture(t)
				f.answer = rejectBatch(syscall.EPERM)
				write := writeFirewallStateJSON
				t.Cleanup(func() { writeFirewallStateJSON = write })
				writes := 0
				writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
					writes++
					if writes == 2 && fault == "write" {
						return syscall.ENOSPC
					}
					if err := write(path, mode, state); err != nil {
						return err
					}
					if writes == 2 || fault == "intent and restore sync" {
						return syscall.EIO
					}
					return nil
				}
				err := tc.call(f.e)
				if err == nil || errors.Is(err, ErrActionAuditPending) || writes != 2 || (f.sends == 0) != (fault == "intent and restore sync") {
					t.Fatalf("error %v, %d writes, %d sends", err, writes, f.sends)
				}
				rec := f.j.last(t)
				if rec.Phase != JournalUnknown || rec.Detail != err.Error() || tc.changed(f.j.atFinish) != (fault == "write") {
					t.Fatalf("phase %s, detail %q, change visible %t", rec.Phase, rec.Detail, tc.changed(f.j.atFinish))
				}
				assertNoMutationAudit(t, f.e.statePath)
			})
		}
	}
}

func TestJournalEvictionRetryExpiresBeforeSend(t *testing.T) {
	f := newJournalFixture(t)
	f.e.cfg.DenyTempIPLimit = 1
	f.answer = func(req []netlink.Message) ([]netlink.Message, error) {
		f.at = f.at.Add(time.Second)
		return nltest.Error(int(syscall.ENOENT), req)
	}
	err := f.e.BlockIPForce(journalFree, "temporary", SourceCLI, time.Second)
	if err == nil || !strings.Contains(err.Error(), "expired before retry") || f.sends != 1 {
		t.Fatalf("error %v, %d sends", err, f.sends)
	}
	rec := f.j.last(t)
	if rec.Phase != JournalFailed || rec.Evicted != journalBlocked || !slices.Equal(f.j.atBegin.Blocked, f.j.atFinish.Blocked) {
		t.Fatalf("phase %s, victim %q, rows %+v", rec.Phase, rec.Evicted, f.j.atFinish.Blocked)
	}
	if len(f.sink.records) != 1 || f.sink.records[0].Action != "block" || f.sink.records[0].Result != actionlog.Failed {
		t.Fatalf("action log = %+v", f.sink.records)
	}
	assertNoMutationAudit(t, f.e.statePath)
}

// A local recvmsg error can wrap ENOENT. It does not prove that the
// kernel rejected the delete or that the element was absent.
func TestJournalMissingReplyIsNotAMissingElement(t *testing.T) {
	for _, tc := range journalCases {
		if !slices.Contains([]string{"operator block", "unblock", "allow", "remove allow"}, tc.name) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			f := newJournalFixture(t)
			f.e.cfg.DenyTempIPLimit = 1
			f.answer = func(req []netlink.Message) ([]netlink.Message, error) {
				if f.sends == 1 {
					return nil, syscall.ENOENT
				}
				return nltest.Error(int(syscall.EPERM), req)
			}
			err := tc.call(f.e)
			rec := f.j.last(t)
			if !errors.Is(err, syscall.ENOENT) || f.sends != 1 || rec.Phase != JournalUnknown || tc.changed(f.j.atFinish) {
				t.Fatalf("error %v, %d sends, phase %s, change visible %t", err, f.sends, rec.Phase, tc.changed(f.j.atFinish))
			}
			assertNoMutationAudit(t, f.e.statePath)
		})
	}
}

// The action log describes the requested duration, but the firewall
// audit describes the timeout left after committing the state.
func TestJournalBlockAuditsTimeLeftAtSend(t *testing.T) {
	f := newJournalFixture(t)
	f.j.ackErr = syscall.ENOSPC
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
		f.at = f.at.Add(time.Second)
		return write(path, mode, state)
	}
	if err := f.e.BlockIPForce(journalFree, "operator", SourceCLI, time.Minute); !errors.Is(err, ErrActionAuditPending) {
		t.Fatalf("after lost acknowledgement: %v", err)
	}
	if len(f.sink.records) != 1 || f.sink.records[0].ActorDetail != "expires in 1m0s" {
		t.Fatalf("action log = %+v", f.sink.records)
	}
	timeouts := newSetElemTimeouts(t, f.sent, "blocked_ips")
	file := auditLines(t, f.e)
	if len(timeouts) != 1 || timeouts[0] == nil || *timeouts[0] != 59*time.Second || len(file) != 1 || file[0].Duration != "59s" {
		t.Fatalf("kernel timeouts %v, audit file %+v", timeouts, file)
	}
	due, err := f.j.UndeliveredFirewallActions()
	if err != nil || len(due) != 1 {
		t.Fatalf("pending audits %+v, %v", due, err)
	}
	actions, entries := due[0].audit()
	if len(entries) != 1 || entries[0].Duration != file[0].Duration || len(actions) != 1 || actions[0].ActorDetail != f.sink.records[0].ActorDetail {
		t.Fatalf("pending audit would change the log: %+v, %+v", actions, entries)
	}
}

// If the reply and the restore both fail, the saved block can still be
// confirmed later. Its timeout must survive the unknown outcome too.
func TestJournalUnconfirmedBlockKeepsTimeout(t *testing.T) {
	f := newJournalFixture(t)
	f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
		f.at = f.at.Add(time.Second)
		writeFirewallStateJSON = func(string, os.FileMode, any) error { return syscall.ENOSPC }
		return write(path, mode, state)
	}
	if err := f.e.BlockIPForce(journalFree, "operator", SourceCLI, time.Minute); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("block = %v", err)
	}
	rec := f.j.last(t)
	phase, detail := rec.verdict(f.j.saved(), f.at, f.at)
	if rec.Phase != JournalUnknown || phase != JournalApplied {
		t.Fatalf("phase %s, saved rows read back as %s: %s", rec.Phase, phase, detail)
	}
	assertNoMutationAudit(t, f.e.statePath)
	confirmed, err := f.j.FinishFirewallAction(rec.Request.ID, phase, detail, f.at, nil)
	if err != nil {
		t.Fatal(err)
	}
	actions, entries := confirmed.audit()
	if len(entries) != 1 || entries[0].Duration != "59s" || len(actions) != 1 || actions[0].ActorDetail != "expires in 1m0s" {
		t.Fatalf("confirmed actions %+v, firewall entries %+v", actions, entries)
	}
}

func TestJournalQueueFailureIsNotALostReply(t *testing.T) {
	for _, tc := range journalCases {
		if tc.name != "remove allow" && tc.name != "range" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			f := newJournalFixture(t)
			f.e.setAllowed.Anonymous = true
			f.e.setBlockedNet.Anonymous = true
			if err := tc.call(f.e); err == nil || f.sends != 0 {
				t.Fatalf("queue error %v, %d sends", err, f.sends)
			}
			if rec := f.j.last(t); rec.Phase != JournalFailed || tc.changed(f.j.atFinish) {
				t.Fatalf("phase %s, change visible %t", rec.Phase, tc.changed(f.j.atFinish))
			}
		})
	}
}

func TestJournalEvictionQueueFailureDiscardsBlock(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		name := "recorded"
		if unavailable {
			name = "journal unavailable"
		}
		t.Run(name, func(t *testing.T) {
			checkEvictionQueueFailure(t, unavailable)
		})
	}
}

func checkEvictionQueueFailure(t *testing.T, unavailable bool) {
	t.Helper()
	f := newJournalFixture(t)
	if unavailable {
		f.j.beginErr = syscall.ENOSPC
	}
	const victim = "2001:db8::8"
	writeRawFirewallState(t, f.e, FirewallState{Blocked: []BlockedEntry{{IP: victim, ExpiresAt: f.at.Add(time.Hour)}}})
	f.e.cfg.DenyTempIPLimit = 1
	f.live = map[string]time.Duration{victim: time.Hour}
	f.e.setBlocked6.Anonymous = true
	if err := f.e.BlockIPForce(journalFree, "temporary", SourceCLI, time.Hour); err == nil {
		t.Fatal("expected an eviction queue error")
	}
	if unavailable {
		if !errors.Is(f.e.JournalError(), syscall.ENOSPC) || len(f.j.order) != 0 || !hasBlock(f.j.saved(), victim) || hasBlock(f.j.saved(), journalFree) {
			t.Fatalf("journal error %v, records %v, rows %+v", f.e.JournalError(), f.j.order, f.j.saved().Blocked)
		}
	} else if rec := f.j.last(t); rec.Phase != JournalFailed || rec.Evicted != victim || !slices.Equal(f.j.atBegin.Blocked, f.j.atFinish.Blocked) {
		t.Fatalf("failed eviction = %+v", rec)
	}
	if err := f.e.conn.Flush(); err != nil || f.sends != 0 {
		t.Fatalf("the next flush sent the failed action: %d sends, %v", f.sends, err)
	}
}

// A crash just after begin sees the file before cache pruning, address
// deduplication and any in-memory marks from a failed ledger save.
func TestJournalBeforeMatchesSavedRows(t *testing.T) {
	for _, op := range []string{"block", "unblock", "range", "flush"} {
		t.Run(op, func(t *testing.T) {
			f := newJournalFixture(t)
			state := f.j.saved()
			switch op {
			case "block":
				state.Blocked = append(state.Blocked, BlockedEntry{IP: journalFree, ExpiresAt: f.at.Add(-time.Hour)})
			case "unblock":
				state.Blocked[0].ActionID = "act_pending"
				f.e.unverifiedBlockActions = map[string]bool{"act_pending": true}
			case "range":
				state.BlockedNet = []SubnetEntry{{CIDR: journalRange, ActionID: "act_pending", Automatic: true}}
				f.e.unverifiedBlockActions = map[string]bool{"act_pending": true}
			case "flush":
				state.Blocked = append(state.Blocked, BlockedEntry{IP: "::ffff:" + journalBlocked, Reason: "alias"})
			}
			writeRawFirewallState(t, f.e, state)
			var err error
			switch op {
			case "block":
				err = f.e.BlockIPForce(journalFree, "operator", SourceCLI, 0)
			case "unblock":
				err = f.e.UnblockIP(journalBlocked)
			case "range":
				err = f.e.BlockSubnet(journalRange, "operator", time.Hour)
			case "flush":
				err = f.e.FlushBlocked()
			}
			if err != nil {
				t.Fatal(err)
			}
			rec := f.j.last(t)
			if op == "range" && (len(rec.After.BlockedNet) != 2 || !rec.After.BlockedNet[0].Unverified ||
				rec.After.BlockedNet[0].ActionID != "act_pending" || rec.After.BlockedNet[1].ActionID != "") {
				t.Fatalf("expected the marked ledger row and the operator row: %+v", rec.After.BlockedNet)
			}
			if !rec.unchanged(f.j.atBegin) {
				t.Fatalf("journal before %+v does not match saved rows %+v", rec, f.j.atBegin)
			}
			if phase, detail := rec.verdict(f.j.atBegin, f.at, f.at); phase != JournalFailed {
				t.Errorf("before save: %s, %s", phase, detail)
			}
			if phase, detail := rec.verdict(f.j.atFinish, f.at, f.at); phase != JournalApplied {
				t.Errorf("after save: %s, %s", phase, detail)
			}
		})
	}
}

func TestJournalAttachedDuringVerdictAuditsOnce(t *testing.T) {
	f := newJournalFixture(t)
	f.e.journalOn = false
	f.e.SetVerdictAsker(func(context.Context, string, string) (string, string, string, error) {
		f.e.AttachJournal(f.j)
		return "block", "", "", nil
	})
	if err := f.e.BlockIP(journalFree, "automatic", time.Hour); err != nil {
		t.Fatal(err)
	}
	rec := f.j.last(t)
	if len(f.sink.records) != 1 || f.sink.records[0].ActionID != rec.Request.ID || len(auditLines(t, f.e)) != 1 {
		t.Fatalf("logs = %+v, %+v", f.sink.records, auditLines(t, f.e))
	}
}

func TestJournalUnavailableStillRestoresSprayFromWebUI(t *testing.T) {
	f := newJournalFixture(t)
	row := sprayRow(journalFree, f.at, time.Hour)
	f.j.beginErr = syscall.ENOSPC
	if err := f.e.RestoreBlockIfUnchanged(journalFree, nil, &row); err != nil {
		t.Fatal(err)
	}
	restored, ok := blockedStateEntry(f.j.saved(), row.IP)
	if !ok || !restored.Automatic || !restored.LoginSpray || !restored.ExpiresAt.Equal(row.ExpiresAt) || f.sends != 1 {
		t.Fatalf("restored %+v, %d sends", restored, f.sends)
	}
	if len(f.sink.records) != 1 || f.sink.records[0].Actor != actionlog.WebUI || f.sink.records[0].Op != "operate.manual_firewall" {
		t.Fatalf("action log = %+v", f.sink.records)
	}
}

func TestJournalSprayRestoreRecordsOperator(t *testing.T) {
	f := newJournalFixture(t)
	row := sprayRow(journalFree, f.at, time.Hour)
	if err := f.e.RestoreBlockIfUnchanged(row.IP, nil, &row); err != nil {
		t.Fatal(err)
	}
	rec := f.j.last(t)
	if rec.Request.Automatic || rec.Request.LoginSpray || rec.Request.Actor != string(actionlog.WebUI) ||
		len(rec.After.Blocked) != 1 || !rec.After.Blocked[0].Automatic || !rec.After.Blocked[0].LoginSpray {
		t.Fatalf("restoring spray block: request %+v, rows %+v", rec.Request, rec.After.Blocked)
	}
	if len(f.sink.records) != 1 || f.sink.records[0].Actor != actionlog.WebUI || f.sink.records[0].Op != "operate.manual_firewall" {
		t.Fatalf("action log = %+v", f.sink.records)
	}
}

func TestJournalAuditPendingKeepsUndoSnapshots(t *testing.T) {
	f := newJournalFixture(t)
	f.j.ackErr = syscall.ENOSPC
	original := f.j.saved().Blocked[0]
	before, after, err := f.e.BlockIPForUndo(journalBlocked, "operator", 0)
	if !errors.Is(err, ErrActionAuditPending) || before == nil || !SameBlockedEntry(*before, original) ||
		after == nil || !SameBlockedEntry(*after, f.j.saved().Blocked[0]) || !after.ExpiresAt.IsZero() {
		t.Fatalf("block before %+v, after %+v, error %v", before, after, err)
	}
	removed, err := f.e.UnblockIPForUndo(journalBlocked)
	if !errors.Is(err, ErrActionAuditPending) || removed == nil || !SameBlockedEntry(*removed, *after) || hasBlock(f.j.saved(), journalBlocked) {
		t.Fatalf("unblock removed %+v, error %v", removed, err)
	}
	if len(f.j.order) != 2 || len(f.sink.records) != 2 || len(auditLines(t, f.e)) != 2 {
		t.Fatalf("records %v, actions %+v, file %+v", f.j.order, f.sink.records, auditLines(t, f.e))
	}
}

func TestJournalLiftLeavesActionLogToCaller(t *testing.T) {
	f := newJournalFixture(t)
	row := f.j.saved().Blocked[0]
	if err := f.e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	rec := f.j.last(t)
	if rec.Phase != JournalApplied || rec.Request.Operation != "lift" || rec.AuditPending || hasBlock(f.j.saved(), row.IP) ||
		len(f.sink.records) != 0 || !slices.Equal(liftAudit(t, f.e), [][3]string{{"lift", SourceAutoResponse, liftReason}}) {
		t.Fatalf("lift %+v, actions %+v, file %+v", rec, f.sink.records, liftAudit(t, f.e))
	}
}

func TestJournalAuditDeliveryFaultIsReported(t *testing.T) {
	for _, fault := range []string{"no sink", "write", "ack"} {
		t.Run(fault, func(t *testing.T) {
			f := newJournalFixture(t)
			var want error = syscall.ENOSPC
			switch fault {
			case "no sink":
				want = actionlog.ErrDurableUnavailable
				actionlog.SetSink(nil, "")
			case "write":
				f.sink.err = want
			case "ack":
				f.j.ackErr = want
			}
			err := f.e.UnblockIP(journalBlocked)
			if !errors.Is(err, ErrActionAuditPending) || !errors.Is(f.e.JournalError(), want) {
				t.Errorf("error %v, journal fault %v", err, f.e.JournalError())
			}
			if rec := f.j.last(t); !rec.AuditPending || rec.Phase != JournalApplied || hasBlock(f.j.saved(), journalBlocked) {
				t.Fatalf("unblock = %+v", rec)
			}
			actionlog.SetSink(f.sink, "test")
			f.sink.err, f.j.ackErr = nil, nil
			if err := f.e.FlushBlocked(); err != nil || f.e.JournalError() != nil {
				t.Fatalf("after recovery: %v, %v", err, f.e.JournalError())
			}
		})
	}
}

// On Linux /dev/null accepts a write and close, but cannot confirm a
// sync. That must leave the audit due, just like a failed action log.
func TestJournalRequiresDurableFirewallAudit(t *testing.T) {
	f := newJournalFixture(t)
	if err := os.Symlink(os.DevNull, filepath.Join(f.e.statePath, "audit.jsonl")); err != nil {
		t.Fatal(err)
	}
	err := f.e.AllowIP(journalBlocked, "operator", SourceCLI)
	rec := f.j.last(t)
	if !errors.Is(err, ErrActionAuditPending) || f.e.JournalError() == nil || rec.Phase != JournalApplied || !rec.AuditPending {
		t.Fatalf("allow error %v, journal error %v, phase %s, pending %t", err, f.e.JournalError(), rec.Phase, rec.AuditPending)
	}
	if hasBlock(f.j.saved(), journalBlocked) || !hasAllow(f.j.saved(), journalBlocked) ||
		len(f.sink.records) != 1 || f.sink.records[0].ActionID != rec.Request.ID {
		t.Fatalf("state %+v, actions %+v", f.j.saved(), f.sink.records)
	}
}

func TestJournalDuplicatePortAllowIsOnlyADurabilityCheck(t *testing.T) {
	f := newJournalFixture(t)
	state := f.j.saved()
	if err := f.e.AllowIPPort(journalAllowed, 443, "tcp", "retry", SourceCLI); err != nil {
		t.Fatal(err)
	}
	if len(f.j.order) != 0 || len(f.sink.records) != 0 || !slices.Equal(state.PortAllowed, f.j.saved().PortAllowed) {
		t.Fatalf("journal %v, action log %+v, port rows %+v", f.j.order, f.sink.records, f.j.saved().PortAllowed)
	}
	assertNoMutationAudit(t, f.e.statePath)
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(string, os.FileMode, any) error { return syscall.ENOSPC }
	if err := f.e.AllowIPPort(journalAllowed, 443, "tcp", "retry", SourceCLI); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("retry did not confirm durability: %v", err)
	}
	if len(f.j.order) != 0 || len(f.sink.records) != 1 || f.sink.records[0].Result != actionlog.Failed {
		t.Fatalf("journal %v, action log %+v", f.j.order, f.sink.records)
	}
}

func TestJournalPortWriteFailureKeepsPublicError(t *testing.T) {
	f := newJournalFixture(t)
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(string, os.FileMode, any) error { return syscall.ENOSPC }
	err := f.e.RemoveAllowIPPort(journalAllowed, 443, "tcp")
	if !errors.Is(err, syscall.ENOSPC) || f.j.last(t).Phase != JournalFailed || len(f.sink.records) != 1 ||
		f.sink.records[0].Error != err.Error() || !strings.HasPrefix(err.Error(), "persisting port allow change: ") {
		t.Fatalf("error %v, action log %+v", err, f.sink.records)
	}
	assertNoMutationAudit(t, f.e.statePath)
}

func TestJournalOutageWarnsOnce(t *testing.T) {
	for _, fault := range []string{"missing", "begin", "finish", "ack"} {
		t.Run(fault, func(t *testing.T) {
			f := newJournalFixture(t)
			log := captureStderr(t, func() {
				switch fault {
				case "missing":
					f.e.AttachJournal(nil)
				case "begin":
					f.j.beginErr = syscall.ENOSPC
				case "finish":
					f.j.finishErr = syscall.ENOSPC
				case "ack":
					f.j.ackErr = syscall.ENOSPC
				}
				for range 2 {
					if err := f.e.FlushBlocked(); err != nil && !errors.Is(err, ErrActionAuditPending) {
						t.Errorf("flush: %v", err)
					}
				}
			})
			if strings.Count(log, "firewall: action journal:") != 1 || f.sends != 2 || f.e.JournalError() == nil {
				t.Fatalf("warning %q, %d sends, fault %v", log, f.sends, f.e.JournalError())
			}
		})
	}
}

func TestJournalRestoreDoesNotMoveState(t *testing.T) {
	f := newJournalFixture(t)
	if err := os.WriteFile(f.j.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("restore refused")
	for _, j := range []Journal{f.j, nil} {
		f.e.AttachJournal(j)
		err, _ := f.e.RestoreRuleset("", func() error { return cause })
		if !errors.Is(err, cause) || f.e.StateSetAside() != "" || !errors.Is(f.e.JournalError(), ErrJournalUnavailable) {
			t.Fatalf("restore error %v, state moved to %q, journal %v", err, f.e.StateSetAside(), f.e.JournalError())
		}
		if data, err := os.ReadFile(f.j.path); err != nil || string(data) != "{" {
			t.Fatalf("restore changed state.json: %q, %v", data, err)
		}
	}
}

func TestRestoreRulesetPropagatesCallbackErrorWithoutJournal(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	err, _ := f.e.RestoreRuleset("", func() error { return ErrActionAuditPending })
	if !errors.Is(err, ErrActionAuditPending) {
		t.Fatalf("restore error = %v", err)
	}
}

func TestJournalNeverRecordsLedgerMutations(t *testing.T) {
	f := newJournalFixture(t)
	f.reply = nil
	f.onFlush = func() { f.live[journalFree] = time.Hour }
	m := f.member("act_one", journalFree)
	got, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(got) != 1 || got[0].Effect != BlockApplied {
		t.Fatalf("apply: %+v, %v", got, err)
	}
	f.onFlush = func() { delete(f.live, journalFree) }
	if lifted, err := f.e.LiftBlockActions([]BlockAction{{Action: m.Action, IP: m.IP}}, "lift"); err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("lift: %v, %v", lifted, err)
	}
	writeRawFirewallState(t, f.e, FirewallState{Blocked: []BlockedEntry{
		{IP: journalFree, ActionID: "act_two"}, {IP: journalAllowed, ActionID: "act_three"},
	}})
	if n, err := f.e.MarkBlockActionsUnverified([]string{"act_two", "act_three"}); err != nil || n != 2 {
		t.Fatalf("mark: %d, %v", n, err)
	}
	if retired, err := f.e.RetireBlockActions([]BlockAction{{Action: "act_two", IP: journalFree}}); err != nil || !slices.Equal(retired, []bool{true}) {
		t.Fatalf("retire: %v, %v", retired, err)
	}
	if n, err := f.e.RemoveBlockActionRows([]string{"act_three"}, "act_three"); err != nil || n != 1 {
		t.Fatalf("remove: %d, %v", n, err)
	}
	if len(f.j.saved().Blocked) != 0 || f.j.calls != 0 || len(f.sink.records) != 0 || len(auditLines(t, f.e)) != 3 {
		t.Fatalf("remaining rows %+v, %d journal calls, logs %+v, %+v", f.j.saved().Blocked, f.j.calls, f.sink.records, auditLines(t, f.e))
	}
}
