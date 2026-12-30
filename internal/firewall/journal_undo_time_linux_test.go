//go:build linux

package firewall

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
)

func TestUndoAfterClockRelease(t *testing.T) {
	for _, kind := range []string{"address", "range"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			start := f.at
			held := start.Add(-2 * time.Hour)
			f.e.HoldClock(held)
			f.e.SetLeaseFloor(held.Add(10 * time.Minute))
			var err error
			if kind == "address" {
				err = errors.Join(f.e.BlockIPForce(journalFree, "held", SourceCLI, time.Hour), f.e.UnblockIP(journalFree))
			} else {
				err = errors.Join(f.e.BlockSubnet(journalRange, "held", time.Hour), f.e.UnblockSubnet(journalRange))
			}
			if err != nil {
				t.Fatal(err)
			}
			f.at = start.Add(5 * time.Minute)
			if err = f.e.ReleaseClock(); err != nil {
				t.Fatal(err)
			}
			f.sent = nil
			undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err != nil {
				t.Fatal(err)
			}
			ips, nets := rowsByTarget(t, f.e)
			ip, subnet := ips[journalFree], nets[journalRange]
			at, until, mark := ip.BlockedAt, ip.ExpiresAt, ip.Held
			if kind == "range" {
				at, until, mark = subnet.BlockedAt, subnet.ExpiresAt, subnet.Held
			} else if sent := newSetElemTimeouts(t, f.sent, "blocked_ips"); len(sent) != 1 || sent[0] == nil || *sent[0] != 55*time.Minute {
				t.Fatalf("wrong kernel timeout: %v", sent)
			}
			if !at.Equal(start) || !until.Equal(start.Add(time.Hour)) || mark != (HeldStamp{}) || undo.Request.TTL != 55*time.Minute {
				t.Fatalf("restored %v to %v, mark %+v, TTL %v", at, until, mark, undo.Request.TTL)
			}
			if _, err := f.e.UndoJournaled(f.j.order[0]); err != nil {
				t.Fatalf("failed to recognize the original block on the released clock: %v", err)
			}
		})
	}
}

func TestUndoReportsTheTimeoutSent(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.UnblockIP(journalBlocked); err != nil {
		t.Fatal(err)
	}
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
		f.at = f.at.Add(time.Minute)
		return write(path, mode, state)
	}
	f.sent = nil
	undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if err != nil {
		t.Fatal(err)
	}
	sent := newSetElemTimeouts(t, f.sent, "blocked_ips")
	if len(sent) != 1 || sent[0] == nil || *sent[0] != 59*time.Minute || undo.Request.TTL != time.Hour ||
		undo.AppliedTTL == nil || *undo.AppliedTTL != *sent[0] {
		t.Fatalf("sent %v, requested %s, applied %v", sent, undo.Request.TTL, undo.AppliedTTL)
	}
	_, audit := f.j.last(t).audit()
	if len(audit) != 1 || audit[0].Duration != "59m0s" {
		t.Fatalf("audit: %+v", audit)
	}
}

// The intent write can outlast the change being undone or the range it
// would restore. In either case no batch should leave the engine.
func TestUndoExpiryDuringSave(t *testing.T) {
	for _, kind := range []string{"restored range", "replacement block", "allow over block"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			var err error
			switch kind {
			case "restored range":
				err = errors.Join(f.e.BlockSubnet(journalRange, "visit", time.Minute), f.e.UnblockSubnet(journalRange))
			case "replacement block":
				err = f.e.BlockIPForce(journalBlocked, "short", SourceCLI, time.Minute)
			case "allow over block":
				f.at = time.Now().Round(0)
				s := f.j.saved()
				s.Blocked[0].ExpiresAt = f.at.Add(time.Hour)
				writeEngineStateFile(t, f.e.statePath, s)
				err = f.e.TempAllowIP(journalBlocked, "visit", SourceCLI, time.Minute)
			}
			if err != nil {
				t.Fatal(err)
			}
			id, before := f.j.last(t).Request.ID, f.j.saved()
			write := writeFirewallStateJSON
			t.Cleanup(func() { writeFirewallStateJSON = write })
			writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
				f.at = f.at.Add(2 * time.Minute)
				return write(path, mode, state)
			}
			f.sends = 0
			_, err = f.e.UndoJournaled(id)
			if err == nil || !strings.Contains(err.Error(), "expired") || f.sends != 0 ||
				f.j.last(t).Phase != JournalFailed || f.j.records[id].UndoneBy != "" || !JournalRows(f.j.saved()).same(JournalRows(before)) {
				t.Fatalf("expiry during undo: %v, %d sends, %s", err, f.sends, f.j.last(t).Phase)
			}
		})
	}
}

// Eviction is a side effect of the new block. It must not be redone on
// its own, and an expired returned block no longer needs to make room.
func TestRedoEvictionAfterOneBlockEnds(t *testing.T) {
	for _, ttl := range []time.Duration{time.Minute, 2 * time.Hour} {
		t.Run(ttl.String(), func(t *testing.T) {
			f := newUndoFixture(t)
			f.e.cfg.DenyTempIPLimit = 1
			if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, ttl); err != nil {
				t.Fatal(err)
			}
			undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err != nil || !hasBlock(f.j.saved(), journalBlocked) {
				t.Fatalf("first undo: %v", err)
			}
			f.at = f.at.Add(time.Hour / 2)
			if ttl > time.Hour {
				f.at = f.at.Add(time.Hour)
				f.kernelHolds(FirewallState{})
			}
			f.sends = 0
			redo, err := f.e.UndoJournaled(undo.Request.ID)
			if ttl < time.Hour {
				if err == nil || !strings.Contains(err.Error(), "nothing left") || f.sends != 0 ||
					!hasBlock(f.j.saved(), journalBlocked) || f.j.records[undo.Request.ID].UndoneBy != "" {
					t.Fatalf("released the other address without restoring the expired block: %v, %d sends", err, f.sends)
				}
			} else if err != nil || redo.Evicted != "" || !hasBlock(f.j.saved(), journalFree) || len(redo.ReleasedAddresses()) != 0 {
				t.Fatalf("redo after victim expired: %v, evicted %q, released %v", err, redo.Evicted, redo.ReleasedAddresses())
			}
		})
	}
}

func TestUndoUsesEachRowsClock(t *testing.T) {
	for _, kind := range []string{"address", "allow", "range", "admission range"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			clock := leaseSteps{wall: f.at, elapsed: f.at}
			f.e.leaseClock, f.e.expiryClock = clock.read, func() time.Time { return clock.wall }
			before := f.j.saved()
			until := f.at.Add(time.Hour)
			before.Allowed[0].ExpiresAt = until
			before.BlockedNet[0].ExpiresAt = until
			if kind == "admission range" {
				before.BlockedNet[0].ActionID = "automatic"
			}
			writeEngineStateFile(t, f.e.statePath, before)
			leaseNow(f.e)
			var err error
			switch kind {
			case "address":
				err = f.e.UnblockIP(journalBlocked)
			case "allow":
				err = f.e.RemoveAllowIP(journalAllowed)
			default:
				err = f.e.UnblockSubnet(before.BlockedNet[0].CIDR)
			}
			if err != nil {
				t.Fatal(err)
			}
			clock.advance(15 * time.Minute)
			clock.step(-2 * time.Hour)
			undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err != nil {
				t.Fatal(err)
			}
			var left time.Duration
			s := f.j.saved()
			switch kind {
			case "address":
				left = s.Blocked[0].ExpiresAt.Sub(clock.elapsed)
			case "allow":
				left = s.Allowed[0].ExpiresAt.Sub(clock.wall)
			default:
				if s.BlockedNet[0].ActionID != "" {
					t.Fatal("operator restore claimed a ledger action")
				}
				left = s.BlockedNet[0].ExpiresAt.Sub(clock.wall)
			}
			want := 45 * time.Minute
			if kind == "allow" || kind == "range" {
				want += 2 * time.Hour
			}
			if left != want || undo.Request.TTL != want {
				t.Fatalf("restored for %s, reported %s, want %s", left, undo.Request.TTL, want)
			}
		})
	}
}

// A successful send can outlive the journal write. Recovery must read
// the same deadlines the live undo used, without repeating the batch.
func TestUndoSettlementUsesTheRightClock(t *testing.T) {
	for _, kind := range []string{"released block", "released range", "expired allow"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			f.e.HoldClock(f.at.Add(-2 * time.Hour))
			var err error
			switch kind {
			case "released block":
				err = errors.Join(f.e.BlockIPForce(journalFree, "held", SourceCLI, time.Hour), f.e.UnblockIP(journalFree))
			case "released range":
				err = errors.Join(f.e.BlockSubnet(journalRange, "held", time.Hour), f.e.UnblockSubnet(journalRange))
			case "expired allow":
				s := f.j.saved()
				s.Allowed[0].ExpiresAt = f.at.Add(time.Minute)
				writeEngineStateFile(t, f.e.statePath, s)
				err = f.e.RemoveAllowIP(journalAllowed)
			}
			if err != nil {
				t.Fatal(err)
			}
			original := f.j.last(t).Request.ID
			f.j.finishErr = errors.New("busy")
			undo, err := f.e.UndoJournaled(original)
			if !errors.Is(err, ErrActionAuditPending) || undo.Phase != JournalApplied || !undo.AuditPending {
				t.Fatalf("live change: %s, pending %t, %v", undo.Phase, undo.AuditPending, err)
			}
			f.j.finishErr = nil
			want := JournalApplied
			if kind == "expired allow" {
				f.at = f.at.Add(2 * time.Minute)
				s := f.j.saved()
				s.Allowed = nil
				writeEngineStateFile(t, f.e.statePath, s)
				// Expiry alone also explains the empty address.
				want = JournalSuperseded
			} else if err = f.e.ReleaseClock(); err != nil {
				t.Fatal(err)
			}
			if kind == "released block" {
				f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
					if set == f.e.setBlocked {
						return []nftables.SetElement{{Key: net.ParseIP(journalFree).To4(), Timeout: time.Hour, Expires: time.Hour}}, nil
					}
					return nil, nil
				}
			}
			f.sends = 0
			s, err := f.e.CompareOpenActions()
			if err != nil || s == nil || s.verdicts[undo.Request.ID].phase != want {
				t.Errorf("startup settlement: %+v, %v, want %s", s, err, want)
			}
			if err := f.e.SettleOpenActions(); err != nil || f.j.last(t).Phase != want || f.sends != 0 {
				t.Fatalf("live settlement: %s, %v, %d sends, want %s", f.j.last(t).Phase, err, f.sends, want)
			}
			if (f.j.records[original].UndoneBy == undo.Request.ID) != (want == JournalApplied) {
				t.Fatalf("wrong undo link after settlement: %s", f.j.records[original].UndoneBy)
			}
		})
	}
}

// On startup the comparison runs before SettleHeldRows moves a block
// written by a daemon that never released its clock.
func TestUndoSettlementBeforeHeldRowsMove(t *testing.T) {
	f := newUndoFixture(t)
	f.e.HoldClock(f.at.Add(-2 * time.Hour))
	if err := errors.Join(f.e.BlockIPForce(journalFree, "held", SourceCLI, time.Hour), f.e.UnblockIP(journalFree)); err != nil {
		t.Fatal(err)
	}
	f.j.finishErr = errors.New("busy")
	undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if !errors.Is(err, ErrActionAuditPending) {
		t.Fatal(err)
	}
	f.j.finishErr = nil
	restarted := &Engine{statePath: f.e.statePath, expiryClock: f.e.expiryClock}
	restarted.AttachJournal(f.j)
	s, err := restarted.CompareOpenActions()
	if err != nil || s == nil || s.verdicts[undo.Request.ID].phase != JournalApplied {
		t.Fatalf("lost the saved outcome on restart: %+v, %v", s, err)
	}
}

func TestUndoDoesNotReviveEndedChanges(t *testing.T) {
	for _, kind := range []string{"shorter block", "temporary allow", "expired before send", "other allow still live", "allow expired during hold"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			before := f.j.saved()
			before.Allowed[0].ExpiresAt = f.at.Add(time.Minute)
			if kind == "other allow still live" {
				before.Allowed = append(before.Allowed, AllowedEntry{IP: journalAllowed, Source: SourceWebUI})
			}
			writeEngineStateFile(t, f.e.statePath, before)
			var err error
			switch kind {
			case "shorter block":
				err = f.e.BlockIPForce(journalBlocked, "short", SourceCLI, time.Minute)
			case "temporary allow":
				f.at = time.Now().Round(0)
				before.Blocked[0].ExpiresAt = f.at.Add(time.Hour)
				writeEngineStateFile(t, f.e.statePath, before)
				err = f.e.TempAllowIP(journalBlocked, "visit", SourceCLI, time.Minute)
			case "other allow still live":
				err = f.e.RemoveAllowIPBySource(journalAllowed, SourceCLI)
			default:
				err = f.e.RemoveAllowIP(journalAllowed)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind == "expired before send" || kind == "other allow still live" {
				write := writeFirewallStateJSON
				t.Cleanup(func() { writeFirewallStateJSON = write })
				writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
					f.at = f.at.Add(2 * time.Minute)
					return write(path, mode, state)
				}
			} else {
				if kind == "allow expired during hold" {
					f.e.HoldClock(f.at.Add(-time.Hour))
				}
				f.at = f.at.Add(2 * time.Minute)
			}
			f.sends = 0
			id, saved := f.j.last(t).Request.ID, f.j.saved()
			_, err = f.e.UndoJournaled(id)
			if err == nil || !strings.Contains(err.Error(), "expired") && !strings.Contains(err.Error(), "nothing left") {
				t.Fatalf("expected expiry refusal, got %v", err)
			}
			if f.sends != 0 || !JournalRows(f.j.saved()).same(JournalRows(saved)) || f.j.records[id].UndoneBy != "" {
				t.Fatalf("an ended change was undone: %d sends, %+v", f.sends, f.j.saved())
			}
		})
	}
}
