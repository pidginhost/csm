//go:build linux

package firewall

import (
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
)

func TestUndoOneBatchUsesLiveElements(t *testing.T) {
	for _, kind := range []string{"swap", "missing element", "blocked victim", "allowed victim"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			f.e.cfg.DenyTempIPLimit = 1
			if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 2*time.Hour); err != nil {
				t.Fatal(err)
			}
			kernel := f.j.saved()
			want := []string{"delete", "add"}
			restore := true
			switch kind {
			case "missing element":
				kernel.Blocked, want = nil, []string{"add"}
			case "blocked victim":
				kernel.Blocked = append(kernel.Blocked, BlockedEntry{IP: journalBlocked})
				want, restore = []string{"delete"}, false
			case "allowed victim":
				kernel.Allowed = append(kernel.Allowed, AllowedEntry{IP: journalBlocked})
				want, restore = []string{"delete"}, false
			}
			f.kernelHolds(kernel)
			dump := f.e.liveBlockedDump
			reads := make(map[string]int)
			f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
				reads[set.Name]++
				return dump(set)
			}
			f.sent, f.sends = nil, 0
			undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := setChanges(t, f.sent, "blocked_ips"); f.sends != 1 || !slices.Equal(got, want) ||
				hasBlock(f.j.saved(), journalBlocked) != restore || hasBlock(f.j.saved(), journalFree) || (undo.Evicted == journalBlocked) != restore {
				t.Fatalf("got %v in %d sends, evicted %q, want %v", got, f.sends, undo.Evicted, want)
			}
			for name, n := range reads {
				if n != 1 {
					t.Errorf("read %s %d times", name, n)
				}
			}
		})
	}
}

func TestUndoFailsBeforeWritingIfKernelUnavailable(t *testing.T) {
	for _, kind := range []string{"dump failure", "no connection", "no sets"} {
		t.Run(kind, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 0); err != nil {
				t.Fatal(err)
			}
			f.sends = 0
			reads := 0
			errDump := errors.New("dump failed")
			switch kind {
			case "dump failure":
				f.e.liveBlockedDump = func(*nftables.Set) ([]nftables.SetElement, error) {
					reads++
					if reads == 1 {
						return nil, errDump
					}
					return nil, nil
				}
			case "no connection":
				f.e.conn, f.e.liveBlockedDump = nil, nil
			case "no sets":
				f.e.setBlocked, f.e.setAllowed = nil, nil
			}
			_, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
			if err == nil || kind == "dump failure" && (!errors.Is(err, errDump) || reads != 1) {
				t.Errorf("got %v after %d reads", err, reads)
			}
			if f.sends != 0 || !hasBlock(f.j.saved(), journalFree) || len(f.j.order) != 1 {
				t.Fatalf("unavailable kernel: %d sends, %d records", f.sends, len(f.j.order))
			}
		})
	}
}

func TestUndoPreservesAReplacementDuringReadback(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockIPForce(journalFree, "first", SourceCLI, 0); err != nil {
		t.Fatal(err)
	}
	changed := f.j.saved()
	for i := range changed.Blocked {
		if changed.Blocked[i].IP == journalFree {
			changed.Blocked[i].Reason = "replacement"
		}
	}
	dump := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		writeEngineStateFile(t, f.e.statePath, changed)
		return dump(set)
	}
	f.sends = 0
	_, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if !errors.Is(err, ErrActionStale) || !JournalRows(f.j.saved()).same(JournalRows(changed)) || f.sends != 0 || len(f.j.order) != 1 {
		t.Fatalf("overwrote a later decision: %v, %d sends, %d records", err, f.sends, len(f.j.order))
	}
}

func TestUndoMissingFileCannotProveRelease(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockIPForce(journalFree, "first", SourceCLI, 0); err != nil {
		t.Fatal(err)
	}
	first := f.j.last(t).Request.ID
	f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, errors.New("reply lost") }
	if _, err := f.e.UndoJournaled(first); err == nil || f.j.last(t).Phase != JournalUnknown {
		t.Fatalf("undo did not lose its reply: %v", err)
	}
	if err := os.Remove(f.j.path); err != nil {
		t.Fatal(err)
	}
	f.kernelHolds(FirewallState{})
	s, err := f.e.CompareOpenActions()
	if err != nil || s == nil || s.verdicts[f.j.last(t).Request.ID].phase != JournalSuperseded {
		t.Errorf("missing saved state at startup: %+v, %v", s, err)
	}
	err = f.e.SettleOpenActions()
	if err == nil || f.j.last(t).Phase != JournalUnknown || f.j.records[first].UndoneBy != "" {
		t.Fatalf("missing saved state settled an undo: %s, %v", f.j.last(t).Phase, err)
	}
}

func TestUndoChecksLiveDenyLimit(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.UnblockIP(journalBlocked); err != nil {
		t.Fatal(err)
	}
	f.e.cfg.DenyTempIPLimit = 1
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == f.e.setBlocked {
			return []nftables.SetElement{{Key: net.ParseIP(journalFree).To4(), Timeout: time.Hour, Expires: time.Hour}}, nil
		}
		return nil, nil
	}
	f.sends = 0
	_, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if err == nil || !strings.Contains(err.Error(), "temporary deny limit") || f.sends != 0 || hasBlock(f.j.saved(), journalBlocked) {
		t.Fatalf("exceeded the live deny limit: %v, %d sends", err, f.sends)
	}
}

func TestUndoRestoresTheEffectiveBlock(t *testing.T) {
	f := newUndoFixture(t)
	state := f.j.saved()
	longer := state.Blocked[0]
	longer.IP, longer.ExpiresAt = "::ffff:"+journalBlocked, f.at.Add(3*time.Hour)
	state.Blocked = append(state.Blocked, longer)
	writeEngineStateFile(t, f.e.statePath, state)
	if err := f.e.UnblockIP(journalBlocked); err != nil {
		t.Fatal(err)
	}
	f.sent = nil
	undo, err := f.e.UndoJournaled(f.j.last(t).Request.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows := f.j.saved().Blocked
	sent := newSetElemTimeouts(t, f.sent, "blocked_ips")
	if len(rows) != 1 || !rows[0].ExpiresAt.Equal(longer.ExpiresAt) || undo.Request.TTL != 3*time.Hour ||
		len(sent) != 1 || sent[0] == nil || *sent[0] != 3*time.Hour {
		t.Fatalf("saved %+v, reported %s, kernel timeout %v", rows, undo.Request.TTL, sent)
	}
}

func TestUndoKeepsTheSurvivingAllowLive(t *testing.T) {
	for _, present := range []bool{false, true} {
		f := newUndoFixture(t)
		if err := f.e.AllowIP(journalAllowed, "second", SourceWebUI); err != nil {
			t.Fatal(err)
		}
		if !present {
			f.kernelHolds(FirewallState{})
		}
		f.sent, f.sends = nil, 0
		if _, err := f.e.UndoJournaled(f.j.last(t).Request.ID); err != nil {
			t.Fatal(err)
		}
		var want []string
		if !present {
			want = []string{"add"}
		}
		rows := f.j.saved().Allowed
		if got := setChanges(t, f.sent, "allowed_ips"); !slices.Equal(got, want) ||
			len(rows) != 1 || rows[0].Source != SourceCLI || f.sends > 1 {
			t.Fatalf("live %t: got %v, want %v, saved %+v", present, got, want, rows)
		}
	}
}

func TestUndoRefusesMissingRangeSet(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockSubnet(journalRange, "abuse", 0); err != nil {
		t.Fatal(err)
	}
	f.sends, f.e.setBlockedNet = 0, nil
	if _, err := f.e.UndoJournaled(f.j.last(t).Request.ID); err == nil ||
		!hasRange(f.j.saved(), journalRange) || f.sends != 0 || len(f.j.order) != 1 {
		t.Fatalf("removed the range without its set: %v, %d sends", err, f.sends)
	}
}

func TestUndoReadbackRequiresAValidAddress(t *testing.T) {
	f := newUndoFixture(t)
	f.e.setBlocked6, f.e.setAllowed6 = nil, nil
	read := f.e.liveSetsLocked(FirewallState{})
	for _, ip := range []string{"2001:db8::1", "invalid"} {
		free, err := read.freeAddress(ip)
		if free || (err != nil) != (ip == "invalid") {
			t.Errorf("free %s: %t, %v", ip, free, err)
		}
		agree, err := read.agree(JournalRecord{Request: ActionRequest{Operation: "unblock", Target: ip, UndoOf: "original"}}, FirewallState{})
		if agree != (ip != "invalid") || (err != nil) != (ip == "invalid") {
			t.Errorf("agreement for %s: %t, %v", ip, agree, err)
		}
	}
}

func TestUndoLostReplyChecksTheRemainingTime(t *testing.T) {
	f := newUndoFixture(t)
	if err := f.e.BlockIPForce(journalBlocked, "new", SourceCLI, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, errors.New("reply lost") }
	if _, err := f.e.UndoJournaled(f.j.last(t).Request.ID); err == nil {
		t.Fatal("a lost reply counted as success")
	}
	id := f.j.last(t).Request.ID
	var left time.Duration
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == f.e.setBlocked {
			return []nftables.SetElement{{Key: net.ParseIP(journalBlocked).To4(), Timeout: left, Expires: left}}, nil
		}
		return nil, nil
	}
	for _, d := range []time.Duration{0, time.Hour, 2 * time.Hour} {
		left = d
		want := JournalUnknown
		if d == 2*time.Hour {
			want = JournalFailed
		}
		if err := f.e.SettleOpenActions(); err != nil || f.j.records[id].Phase != want {
			t.Fatalf("kernel time left %s: %s, %v, want %s", d, f.j.records[id].Phase, err, want)
		}
	}
}

func TestUndoLostReplyChecksBothAddresses(t *testing.T) {
	const target = "2001:db8::5"
	f := newUndoFixture(t)
	f.e.cfg.DenyTempIPLimit = 1
	if err := f.e.BlockIPForce(target, "new", SourceCLI, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	first := f.j.last(t)
	if first.Evicted != journalBlocked {
		t.Fatalf("evicted %q", first.Evicted)
	}
	victimAllowed := false
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		switch {
		case set == f.e.setBlocked6:
			return []nftables.SetElement{{Key: net.ParseIP(target).To16(), Timeout: 2 * time.Hour, Expires: 2 * time.Hour}}, nil
		case set == f.e.setAllowed && victimAllowed:
			return []nftables.SetElement{{Key: net.ParseIP(journalBlocked).To4()}}, nil
		}
		return nil, nil
	}
	f.sent, f.sends = nil, 0
	f.answer = func([]netlink.Message) ([]netlink.Message, error) { return nil, errors.New("reply lost") }
	if _, err := f.e.UndoJournaled(first.Request.ID); err == nil || f.j.last(t).Phase != JournalUnknown {
		t.Fatalf("lost reply: %v, %s", err, f.j.last(t).Phase)
	}
	v6, v4 := setChanges(t, f.sent, "blocked_ips6"), setChanges(t, f.sent, "blocked_ips")
	if f.sends != 1 || !slices.Equal(v6, []string{"delete"}) || !slices.Equal(v4, []string{"add"}) {
		t.Fatalf("swap: %v, %v in %d sends", v6, v4, f.sends)
	}
	victimAllowed = true
	if err := f.e.SettleOpenActions(); err != nil || f.j.last(t).Phase != JournalUnknown {
		t.Fatalf("ignored the other address's allow: %v, %s", err, f.j.last(t).Phase)
	}
	victimAllowed = false
	if err := f.e.SettleOpenActions(); err != nil || f.j.last(t).Phase != JournalFailed ||
		f.j.records[first.Request.ID].UndoneBy != "" || f.sends != 1 {
		t.Fatalf("settlement: %v, %s, %d sends", err, f.j.last(t).Phase, f.sends)
	}
}
