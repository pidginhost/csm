//go:build linux

package firewall

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const liftReason = "central lift: delisted"

// liftRow is a verified automatic legacy block.
func liftRow() BlockedEntry {
	at := time.Now().Round(0)
	return BlockedEntry{IP: "203.0.113.90", Reason: "CSM central: listed", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour), Automatic: true}
}

// liftAudit reads every file audit line as action, source and reason.
func liftAudit(t *testing.T, e *Engine) [][3]string {
	t.Helper()
	file, err := os.Open(filepath.Join(e.statePath, "audit.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var out [][3]string
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		var row AuditEntry
		if err := json.Unmarshal(scan.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		out = append(out, [3]string{row.Action, row.Source, row.Reason})
	}
	return out
}

func TestLiftBlockIfUnchangedRemovesRowAndElement(t *testing.T) {
	row := liftRow()
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	*captured = nil
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	if _, ok := blockedStateEntry(readRawFirewallState(t, e), row.IP); ok {
		t.Fatal("a lifted block is still in state")
	}
	if got := delSetElemCount(t, *captured, "blocked_ips"); got != 1 {
		t.Fatalf("kernel deletes = %d, want 1", got)
	}
}

func TestLiftBlockIfUnchangedRefusesChangedRow(t *testing.T) {
	for _, change := range []string{"reason", "expiry", "missing", "unverified"} {
		t.Run(change, func(t *testing.T) {
			row := liftRow()
			current := row
			switch change {
			case "reason":
				current.Reason = "operator block"
			case "expiry":
				current.ExpiresAt = current.ExpiresAt.Add(time.Minute)
			case "missing":
				current.IP = "203.0.113.91"
			case "unverified":
				current.Unverified = true
			}
			conn, captured := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			e.expiryClock = func() time.Time { return row.BlockedAt }
			writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{current}})
			*captured = nil
			expected := row
			if change == "unverified" {
				expected = current
			}
			if err := e.LiftBlockIfUnchanged(expected, liftReason); !errors.Is(err, ErrBlockChanged) {
				t.Fatalf("lift = %v, want ErrBlockChanged", err)
			}
			if got, ok := blockedStateEntry(readRawFirewallState(t, e), current.IP); !ok || !SameBlockedEntry(got, current) {
				t.Fatalf("refused lift changed the row: %+v", got)
			}
			if len(*captured) != 0 {
				t.Fatalf("refused lift sent %d kernel messages", len(*captured))
			}
		})
	}
}

func TestLiftBlockIfUnchangedRunsNoReleaseHook(t *testing.T) {
	row := liftRow()
	conn, _ := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	var released []string
	e.SetOperatorReleaseHook(func(ip string, _ ReleaseKind) { released = append(released, ip) })
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	if len(released) != 0 {
		t.Fatalf("a lift released %v", released)
	}
}

func TestLiftBlockIfUnchangedRefusesAdmissionRow(t *testing.T) {
	row := liftRow()
	row.ActionID = "act_owner"
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	*captured = nil
	if err := e.LiftBlockIfUnchanged(row, liftReason); !errors.Is(err, ErrAdmissionOwnsBlock) {
		t.Fatalf("lift = %v, want ErrAdmissionOwnsBlock", err)
	}
	if got, ok := blockedStateEntry(readRawFirewallState(t, e), row.IP); !ok || !SameBlockedEntry(got, row) || len(*captured) != 0 {
		t.Fatalf("refused lift changed the block: %+v, kernel messages %d", got, len(*captured))
	}
}

func TestLiftBlockIfUnchangedRefusesDuringConfirm(t *testing.T) {
	row := liftRow()
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	e.HoldBlockBatches(true)
	*captured = nil
	if err := e.LiftBlockIfUnchanged(row, liftReason); !errors.Is(err, ErrConfirmPending) {
		t.Fatalf("lift = %v, want ErrConfirmPending", err)
	}
	if _, ok := blockedStateEntry(readRawFirewallState(t, e), row.IP); !ok || len(*captured) != 0 {
		t.Fatalf("a held lift changed the block: kernel messages %d", len(*captured))
	}
	e.HoldBlockBatches(false)
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatalf("lift after the window closed = %v", err)
	}
}

func TestLiftBlockIfUnchangedAuditsLift(t *testing.T) {
	row := liftRow()
	conn, _ := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	got := liftAudit(t, e)
	want := [3]string{"lift", SourceAutoResponse, liftReason}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("audit = %v, want one %v", got, want)
	}
}
