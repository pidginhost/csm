//go:build linux

package firewall

import (
	"errors"
	"testing"
	"time"
)

const lengthenLifetime = 30 * 24 * time.Hour

// Lengthening re-arms a timed block to the new lifetime. It never
// shortens one, never touches a permanent row, and never takes a row
// admission owns.
func TestLengthenBlockReArmsTheTimeout(t *testing.T) {
	at := time.Now().Round(0)
	timed := BlockedEntry{IP: "203.0.113.80", Reason: "temp block", BlockedAt: at, ExpiresAt: at.Add(time.Hour), Automatic: true}
	permanent := BlockedEntry{IP: "203.0.113.81", Reason: "operator deny", BlockedAt: at}
	owned := BlockedEntry{IP: "203.0.113.82", Reason: "owner block", BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: "act_owner"}
	state := FirewallState{Blocked: []BlockedEntry{timed, permanent, owned}}

	t.Run("legacy", func(t *testing.T) {
		conn, captured := nftConnCapturingRules(t)
		e := newBlockedSetWireTestEngine(t, conn)
		e.expiryClock = func() time.Time { return at }
		writeRawFirewallState(t, e, state)

		if err := e.LengthenBlockWithFindingID(timed.IP, "PERMBLOCK: repeat", "finding-a", lengthenLifetime); err != nil {
			t.Fatalf("lengthen: %v", err)
		}
		row, _ := blockedStateEntry(readRawFirewallState(t, e), timed.IP)
		if !row.ExpiresAt.Equal(at.Add(lengthenLifetime)) || !row.Automatic || !row.BlockedAt.Equal(at) {
			t.Fatalf("lengthened row = %+v, want expiry now+30d keeping its stamp", row)
		}
		if got := delSetElemCount(t, *captured, "blocked_ips"); got != 1 {
			t.Fatalf("kernel deletes = %d, want 1 (delete and re-add in one batch)", got)
		}
		timeouts := newSetElemTimeouts(t, *captured, "blocked_ips")
		if len(timeouts) != 1 || timeouts[0] == nil || *timeouts[0] <= 29*24*time.Hour {
			t.Fatalf("kernel timeouts = %v, want one above 29 days", timeouts)
		}

		*captured = nil
		if err := e.LengthenBlockWithFindingID(timed.IP, "PERMBLOCK: repeat", "finding-b", time.Hour); err != nil {
			t.Fatalf("shorter lengthen: %v", err)
		}
		if got, _ := blockedStateEntry(readRawFirewallState(t, e), timed.IP); !got.ExpiresAt.Equal(row.ExpiresAt) || len(*captured) != 0 {
			t.Fatalf("shorter lifetime changed the block: %+v, kernel messages %d", got, len(*captured))
		}

		if err := e.LengthenBlockWithFindingID(permanent.IP, "PERMBLOCK: repeat", "finding-c", lengthenLifetime); err != nil {
			t.Fatalf("lengthen permanent: %v", err)
		}
		if got, _ := blockedStateEntry(readRawFirewallState(t, e), permanent.IP); !got.ExpiresAt.IsZero() || len(*captured) != 0 {
			t.Fatalf("permanent row changed: %+v, kernel messages %d", got, len(*captured))
		}

		if err := e.LengthenBlockWithFindingID(owned.IP, "PERMBLOCK: repeat", "finding-d", lengthenLifetime); !errors.Is(err, ErrAdmissionOwnsBlock) {
			t.Fatalf("lengthen admission row = %v, want ErrAdmissionOwnsBlock", err)
		}
		if got, _ := blockedStateEntry(readRawFirewallState(t, e), owned.IP); !SameBlockedEntry(got, owned) || len(*captured) != 0 {
			t.Fatalf("admission row changed: %+v, kernel messages %d", got, len(*captured))
		}
	})

	t.Run("durable", func(t *testing.T) {
		e, s := batchPlanEngine(t, FirewallConfig{}, state)
		at := e.expiryNow()
		if err := e.LengthenBlockWithFindingID(timed.IP, "PERMBLOCK: repeat", "finding-a", lengthenLifetime); !errors.Is(err, errBatchPlanStop) {
			t.Fatalf("lengthen = %v, want the captured plan", err)
		}
		if len(s.admitted) != 1 {
			t.Fatalf("admitted %d plans, want 1", len(s.admitted))
		}
		plan := s.admitted[0]
		row, _ := blockedStateEntry(plan.After, timed.IP)
		if plan.Request.Operation != "promote" || !row.ExpiresAt.Equal(at.Add(lengthenLifetime)) || !row.Automatic {
			t.Fatalf("plan request %+v row %+v, want a promote to now+30d", plan.Request, row)
		}
		// The committed plan must re-arm the kernel element, not keep the hour.
		conn, captured := capturingLifecycleConn(t, nil)
		e.conn = conn
		e.mu.Lock()
		err := (engineActionKernel{e}).ApplyFirewallAction(plan)
		e.mu.Unlock()
		if err != nil {
			t.Fatalf("apply plan: %v", err)
		}
		if got := delSetElemCount(t, *captured, "blocked_ips"); got != 1 {
			t.Fatalf("kernel deletes = %d, want 1", got)
		}
		timeouts := newSetElemTimeouts(t, *captured, "blocked_ips")
		if len(timeouts) != 1 || timeouts[0] == nil || *timeouts[0] <= 29*24*time.Hour {
			t.Fatalf("kernel timeouts = %v, want one above 29 days", timeouts)
		}

		for _, ip := range []string{timed.IP, permanent.IP} {
			fresh, plans := batchPlanEngine(t, FirewallConfig{}, FirewallState{Blocked: []BlockedEntry{row, permanent}})
			if err := fresh.LengthenBlockWithFindingID(ip, "PERMBLOCK: repeat", "finding-b", time.Hour); err != nil || len(plans.admitted) != 0 {
				t.Fatalf("%s: shorter or permanent lengthen = %v, plans %d; want a no-op", ip, err, len(plans.admitted))
			}
		}
		e, s = batchPlanEngine(t, FirewallConfig{}, state)
		if err := e.LengthenBlockWithFindingID(owned.IP, "PERMBLOCK: repeat", "finding-d", lengthenLifetime); !errors.Is(err, ErrAdmissionOwnsBlock) || len(s.admitted) != 0 {
			t.Fatalf("lengthen admission row = %v, plans %d; want ErrAdmissionOwnsBlock", err, len(s.admitted))
		}
	})
}
