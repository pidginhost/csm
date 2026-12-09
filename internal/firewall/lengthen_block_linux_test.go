//go:build linux

package firewall

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/nftables"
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
	expired := BlockedEntry{IP: "203.0.113.83", ActionID: "act_expired", ExpiresAt: at.Add(-time.Hour)}
	state := FirewallState{Blocked: []BlockedEntry{timed, permanent, owned, expired}}

	t.Run("legacy", func(t *testing.T) {
		conn, captured := nftConnCapturingRules(t)
		e := newBlockedSetWireTestEngine(t, conn)
		e.expiryClock = func() time.Time { return at }
		writeRawFirewallState(t, e, state)

		if outcome, err := e.LengthenBlockWithFindingID(timed.IP, "PERMBLOCK: repeat", "finding-a", lengthenLifetime); outcome != BlockOutcomeLive || err != nil {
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
		if len(timeouts) != 1 || timeouts[0] == nil || *timeouts[0] != lengthenLifetime {
			t.Fatalf("kernel timeouts = %v, want one 30-day timeout", timeouts)
		}

		*captured = nil
		if outcome, err := e.LengthenBlockWithFindingID(timed.IP, "PERMBLOCK: repeat", "finding-b", time.Hour); outcome != BlockOutcomeNoop || err != nil {
			t.Fatalf("shorter lengthen: %s, %v", outcome, err)
		}
		if got, _ := blockedStateEntry(readRawFirewallState(t, e), timed.IP); !got.ExpiresAt.Equal(row.ExpiresAt) || len(*captured) != 0 {
			t.Fatalf("shorter lifetime changed the block: %+v, kernel messages %d", got, len(*captured))
		}

		if outcome, err := e.LengthenBlockWithFindingID(permanent.IP, "PERMBLOCK: repeat", "finding-c", lengthenLifetime); outcome != BlockOutcomeNoop || err != nil {
			t.Fatalf("lengthen permanent: %s, %v", outcome, err)
		}
		if got, _ := blockedStateEntry(readRawFirewallState(t, e), permanent.IP); !got.ExpiresAt.IsZero() || len(*captured) != 0 {
			t.Fatalf("permanent row changed: %+v, kernel messages %d", got, len(*captured))
		}

		if _, err := e.LengthenBlockWithFindingID(owned.IP, "PERMBLOCK: repeat", "finding-d", lengthenLifetime); !errors.Is(err, ErrAdmissionOwnsBlock) {
			t.Fatalf("lengthen admission row = %v, want ErrAdmissionOwnsBlock", err)
		}
		if got, _ := blockedStateEntry(readRawFirewallState(t, e), owned.IP); !SameBlockedEntry(got, owned) || len(*captured) != 0 {
			t.Fatalf("admission row changed: %+v, kernel messages %d", got, len(*captured))
		}
	})

	t.Run("durable", func(t *testing.T) {
		e, s := batchPlanEngine(t, FirewallConfig{}, state)
		at := e.expiryNow()
		if _, err := e.LengthenBlockWithFindingID(timed.IP, "PERMBLOCK: repeat", "finding-a", lengthenLifetime); !errors.Is(err, errBatchPlanStop) {
			t.Fatalf("lengthen = %v, want the captured plan", err)
		}
		if len(s.admitted) != 1 {
			t.Fatalf("admitted %d plans, want 1", len(s.admitted))
		}
		plan := s.admitted[0]
		if got, ok := blockedStateEntry(plan.After, expired.IP); !ok || !SameBlockedEntry(got, expired) {
			t.Errorf("promotion removed unrelated admission row: %+v", plan.After)
		}
		row, _ := blockedStateEntry(plan.After, timed.IP)
		if plan.Request.Operation != "promote" || plan.Request.TTL != lengthenLifetime || !row.ExpiresAt.Equal(at.Add(lengthenLifetime)) || !row.Automatic {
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
		if len(timeouts) != 1 || timeouts[0] == nil || *timeouts[0] != lengthenLifetime {
			t.Fatalf("kernel timeouts = %v, want one 30-day timeout", timeouts)
		}

		for _, ip := range []string{timed.IP, permanent.IP} {
			fresh, plans := batchPlanEngine(t, FirewallConfig{}, FirewallState{Blocked: []BlockedEntry{row, permanent}})
			if outcome, err := fresh.LengthenBlockWithFindingID(ip, "PERMBLOCK: repeat", "finding-b", time.Hour); err != nil || outcome != BlockOutcomeNoop || len(plans.admitted) != 0 {
				t.Fatalf("%s: shorter or permanent lengthen = %v, plans %d; want a no-op", ip, err, len(plans.admitted))
			}
		}
		e, s = batchPlanEngine(t, FirewallConfig{}, state)
		if _, err := e.LengthenBlockWithFindingID(owned.IP, "PERMBLOCK: repeat", "finding-d", lengthenLifetime); !errors.Is(err, ErrAdmissionOwnsBlock) || len(s.admitted) != 0 {
			t.Fatalf("lengthen admission row = %v, plans %d; want ErrAdmissionOwnsBlock", err, len(s.admitted))
		}
	})
}

func TestLengthenBlockUsesRemainingLeaseIPv6(t *testing.T) {
	for _, delay := range []time.Duration{time.Hour, lengthenLifetime} {
		t.Run(delay.String(), func(t *testing.T) {
			conn, captured := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			e.setBlocked6 = &nftables.Set{Table: e.table, Name: "blocked_ips6", KeyType: nftables.TypeIP6Addr, HasTimeout: true}
			at := time.Now().Round(0)
			now := at
			e.expiryClock = func() time.Time { return now }
			row := BlockedEntry{IP: "2001:db8::80", BlockedAt: at, ExpiresAt: at.Add(time.Hour), Automatic: true, LoginSpray: true}
			writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
			write := writeFirewallStateJSON
			t.Cleanup(func() { writeFirewallStateJSON = write })
			writeFirewallStateJSON = func(path string, mode os.FileMode, state any) error {
				now = at.Add(delay)
				return write(path, mode, state)
			}
			_, err := e.LengthenBlockWithFindingID(row.IP, "repeat", "f", lengthenLifetime)
			timeouts := newSetElemTimeouts(t, *captured, "blocked_ips6")
			got, _ := blockedStateEntry(readRawFirewallState(t, e), row.IP)
			if delay == lengthenLifetime {
				if err == nil || !SameBlockedEntry(row, got) || len(timeouts) != 0 {
					t.Fatalf("expired before send: err=%v row=%+v timeouts=%v", err, got, timeouts)
				}
				return
			}
			if err != nil || len(timeouts) != 1 || timeouts[0] == nil || *timeouts[0] != lengthenLifetime-delay ||
				delSetElemCount(t, *captured, "blocked_ips6") != 1 || !got.ExpiresAt.Equal(at.Add(lengthenLifetime)) || !got.LoginSpray {
				t.Fatalf("IPv6 replacement: err=%v row=%+v timeouts=%v", err, got, timeouts)
			}
		})
	}
}

func TestLengthenBlockRequiresLeaseCheckpoint(t *testing.T) {
	row := BlockedEntry{IP: "192.0.2.42", ExpiresAt: time.Now().Add(time.Hour)}
	state := FirewallState{Blocked: []BlockedEntry{row}}
	failure := errors.New("checkpoint unavailable")
	for _, durable := range []bool{false, true} {
		conn, captured := nftConnCapturingRules(t)
		e := newBlockedSetWireTestEngine(t, conn)
		var plans *batchPlanStore
		if durable {
			e, plans = batchPlanEngine(t, FirewallConfig{}, state)
		} else {
			writeRawFirewallState(t, e, state)
		}
		e.bootClock = func() (string, time.Duration, error) { return "", 0, failure }
		_, err := e.LengthenBlockWithFindingID(row.IP, "repeat", "f", lengthenLifetime)
		if !errors.Is(err, failure) || len(*captured) != 0 || (plans != nil && len(plans.admitted) != 0) {
			t.Fatalf("durable=%t: checkpoint failure did not stop lengthening: %v", durable, err)
		}
	}
}

func TestNegativeLengthenMatchesPermanentPromotion(t *testing.T) {
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	row := BlockedEntry{IP: "192.0.2.42", ExpiresAt: time.Now().Add(time.Hour)}
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	if _, err := e.LengthenBlockWithFindingID(row.IP, "operator", "", -time.Second); err != nil {
		t.Fatal(err)
	}
	timeouts := newSetElemTimeouts(t, *captured, "blocked_ips")
	got, found := blockedStateEntry(readRawFirewallState(t, e), row.IP)
	if !found || !got.ExpiresAt.IsZero() || len(timeouts) != 1 || timeouts[0] != nil {
		t.Fatalf("permanent block row=%+v timeouts=%v", got, timeouts)
	}
}

func TestLengthenRefusesProtectedStandingBlock(t *testing.T) {
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	row := BlockedEntry{IP: "192.0.2.42", ExpiresAt: time.Now().Add(time.Hour)}
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	e.cfg.InfraIPs = []string{row.IP}
	_, err := e.LengthenBlockWithFindingID(row.IP, "repeat", "f", lengthenLifetime)
	got, _ := blockedStateEntry(readRawFirewallState(t, e), row.IP)
	if !errors.Is(err, ErrIPProtected) || len(*captured) != 0 || !SameBlockedEntry(got, row) {
		t.Fatalf("protected block: err=%v row=%+v", err, got)
	}
}

func TestLengthenBlockIfUnchangedHonorsCurrentPolicy(t *testing.T) {
	at := time.Now().Round(0)
	row := BlockedEntry{IP: "203.0.113.88", Reason: "central", Automatic: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	for _, mode := range []string{"unchanged", "replaced", "allowed", "dry run", "operator"} {
		t.Run(mode, func(t *testing.T) {
			conn, messages := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			e.expiryClock = func() time.Time { return at }
			expected := row
			current := row
			switch mode {
			case "replaced":
				current.Reason = "operator"
			case "operator":
				current.Automatic = false
				expected = current
			case "allowed":
				e.SetSoftAllowChecker(func(string) bool { return true })
			case "dry run":
				e.SetDryRunEnabledFunc(func() bool { return true })
			}
			writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{current}})
			outcome, err := e.LengthenBlockIfUnchanged(expected, "PERMBLOCK: repeat", "finding", lengthenLifetime)
			got, _ := blockedStateEntry(readRawFirewallState(t, e), row.IP)
			if mode == "unchanged" {
				if err != nil || outcome != BlockOutcomeLive || !got.ExpiresAt.Equal(at.Add(lengthenLifetime)) {
					t.Fatalf("extension = %s, %v, row %+v", outcome, err, got)
				}
				return
			}
			if (mode == "replaced" && !errors.Is(err, ErrBlockChanged)) || (mode != "replaced" && err != nil) || outcome != BlockOutcomeNoop || !SameBlockedEntry(got, current) || len(*messages) != 0 {
				t.Fatalf("guarded extension = %s, %v, row %+v, kernel messages %d", outcome, err, got, len(*messages))
			}
		})
	}
}
