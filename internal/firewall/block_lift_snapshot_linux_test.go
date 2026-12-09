//go:build linux

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestLiftChecksPersistedOwnership(t *testing.T) {
	row := liftRow()
	owned := row
	owned.ActionID = "act_owner"
	alias := row
	alias.IP = "::ffff:" + row.IP
	alias.Reason = "separate block"
	for _, tc := range []struct {
		name     string
		expected BlockedEntry
		rows     []BlockedEntry
		want     error
	}{
		{"new admission owner", row, []BlockedEntry{owned}, ErrAdmissionOwnsBlock},
		{"former admission owner", owned, []BlockedEntry{row}, ErrBlockChanged},
		{"missing admission row", owned, nil, ErrBlockChanged},
		{"ambiguous address", row, []BlockedEntry{row, alias}, ErrBlockChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, captured := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			writeRawFirewallState(t, e, FirewallState{Blocked: tc.rows})
			if err := e.LiftBlockIfUnchanged(tc.expected, liftReason); !errors.Is(err, tc.want) {
				t.Fatalf("lift = %v, want %v", err, tc.want)
			}
			if len(*captured) != 0 || !reflect.DeepEqual(readRawFirewallState(t, e).Blocked, tc.rows) {
				t.Fatal("refused lift changed the firewall")
			}
		})
	}
}

func TestLiftPreservesUnrelatedState(t *testing.T) {
	row := liftRow()
	other := BlockedEntry{IP: "192.0.2.1", Reason: "other block"}
	alias := other
	alias.IP = "::ffff:" + other.IP
	expired := SubnetEntry{CIDR: "198.51.100.0/24", ExpiresAt: row.BlockedAt.Add(-time.Hour)}
	want := FirewallState{Blocked: []BlockedEntry{other, alias}, BlockedNet: []SubnetEntry{expired}}
	before := copyFirewallState(want)
	before.Blocked = append(before.Blocked, row)
	for _, tc := range []struct {
		name     string
		flushErr syscall.Errno
		want     FirewallState
		success  bool
	}{
		{"removed", 0, want, true},
		{"already absent", syscall.ENOENT, want, true},
		{"kernel refused", syscall.EPERM, before, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, _ := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			if tc.flushErr != 0 {
				e.conn = nftConnReturningErr(t, tc.flushErr)
			}
			writeRawFirewallState(t, e, before)
			err := e.LiftBlockIfUnchanged(row, liftReason)
			if (err == nil) != tc.success || (!tc.success && !errors.Is(err, tc.flushErr)) {
				t.Fatalf("lift = %v", err)
			}
			if got := readRawFirewallState(t, e); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("remaining state = %+v, want %+v", got, tc.want)
			}
			audit := liftAudit(t, e)
			if (!tc.success && len(audit) != 0) || (tc.success && (len(audit) != 1 || audit[0][0] != "lift")) {
				t.Fatalf("audit = %+v", audit)
			}
		})
	}
}

func TestLiftRejectsUnreadableStateWithWarmCache(t *testing.T) {
	row := liftRow()
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	if !e.IsBlocked(row.IP) {
		t.Fatal("expected a cached block")
	}
	path := filepath.Join(e.statePath, "state.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.LiftBlockIfUnchanged(row, liftReason); err == nil || len(*captured) != 0 {
		t.Fatalf("lift with unreadable state = %v, kernel messages %d", err, len(*captured))
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
		t.Fatalf("unreadable state overwritten: %q, %v", data, err)
	}
}

func TestLiftPinsComparedRevision(t *testing.T) {
	row := liftRow()
	replacement := row
	replacement.Reason = "operator replacement"
	current := FirewallState{Blocked: []BlockedEntry{replacement}}
	e, base := batchPlanEngine(t, FirewallConfig{}, current)
	s := &batchChangingStateStore{batchPlanStore: base, revision: 7}
	s.state = FirewallState{Blocked: []BlockedEntry{row}}
	s.onRead = func(reads int) {
		if reads == 1 {
			s.state = current
			s.revision++
		}
	}
	e.lifecycle.Store = s
	if err := e.LiftBlockIfUnchanged(row, liftReason); !errors.Is(err, ErrStateConflict) || len(s.admitted) != 0 {
		t.Fatalf("stale lift = %v, admissions %d", err, len(s.admitted))
	}
}

func TestLiftRequiresBlockedSetEvidence(t *testing.T) {
	plan := FirewallAction{Request: ActionRequest{Operation: "lift", Target: "203.0.113.90"}}
	if err := (engineActionKernel{}).ValidateEvidence(plan); err == nil {
		t.Fatal("lift accepted without blocked set evidence")
	}
}

func TestLiftJournalsComparedRow(t *testing.T) {
	row := liftRow()
	e, s := batchPlanEngine(t, FirewallConfig{}, FirewallState{Blocked: []BlockedEntry{row}})
	if err := e.LiftBlockIfUnchanged(row, liftReason); !errors.Is(err, errBatchPlanStop) || len(s.admitted) != 1 {
		t.Fatalf("lift = %v, admissions %d", err, len(s.admitted))
	}
	plan := s.admitted[0]
	req := plan.Request
	if req.Operation != "lift" || !req.Automatic || req.Target != row.IP || req.Source != SourceAutoResponse || req.Reason != liftReason {
		t.Fatalf("lift request = %+v", req)
	}
	if len(plan.Before.Blocked) != 1 || !SameBlockedEntry(plan.Before.Blocked[0], row) || len(plan.After.Blocked) != 0 {
		t.Fatalf("lift from %+v to %+v", plan.Before, plan.After)
	}
	if err := (engineActionKernel{}).ValidateEvidence(plan); err != nil {
		t.Fatal(err)
	}
}

func TestLiftBeforeRulesetInstall(t *testing.T) {
	row := liftRow()
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.setBlocked = nil
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	if err := e.LiftBlockIfUnchanged(row, liftReason); err == nil {
		t.Fatal("lift succeeded before ruleset install")
	}
	if got := readRawFirewallState(t, e).Blocked; len(got) != 1 || !SameBlockedEntry(got[0], row) || len(*captured) != 0 {
		t.Fatal("failed lift changed the block")
	}
}
