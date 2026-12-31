//go:build linux

package firewall

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestUndoPreservesLoginSprayEviction(t *testing.T) {
	conn, _ := nftConnReturningErrsThenOK(t)
	e := newBlockedSetWireTestEngine(t, conn)
	at := e.expiryClock()
	spray := sprayRow("192.0.2.120", at, 24*time.Hour)
	other := automaticRow("198.51.100.120", "other block", at, time.Hour)
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{spray, other}})
	before, after, err := e.BlockIPForUndo(spray.IP, "operator block", 0)
	if err != nil {
		t.Fatal(err)
	}
	if after.LoginSpray {
		t.Fatal("operator replacement inherited the spray tag")
	}
	if err := e.RestoreBlockIfUnchanged(spray.IP, after, before); err != nil {
		t.Fatal(err)
	}
	state := readRawFirewallState(t, e)
	restored, ok := blockedStateEntry(state, spray.IP)
	if !ok || !restored.LoginSpray || !restored.Automatic || !restored.ExpiresAt.Equal(spray.ExpiresAt) {
		t.Fatalf("undo lost the spray identity or renewed its lifetime: %+v", restored)
	}
	e.mu.Lock()
	victim, found := e.evictionVictimLocked(state, "", true)
	e.mu.Unlock()
	if !found || victim != spray.IP {
		t.Fatalf("undo changed the preferred victim: %q, %t", victim, found)
	}
}

func TestOldRowHasNoLoginSprayTag(t *testing.T) {
	var old BlockedEntry
	if err := json.Unmarshal([]byte(`{"ip":"192.0.2.122"}`), &old); err != nil || old.LoginSpray {
		t.Fatalf("old row gained a spray tag: %+v, %v", old, err)
	}
}

func TestBlockedEntriesPreserveLoginSpray(t *testing.T) {
	at := time.Now().UTC()
	row := sprayRow("192.0.2.123", at, time.Hour)
	expired := sprayRow("192.0.2.125", at, -time.Hour)
	unproven := sprayRow("192.0.2.126", at, time.Hour)
	unproven.Unverified = true
	state := FirewallState{Blocked: []BlockedEntry{row, expired, unproven}}
	e := &Engine{statePath: t.TempDir(), cfg: &FirewallConfig{}}
	writeRawFirewallState(t, e, state)
	lister, ok := any(e).(interface {
		BlockedEntries() ([]BlockedEntry, error)
	})
	if !ok {
		t.Fatal("engine cannot supply authoritative block tags")
	}
	rows, err := lister.BlockedEntries()
	if err != nil || len(rows) != 1 || !SameBlockedEntry(rows[0], row) {
		t.Fatalf("rows=%+v, err=%v", rows, err)
	}
	rows[0].LoginSpray = false
	again, err := lister.BlockedEntries()
	if err != nil || len(again) != 1 || !again[0].LoginSpray {
		t.Fatal("caller modified the engine's spray tag")
	}
}

func TestBlockedEntriesRejectStaleCacheOnReadError(t *testing.T) {
	cause := errors.New("saved state unavailable")
	e := &Engine{
		state:         stateStoreWith{read: func() error { return cause }},
		stateCacheKey: stateCacheKey{revision: 1, savedRows: 1},
		stateCache:    &FirewallState{Blocked: []BlockedEntry{sprayRow("192.0.2.127", time.Now(), time.Hour)}},
	}
	if rows, err := e.BlockedEntries(); len(rows) != 0 || !errors.Is(err, cause) {
		t.Fatalf("unreadable provenance returned cached tags: %+v, %v", rows, err)
	}
}
