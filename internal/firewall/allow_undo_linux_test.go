//go:build linux

package firewall

import (
	"errors"
	"testing"
	"time"

	"github.com/google/nftables"
)

// The undo of a whitelist must not lift a newer block or bring back an allow
// that was revoked since; the check and the change share one lock.
func TestRestoreAllowIfUnchanged(t *testing.T) {
	const ip = "192.0.2.9"
	whitelist := AllowedEntry{IP: ip, Reason: "CSM bulk whitelist", Source: SourceWhitelist}
	partner := AllowedEntry{IP: ip, Reason: "partner", Source: SourceCLI}
	lapsed := AllowedEntry{IP: ip, Reason: "visitor", Source: SourceCLI, ExpiresAt: time.Now().Add(-time.Minute)}
	office := AllowedEntry{IP: ip, Reason: "office", Source: SourceWhitelist}
	timed := AllowedEntry{IP: ip, Reason: "visitor", Source: SourceWhitelist, ExpiresAt: time.Now().Add(time.Hour)}
	stale := AllowedEntry{IP: ip, Reason: "old", Source: SourceWhitelist, ExpiresAt: time.Now().Add(-time.Hour)}
	for _, tc := range []struct {
		name     string
		allowed  []AllowedEntry
		blocked  []BlockedEntry
		live     bool
		expected []AllowedEntry
		prior    *AllowedEntry
		wantErr  error
		want     []AllowedEntry
		released bool
	}{
		{name: "restore", allowed: []AllowedEntry{whitelist}, expected: []AllowedEntry{whitelist}, prior: &office, want: []AllowedEntry{office}, released: true},
		{name: "restore timed", allowed: []AllowedEntry{whitelist}, expected: []AllowedEntry{whitelist}, prior: &timed, want: []AllowedEntry{timed}, released: true},
		{name: "lapsed prior", allowed: []AllowedEntry{whitelist}, expected: []AllowedEntry{whitelist}, prior: &stale},
		{name: "remove", allowed: []AllowedEntry{partner, whitelist}, expected: []AllowedEntry{whitelist, partner}, want: []AllowedEntry{partner}},
		{name: "other rule lapsed", allowed: []AllowedEntry{whitelist}, expected: []AllowedEntry{whitelist, lapsed}, prior: &office, want: []AllowedEntry{office}, released: true},
		{name: "revoked", expected: []AllowedEntry{whitelist}, prior: &office, wantErr: ErrAllowChanged},
		{name: "new rule", allowed: []AllowedEntry{whitelist, partner}, expected: []AllowedEntry{whitelist}, wantErr: ErrAllowChanged, want: []AllowedEntry{whitelist, partner}},
		{name: "rewritten", allowed: []AllowedEntry{timed}, expected: []AllowedEntry{whitelist}, prior: &office, wantErr: ErrAllowChanged, want: []AllowedEntry{timed}},
		{name: "blocked", allowed: []AllowedEntry{whitelist}, blocked: []BlockedEntry{{IP: ip, Reason: "attack"}}, expected: []AllowedEntry{whitelist}, prior: &office, wantErr: ErrBlockChanged, want: []AllowedEntry{whitelist}},
		{name: "blocked in the kernel only", allowed: []AllowedEntry{whitelist}, live: true, expected: []AllowedEntry{whitelist}, prior: &office, wantErr: ErrBlockChanged, want: []AllowedEntry{whitelist}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, _ := nftConnReturningErrsThenOK(t)
			e, released := releaseHookEngine(t, conn)
			e.liveBlockLookup = func(*nftables.Set, []byte) (bool, error) { return tc.live || len(tc.blocked) > 0, nil }
			if err := e.saveState(&FirewallState{Allowed: tc.allowed, Blocked: tc.blocked}); err != nil {
				t.Fatal(err)
			}
			err := e.RestoreAllowIfUnchanged("::ffff:"+ip, SourceWhitelist, tc.expected, tc.prior)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("restore = %v, want %v", err, tc.wantErr)
			}
			state := e.loadStateFile()
			if len(state.Blocked) != len(tc.blocked) {
				t.Errorf("blocked = %+v, want %+v", state.Blocked, tc.blocked)
			}
			if len(state.Allowed) != len(tc.want) {
				t.Fatalf("allowed = %+v, want %+v", state.Allowed, tc.want)
			}
			for i, want := range tc.want {
				if got := state.Allowed[i]; got.Reason != want.Reason || got.Source != want.Source || got.ExpiresAt.Sub(want.ExpiresAt).Abs() > time.Second {
					t.Errorf("allowed[%d] = %+v, want %+v", i, got, want)
				}
			}
			if got := len(*released) > 0; got != tc.released {
				t.Errorf("released = %v, want %v", *released, tc.released)
			}
		})
	}
}
