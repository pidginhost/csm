//go:build linux

package firewall

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/nftables"
)

func TestAllowUndoPreservesAbsoluteExpiry(t *testing.T) {
	for _, delay := range []time.Duration{time.Minute, 3 * time.Minute} {
		t.Run(delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const ip = "192.0.2.9"
				conn, _ := nftConnReturningErrsThenOK(t)
				e, released := releaseHookEngine(t, conn)
				expected := []AllowedEntry{{IP: ip, Reason: "bulk whitelist", Source: SourceWhitelist}}
				if err := e.saveState(&FirewallState{Allowed: expected}); err != nil {
					t.Fatal(err)
				}
				prev := AllowedEntry{IP: ip, Reason: "temporary", Source: SourceWhitelist, ExpiresAt: time.Now().Add(2 * time.Minute)}
				e.liveBlockLookup = func(*nftables.Set, []byte) (bool, error) { time.Sleep(delay); return false, nil }
				if err := e.RestoreAllowIfUnchanged(ip, SourceWhitelist, expected, &prev); err != nil {
					t.Fatal(err)
				}
				got := readRawFirewallState(t, e).Allowed
				if delay > 2*time.Minute {
					if len(got) != 0 || len(*released) != 0 {
						t.Errorf("lapsed allow restored: rows %v, releases %v", got, *released)
					}
				} else if len(got) != 1 || !got[0].ExpiresAt.Equal(prev.ExpiresAt) || len(*released) != 1 {
					t.Errorf("restored %v, want expiry %v and one release", got, prev.ExpiresAt)
				}
			})
		})
	}
}
