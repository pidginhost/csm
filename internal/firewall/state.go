package firewall

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/netutil"
)

// ErrPermanentBlock requires an explicit unblock before a timed Web UI block.
var ErrPermanentBlock = errors.New("IP is permanently blocked; unblock it explicitly before applying a timed block")

// ErrLongerBlock requires an explicit unblock before shortening a timed block.
var ErrLongerBlock = errors.New("IP has a longer block; unblock it explicitly before shortening its lifetime")

// ErrConfirmPending refuses admission's block batches while an
// apply-confirmed window can roll the firewall back (design C9).
var ErrConfirmPending = errors.New("a firewall change awaits confirmation")

// ErrBlockRules refuses admission's block batches while the rules that drop
// blocked addresses are missing, or changed during a batch.
var ErrBlockRules = errors.New("the firewall rules that drop blocked addresses are missing or changed")

// ErrClockHeld refuses admission's block batches while HoldClock is in effect:
// the row of an action must keep the ledger's expiry, and a release moves the
// expiries set on the held clock.
var ErrClockHeld = errors.New("the firewall clock waits for a trusted system clock")

// ErrAdmissionOwnsBlock refuses an automatic rewrite of a block an
// admission action wrote: its owner retires it (design C8).
var ErrAdmissionOwnsBlock = errors.New("an admission action owns the block")

// ErrBlockChanged prevents undo from replacing a later firewall decision.
var ErrBlockChanged = errors.New("block changed since the action; undo is no longer available")

// ErrAllowChanged is ErrBlockChanged for the allow rules of an address.
var ErrAllowChanged = errors.New("allow rule changed since the action; undo is no longer available")

// ErrStateNotKeptAside requires a new startup after unreadable state could
// not be preserved. Retrying with a fresh engine can miss an unsynced rename.
var ErrStateNotKeptAside = errors.New("firewall state unreadable and not kept aside")

// HeldStamp marks a row written while the engine's clock was held: when it was
// written, and the deadline the caller asked for, both on that clock. The
// system time of the write is known only once the hold ends.
type HeldStamp struct {
	At    time.Time `json:"at"`
	Until time.Time `json:"until,omitzero"` // zero when the row's own deadline stands
}

// SameBlockedEntry compares snapshots without relying on time.Time locations.
func SameBlockedEntry(a, b BlockedEntry) bool {
	return a.IP == b.IP && a.Reason == b.Reason && a.Source == b.Source &&
		a.BlockedAt.Equal(b.BlockedAt) && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.ActionID == b.ActionID && a.Unverified == b.Unverified && a.Automatic == b.Automatic &&
		a.LoginSpray == b.LoginSpray && a.Held.At.Equal(b.Held.At) && a.Held.Until.Equal(b.Held.Until)
}

// AllowsUnchanged reports whether the unexpired allow rules of ip are exactly
// the unexpired ones in expected, in any order.
func (s *FirewallState) AllowsUnchanged(ip string, expected []AllowedEntry, now time.Time) bool {
	addr := net.ParseIP(ip)
	type rule struct {
		reason, source string
		port           int
		expires        int64
	}
	rules := make(map[rule]int)
	count := func(entries []AllowedEntry, by int) {
		for _, e := range entries {
			if !addr.Equal(net.ParseIP(e.IP)) || (!e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt)) {
				continue
			}
			rules[rule{e.Reason, e.Source, e.Port, e.ExpiresAt.UnixNano()}] += by
		}
	}
	count(s.Allowed, 1)
	count(expected, -1)
	for _, n := range rules {
		if n != 0 {
			return false
		}
	}
	return true
}

// LoadState reads the authoritative firewall state file directly without requiring
// a running engine. A missing state file is a valid fresh-host state and returns
// an empty FirewallState. Only enforced blocks are returned: an unverified row is
// held for recovery and never restored to the kernel.
func LoadState(statePath string) (*FirewallState, error) {
	stateFile := filepath.Join(statePath, "firewall", "state.json")
	// #nosec G304 -- filepath.Join under operator-configured statePath.
	data, err := os.ReadFile(stateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return &FirewallState{}, nil
		}
		return nil, err
	}

	var state FirewallState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}

	// The engine keeps an unverified row over its address aliases, even
	// after expiry. Filtering it alone would expose a duplicate it never seeds.
	held := make(map[string]bool)
	for _, entry := range state.Blocked {
		if !entry.Unverified {
			continue
		}
		if ip := net.ParseIP(entry.IP); ip != nil {
			held[ip.String()] = true
		}
	}

	// Clean expired entries. A row written on the held clock is not dated in
	// system time and stands until the release moves it.
	now := time.Now()
	var active []BlockedEntry
	for _, entry := range state.Blocked {
		if len(held) > 0 {
			if ip := net.ParseIP(entry.IP); ip != nil && held[ip.String()] {
				continue
			}
		}
		if !entry.Unverified && (entry.ExpiresAt.IsZero() || !entry.Held.At.IsZero() || now.Before(entry.ExpiresAt)) {
			active = append(active, entry)
		}
	}
	state.Blocked = active

	var activeNets []SubnetEntry
	for _, entry := range state.BlockedNet {
		if entry.enforced(now, now) || !entry.Unverified && !entry.Held.At.IsZero() {
			activeNets = append(activeNets, entry)
		}
	}
	state.BlockedNet = activeNets

	var activeAllowed []AllowedEntry
	for _, entry := range state.Allowed {
		if entry.ExpiresAt.IsZero() || now.Before(entry.ExpiresAt) {
			activeAllowed = append(activeAllowed, entry)
		}
	}
	state.Allowed = activeAllowed

	return &state, nil
}

// ConfirmedAutomatic reports whether the legacy automatic writer or a
// confirmed admission action owns this range. Older source labels alone
// cannot establish ownership.
func (s SubnetEntry) ConfirmedAutomatic() bool {
	return !s.Unverified && (s.Automatic || s.ActionID != "")
}

// Admission expiries follow the lease clock across backward wall steps.
// Legacy subnet expiries retain their wall-clock semantics.
func (s SubnetEntry) expired(wall, lease time.Time) bool {
	if s.ActionID != "" {
		wall = lease
	}
	return !s.ExpiresAt.IsZero() && !s.ExpiresAt.After(wall)
}

func (s SubnetEntry) enforced(wall, lease time.Time) bool {
	return !s.Unverified && !s.expired(wall, lease)
}

// AllowsAddress includes port-specific allows because reports name only an
// address. The live snapshot can still contain expired temporary entries.
func (s *FirewallState) AllowsAddress(addr net.IP, now time.Time) bool {
	matches := func(raw string) bool {
		if !strings.Contains(raw, "/") {
			return addr.Equal(net.ParseIP(strings.TrimSpace(raw)))
		}
		n := netutil.ParseCIDROrIP(raw)
		return n != nil && n.Contains(addr)
	}
	for _, entry := range s.Allowed {
		if (entry.ExpiresAt.IsZero() || now.Before(entry.ExpiresAt)) && matches(entry.IP) {
			return true
		}
	}
	for _, entry := range s.PortAllowed {
		if matches(entry.IP) {
			return true
		}
	}
	return false
}
