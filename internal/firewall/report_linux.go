//go:build linux

package firewall

import (
	"net"
	"os"
	"path/filepath"
)

// ReportProtected applies the block protections without letting a lookup
// replace unreadable state or answer from a stale allow list.
func (e *Engine) ReportProtected(addr net.IP) bool {
	ip := addr.String()
	// The external checker may call back into the engine.
	if e.autoBlockVerifiedRange(ip) {
		return true
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.blockProtectionLocked(addr, ip) != nil || e.stateAsideErr != nil {
		return true
	}
	now := e.expiryNow()
	if e.lifecycle != nil {
		state, _, err := e.lifecycle.Store.ReadFirewallState()
		return err != nil || state.AllowsAddress(addr, now)
	}
	if e.stateCache != nil {
		info, err := os.Stat(filepath.Join(e.statePath, "state.json"))
		if err == nil && e.stateCacheKey.matches(info) {
			return e.stateCache.AllowsAddress(addr, now)
		}
	}
	state, ok := e.readBlockOwnershipLocked()
	return !ok || state.AllowsAddress(addr, now)
}
