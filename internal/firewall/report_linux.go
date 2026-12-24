//go:build linux

package firewall

import (
	"net"
	"os"
	"path/filepath"
)

// ReportProtection applies the block protections without letting a lookup
// replace unreadable state or answer from a stale allow list. known is false
// while the allow list cannot be read.
func (e *Engine) ReportProtection(addr net.IP) (protected, known bool) {
	ip := addr.String()
	// The external checker may call back into the engine.
	if e.autoBlockVerifiedRange(ip) {
		return true, true
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.blockProtectionLocked(addr, ip) != nil {
		return true, true
	}
	if e.stateAsideErr != nil {
		return false, false
	}
	now := e.expiryNow()
	if e.lifecycle != nil {
		state, _, err := e.lifecycle.Store.ReadFirewallState()
		return err == nil && state.AllowsAddress(addr, now), err == nil
	}
	if e.stateCache != nil {
		info, err := os.Stat(filepath.Join(e.statePath, "state.json"))
		if err == nil && e.stateCacheKey.matches(info) {
			return e.stateCache.AllowsAddress(addr, now), true
		}
	}
	state, ok := e.readBlockOwnershipLocked()
	return ok && state.AllowsAddress(addr, now), ok
}
