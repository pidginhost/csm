//go:build linux

package firewall

// LiftBlockIfUnchanged removes a verified legacy block only while its row
// still matches expected, the snapshot the caller decided on. A lift is not
// an operator release, so it runs no release hook and the address keeps its
// failure history. The file audit records it; the caller writes the action
// log record.
func (e *Engine) LiftBlockIfUnchanged(expected BlockedEntry, reason string) error {
	ip, err := canonicalFirewallIP(expected.IP)
	if err != nil {
		return err
	}
	expected.IP = ip
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.blockBatchesHeld {
		return ErrConfirmPending
	}
	state := e.loadStateFile()
	if e.stateReadErr != nil {
		return e.stateReadErr
	}
	if expected.ActionID != "" {
		return ErrAdmissionOwnsBlock
	}
	current, ok := blockedStateEntry(state, ip)
	if !ok || current.Unverified || !SameBlockedEntry(current, expected) {
		return ErrBlockChanged
	}
	req := ActionRequest{Operation: "lift", Target: ip, Reason: reason, Source: SourceAutoResponse, Automatic: true}
	if err := e.removeBlockedIPLocked(req); err != nil {
		return err
	}
	e.legacyFileAuditLocked("lift", ip, reason, SourceAutoResponse, 0)
	return nil
}
