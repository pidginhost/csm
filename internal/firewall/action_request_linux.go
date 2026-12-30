//go:build linux

package firewall

import "time"

func normalizeBlockRequest(req ActionRequest) (ActionRequest, error) {
	canonical, err := canonicalFirewallIP(req.Target)
	if err != nil {
		return req, err
	}
	req.Target = canonical
	req.Operation = "block"
	return normalizeActionRequest(req), nil
}

func normalizeActionRequest(req ActionRequest) ActionRequest {
	if req.Source == "" {
		req.Source = InferProvenance(req.Operation, req.Reason)
	}
	if req.Actor == "" {
		_, actor := firewallActionOp(req.Operation, req.Source)
		req.Actor = string(actor)
	}
	return req
}

// BlockIPRequest runs a block with the identity, cause and source of req
// through the existing automatic and manual safety gates.
func (e *Engine) BlockIPRequest(req ActionRequest) (BlockOutcome, error) {
	req, err := normalizeBlockRequest(req)
	req.op = &journalOp{}
	if err != nil {
		recordBlockOutcome(req.Target, req.Reason, req.Source, req.TTL, BlockOutcomeNoop, err, !req.Automatic, req.FindingID)
		return BlockOutcomeNoop, err
	}
	if req.Automatic {
		return e.blockIPOutcomeRequest(req)
	}
	outcome, err := e.blockIPLockedRequest(req.Target, req.Reason, req.TTL, false, false, req)
	if !req.op.done() {
		recordBlockOutcome(req.Target, req.Reason, req.Source, req.TTL, outcome, err, true, req.FindingID)
	}
	return outcome, err
}

// A journaled change delivers its own audit record. These cover the changes
// and refusals the journal does not own. The caller holds e.mu.
func (e *Engine) legacyActionAuditLocked(op *journalOp, action, target, reason, source string, ttl time.Duration) {
	if !op.done() {
		AppendAudit(e.statePath, action, target, reason, source, ttl)
	}
}

func (e *Engine) legacyFileAuditLocked(op *journalOp, action, target, reason, source string, ttl time.Duration) {
	if !op.done() {
		appendAudit(e.statePath, action, target, reason, source, ttl)
	}
}

// Failure defers run after the engine lock is released.
func (e *Engine) legacyFirewallFailure(op *journalOp, action, target, reason, source string, ttl time.Duration, err error) {
	if !op.done() {
		recordFirewallFailure(action, target, reason, source, ttl, err)
	}
}
