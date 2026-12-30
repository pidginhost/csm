package webui

import (
	"fmt"
	"net"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// lifetimeBlocker is the blocker with the guard that keeps a longer block.
// The live engine checks under its own lock. Test blockers and integrations
// without that method still honor the persisted lifetime.
func (s *Server) lifetimeBlocker() blockop.Firewall {
	if s.blocker == nil {
		return nil
	}
	if _, ok := s.blocker.(blockop.LifetimeKeeper); ok {
		return s.blocker
	}
	return savedLifetimeBlocker{s.blocker, s.cfg.StatePath}
}

type savedLifetimeBlocker struct {
	blockop.Firewall
	statePath string
}

func (b savedLifetimeBlocker) CloudflareCovers(ip string) bool {
	c, ok := b.Firewall.(blockop.CloudflareChecker)
	return ok && c.CloudflareCovers(ip)
}

func (b savedLifetimeBlocker) BlockIPForce(ip, reason, source string, ttl time.Duration) error {
	if f, ok := b.Firewall.(blockop.ForceBlocker); ok {
		return f.BlockIPForce(ip, reason, source, ttl)
	}
	return b.BlockIP(ip, reason, ttl)
}

func (b savedLifetimeBlocker) BlockIPForcePreserveLifetime(ip, reason, source string, ttl time.Duration) error {
	blocks, err := snapshotFirewallBlocks(b.statePath)
	if err != nil {
		return err
	}
	if entry, ok := blocks[ip]; ok {
		if entry.ExpiresAt.IsZero() {
			return firewall.ErrPermanentBlock
		}
		if time.Until(entry.ExpiresAt) > ttl {
			return firewall.ErrLongerBlock
		}
	}
	return b.BlockIPForce(ip, reason, source, ttl)
}

func (s *Server) blockIPPreservingLifetime(ip, reason string, ttl time.Duration) error {
	return blockop.ForceBlock(s.lifetimeBlocker(), ip, reason, firewall.SourceWebUI, ttl, true)
}

func snapshotFirewallBlocks(statePath string) (map[string]firewall.BlockedEntry, error) {
	state, err := firewall.LoadState(statePath)
	if err != nil {
		return nil, err
	}
	return blocksByIP(state), nil
}

func blocksByIP(state *firewall.FirewallState) map[string]firewall.BlockedEntry {
	blocks := make(map[string]firewall.BlockedEntry, len(state.Blocked))
	for _, entry := range state.Blocked {
		if ip := net.ParseIP(entry.IP); ip != nil {
			entry.IP = ip.String()
			blocks[entry.IP] = entry
		}
	}
	return blocks
}

func invalidateIPUndo(ip string) error {
	if db := store.Global(); db != nil {
		if err := db.InvalidateUndoTargets([]string{ip}); err != nil {
			return fmt.Errorf("invalidate IP undo: %w", err)
		}
	}
	return nil
}

func threatRowsForIP(rows []undoThreatRow, ip string) []undoThreatRow {
	for _, row := range rows {
		if row.IP == ip {
			return []undoThreatRow{row}
		}
	}
	return nil
}

// undoSnapshotBlocks restores each original deadline, never a fresh 24h
// window. Later firewall decisions invalidate the snapshot even if they
// originated outside the Web UI and did not touch the threat database. It
// returns the number of addresses handled, those it left unblocked and a
// warning for each one the firewall refused to change.
func (s *Server) undoSnapshotBlocks(payload undoPayloadIPs, clearEvidence bool, pending *firewall.PendingAudit) (count int, unblocked, warnings []string, err error) {
	if s.blocker == nil {
		return 0, nil, nil, fmt.Errorf("firewall engine not available")
	}
	current, err := snapshotFirewallBlocks(s.cfg.StatePath)
	if err != nil {
		return 0, nil, nil, err
	}
	for _, ip := range payload.IPs {
		got, exists := current[ip]
		want, expected := payload.ExpectedBlocks[ip]
		if exists != expected || (exists && !firewall.SameBlockedEntry(got, want)) {
			return 0, nil, nil, firewall.ErrBlockChanged
		}
	}
	for _, ip := range payload.IPs {
		if _, err := parseRecordedIP(ip); err != nil {
			continue
		}
		prior := unexpiredBlock(payload.RestoreBlocks, ip)
		if prior == nil && !clearEvidence {
			continue
		}
		rows := threatRowsForIP(payload.RestoreThreats, ip)
		var change *store.ThreatChange
		if clearEvidence || len(rows) > 0 {
			change = payload.restoreChange(ip, rows)
		}
		err := payload.undoFirewall(ip, change, pending, func() error {
			return s.restoreBlock(ip, blockPointer(payload.ExpectedBlocks, ip), prior)
		})
		if err != nil {
			warnings = append(warnings, ip+": "+err.Error())
			continue
		}

		if clearEvidence && prior == nil {
			unblocked = append(unblocked, ip)
		}
		count++
	}
	return count, unblocked, warnings, nil
}

// unexpiredBlock returns the recorded block of ip unless it has lapsed. A row
// written on the held firewall clock is not dated in system time: the engine
// judges it.
func unexpiredBlock(blocks map[string]firewall.BlockedEntry, ip string) *firewall.BlockedEntry {
	entry := blockPointer(blocks, ip)
	if entry != nil && entry.Held.At.IsZero() && !entry.ExpiresAt.IsZero() && time.Until(entry.ExpiresAt) <= 0 {
		return nil
	}
	return entry
}

// restoreBlock puts prior back with its original deadline while the firewall
// still holds expected; a nil prior unblocks the address.
func (s *Server) restoreBlock(ip string, expected, prior *firewall.BlockedEntry) error {
	if restorer, ok := s.blocker.(blockRestorer); ok {
		err := restorer.RestoreBlockIfUnchanged(ip, expected, prior)
		if prior != nil {
			checks.ObserveOperatorBlock(err, checks.BlockSourceWebUI)
		}
		return err
	}
	if prior == nil {
		return s.blocker.UnblockIP(ip)
	}
	ttl := time.Duration(0)
	if !prior.ExpiresAt.IsZero() {
		// Zero would mean permanent.
		ttl = max(time.Until(prior.ExpiresAt), time.Nanosecond)
	}
	return blockop.ForceBlock(s.blocker, ip, prior.Reason, firewall.SourceWebUI, ttl, false)
}

type blockUndoSnapshot struct {
	before, after *firewall.BlockedEntry
	readErr       error // a failure reading back a live block only prevents undo
}

func (s *Server) blockIPForUndo(ip, reason string, ttl time.Duration, pending *firewall.PendingAudit) (blockUndoSnapshot, error) {
	if blocker, ok := s.blocker.(undoableBlocker); ok {
		before, after, err := blocker.BlockIPForUndo(ip, reason, ttl)
		checks.ObserveOperatorBlock(err, checks.BlockSourceWebUI)
		return blockUndoSnapshot{before: before, after: after}, pending.Settle(err)
	}
	before, err := snapshotFirewallBlocks(s.cfg.StatePath)
	if err != nil {
		return blockUndoSnapshot{}, err
	}
	if err = pending.Settle(s.blockIPPreservingLifetime(ip, reason, ttl)); err != nil {
		return blockUndoSnapshot{}, err
	}
	after, err := snapshotFirewallBlocks(s.cfg.StatePath)
	return blockUndoSnapshot{before: blockPointer(before, ip), after: blockPointer(after, ip), readErr: err}, nil
}

func (s *Server) unblockIPForUndo(ip string) (*firewall.BlockedEntry, error) {
	if blocker, ok := s.blocker.(undoableUnblocker); ok {
		return blocker.UnblockIPForUndo(ip)
	}
	before, err := snapshotFirewallBlocks(s.cfg.StatePath)
	if err != nil {
		return nil, err
	}
	var pending firewall.PendingAudit
	err = s.blocker.UnblockIP(ip)
	if pending.Settle(err) != nil {
		return nil, err
	}
	return blockPointer(before, ip), err
}

func blockPointer(blocks map[string]firewall.BlockedEntry, ip string) *firewall.BlockedEntry {
	if entry, exists := blocks[ip]; exists {
		return &entry
	}
	return nil
}
