//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/google/nftables"

	"github.com/pidginhost/csm/internal/actionlog"
)

// journalUndo is what an undo changes. Rows are the covered saved rows
// before and after it.
type journalUndo struct {
	undoEvidence
	req     ActionRequest
	evicted string
	next    FirewallState
	live    liveSets
}

// UndoJournaled puts back the rows a journaled change replaced, with their
// original end times. It refuses once anything about the target changed. The
// undo is a journaled change of its own, so it can be undone too.
func (e *Engine) UndoJournaled(id string) (undo JournalRecord, resultErr error) {
	op := &journalOp{}
	var plan journalUndo
	defer func() {
		if plan.req.Operation != "" {
			e.legacyFirewallFailure(op, plan.req.Operation, plan.req.Target, plan.req.Reason, plan.req.Source, plan.req.TTL, resultErr)
		}
		if op.done() && op.record.Phase == JournalApplied {
			for _, ip := range op.record.ReleasedAddresses() {
				e.released(ip, ReleaseOperator, resultErr, op)
			}
		}
	}()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.journal == nil {
		return undo, ErrJournalUnavailable
	}
	rec, err := e.journal.FirewallActionRecord(id)
	if err != nil {
		return undo, err
	}
	if err = rec.undoable(); err != nil {
		return undo, err
	}
	// The cache can merge aliases and outlive an unreadable file. Neither
	// a cached copy nor the absence of the file proves a saved decision.
	saved, digest, err := readClockResetState(e.statePath, "state.json")
	if err != nil {
		return undo, err
	}
	if digest == "" {
		return undo, fmt.Errorf("%w: the saved state is missing", ErrActionStale)
	}
	prior := e.loadStateFile()
	if e.stateAsideErr != nil {
		return undo, e.stateAsideErr
	}
	plan, err = e.planUndoLocked(rec, prior, saved)
	if err != nil {
		return undo, err
	}
	plan.digest = digest
	op.undo = &plan.undoEvidence
	plan.req.op = op
	switch plan.req.Operation {
	case "configure_port_allow", "remove_port_allow":
		err = e.commitPortPolicyLocked(&plan.next, plan.req)
	case "block_subnet", "unblock_subnet":
		err = e.updateSubnetMutation(prior, plan.next, plan.req)
	default:
		err = e.undoAddressLocked(prior, plan)
	}
	if op.done() {
		undo = *op.record
	}
	return undo, err
}

// undoable refuses a change whose earlier rows are not known or not due.
func (r JournalRecord) undoable() error {
	id := r.Request.ID
	switch {
	case r.UndoneBy != "":
		return fmt.Errorf("%w by %s", ErrActionUndone, r.UndoneBy)
	case r.Open():
		return fmt.Errorf("the outcome of action %s is not settled yet; csm firewall restart settles it", id)
	case r.Phase == JournalFailed:
		return fmt.Errorf("action %s did not take effect", id)
	case r.Phase != JournalApplied:
		return fmt.Errorf("action %s cannot be undone: its outcome is not known", id)
	case r.Summary != nil || summarized(r.Request.Operation):
		return fmt.Errorf("action %s (%s) cannot be undone", id, r.Request.Operation)
	case r.Before.same(r.After):
		return fmt.Errorf("action %s changed nothing", id)
	}
	return nil
}

// A port change affects the address too. Restoring a block on it would
// drop traffic before the port allow. A port undo still checks just its
// own port and protocol.
func (r JournalRecord) touches(target string) bool {
	port := func(row PortAllowEntry) bool { return journalAddress(row.IP) == target }
	return slices.Contains(r.Request.targets(r.Evicted), target) ||
		slices.ContainsFunc(r.Before.PortAllowed, port) || slices.ContainsFunc(r.After.PortAllowed, port)
}

// Only an applied pair cancels out. A redo, or an undo of a decision
// outside this history, is itself a later decision.
func (r JournalRecord) changedBy(later []JournalRecord, target string) string {
	active := make(map[string]string)
	for _, next := range later {
		req := next.Request
		if next.Phase == JournalFailed || rulesetAction(req.Operation) {
			continue
		}
		if req.Operation == "flush" {
			if len(r.Before.Blocked) > 0 || len(r.After.Blocked) > 0 {
				return req.ID
			}
			continue
		}
		if !next.touches(target) {
			continue
		}
		if next.Phase == JournalApplied {
			if req.UndoOf != "" && active[req.UndoOf] == req.ID {
				delete(active, req.UndoOf)
				continue
			}
			if next.Before.same(next.After) {
				continue
			}
		}
		active[req.ID] = next.UndoneBy
	}
	for _, next := range later {
		if _, ok := active[next.Request.ID]; ok {
			return next.Request.ID
		}
	}
	return ""
}

// Returning an evicted block is optional. Even an explicit unblock of
// the already free address takes precedence over that old block.
func recordedSince(later []JournalRecord, ip string) bool {
	for _, next := range later {
		if next.Phase != JournalFailed && next.touches(ip) {
			return true
		}
	}
	return false
}

// planUndoLocked works out the undo of rec and checks that it may run.
func (e *Engine) planUndoLocked(rec JournalRecord, prior, saved FirewallState) (journalUndo, error) {
	var p journalUndo
	stale := func(why string) (journalUndo, error) {
		return journalUndo{}, fmt.Errorf("%w: %s", ErrActionStale, why)
	}
	later, err := e.journal.LaterFirewallActions(rec.Request.ID)
	if err != nil {
		return p, err
	}
	p.live = e.liveSetsLocked(prior)
	now, lease, wall := p.live.now, p.live.lease, p.live.wall
	target := journalAddress(rec.Request.Target)
	if rec.Request.Operation != "configure_port_allow" && rec.Request.Operation != "remove_port_allow" &&
		(e.conn == nil || e.setBlocked == nil || e.setAllowed == nil) {
		return p, fmt.Errorf("%w: the firewall ruleset is not installed", ErrActionUnknown)
	}

	// Older files can spell a single block several ways. Use the same
	// deadline for the kernel batch as saveState will keep.
	previous := FirewallState(e.adjustedRowsLocked(rec.Before, rec.Request, rec.Evicted))
	normalizeFirewallStateIPs(&previous)
	// The address this block pushed out returns only if it is still free.
	// Its place in the undo of an undo is not optional.
	if victim := journalAddress(rec.Evicted); rec.Evicted != "" {
		row, wasBlocked := blockedStateEntry(previous, victim)
		_, left := blockTimeout(row.ExpiresAt, lease)
		_, blocked := blockedStateEntry(prior, victim)
		addr := net.ParseIP(victim)
		if _, returned := blockedStateEntry(FirewallState(rec.After), victim); returned {
			if id := rec.changedBy(later, victim); id != "" {
				return stale("action " + id + " changed the returned block")
			}
			p.evicted = victim
		} else if wasBlocked && left && !blocked && !saved.AllowsAddress(addr, wall) &&
			!recordedSince(later, victim) && e.blockProtectionLocked(addr, victim) == nil {
			free, err := p.live.freeAddress(victim)
			if err != nil {
				return p, err
			}
			if free {
				p.evicted = victim
			}
		}
	}
	before := journalRows(previous, rec.Request, p.evicted)
	after := e.adjustedRowsLocked(rec.After, rec.Request, p.evicted)
	p.cur, _ = journalRows(prior, rec.Request, p.evicted).unexpired(lease, now, wall)
	p.want, _ = before.unexpired(lease, now, wall)
	liveAfter, _ := after.unexpired(lease, now, wall)
	if !after.contains(journalRows(saved, rec.Request, p.evicted)) || !p.cur.same(liveAfter) {
		return stale("its rows are not the ones this action left")
	}
	if id := rec.changedBy(later, rec.Request.targets("")[0]); id != "" {
		return stale("action " + id + " touched the same target later")
	}
	// Eviction alone is never a reason to undo. An expired replacement
	// must not bring its predecessor back, even a permanent one.
	if p.targetEnded(before, after) {
		return p, fmt.Errorf("nothing left to undo: what action %s changed has since ended", rec.Request.ID)
	}
	if p.evicted != "" && !firewallStateHasBlocked(FirewallState(p.cur), p.evicted) &&
		!firewallStateHasBlocked(FirewallState(p.want), p.evicted) {
		p.evicted = "" // the returned block expired on its own
	}

	p.next = copyFirewallState(prior)
	p.req = ActionRequest{Target: rec.Request.Target, Source: SourceCLI, Actor: string(actionlog.CLI), ActorDetail: "csm action undo",
		UndoOf: rec.Request.ID, Reason: "undo of " + rec.Request.ID}
	switch rec.Request.Operation {
	case "configure_port_allow", "remove_port_allow":
		p.req.Operation, p.req.Target = "remove_port_allow", journalPortTarget(rec.Request.Target)
		if len(p.want.PortAllowed) > 0 {
			p.req.Operation, p.req.Reason = "configure_port_allow", p.want.PortAllowed[0].Reason
		}
		p.next.PortAllowed = slices.DeleteFunc(p.next.PortAllowed, func(row PortAllowEntry) bool {
			return fmt.Sprintf("%s:%d/%s", journalAddress(row.IP), row.Port, row.Proto) == p.req.Target
		})
		p.next.PortAllowed = append(p.next.PortAllowed, p.want.PortAllowed...)
		return p, nil
	case "block_subnet", "unblock_subnet":
		return p, e.planRangeUndoLocked(&p, prior, now, lease)
	}

	p.req.Target = target
	// An allow removes a block, so its record holds both kinds of rows, and
	// so does an undo. The other changes recorded only the kind they touch.
	op := rec.Request.Operation
	both := op == "allow" || op == "temp_allow" || rec.Request.UndoOf != ""
	if _, blocked := blockedStateEntry(prior, target); !both && op == "remove_allow" && blocked {
		return stale(target + " is blocked")
	}
	if !both && op != "remove_allow" && firewallStateHasBlocked(FirewallState(p.want), target) && allowedStateRow(prior, target, wall) {
		return stale(target + " has an allow rule; remove it first")
	}
	if both || op != "remove_allow" {
		p.next.Blocked = slices.DeleteFunc(p.next.Blocked, func(row BlockedEntry) bool {
			ip := journalAddress(row.IP)
			return ip == target || p.evicted != "" && ip == p.evicted
		})
	}
	if both || op == "remove_allow" {
		p.next.Allowed = slices.DeleteFunc(p.next.Allowed, func(row AllowedEntry) bool { return journalAddress(row.IP) == target })
	}
	p.next.Allowed = append(p.next.Allowed, p.want.Allowed...)
	p.req.Operation = "unblock"
	if len(p.cur.Allowed) > len(p.want.Allowed) {
		p.req.Operation = "remove_allow"
	}
	if row := newRow(p.cur.Allowed, p.want.Allowed); row != nil {
		p.req.Operation, p.req.Reason = "allow", row.Reason
		if !row.ExpiresAt.IsZero() {
			p.req.Operation, p.req.TTL = "temp_allow", row.ExpiresAt.Sub(wall)
		}
	}
	for i := range p.want.Blocked {
		row := &p.want.Blocked[i]
		if !slices.ContainsFunc(p.cur.Blocked, func(old BlockedEntry) bool { return SameBlockedEntry(old, *row) }) {
			if row.Unverified || e.unverifiedBlockActions[row.ActionID] || e.failedBlockActions[row.ActionID] {
				return stale("the old block was never verified")
			}
			if err := e.blockProtectionLocked(net.ParseIP(row.IP), row.IP); err != nil {
				return journalUndo{}, err
			}
			// A restored block belongs to the operator. The original
			// admission action no longer owns it.
			row.ActionID = ""
			row.LoginSpray = row.LoginSpray && row.Automatic
			row.Automatic = row.LoginSpray
		}
		if row.IP == target {
			p.req.Operation, p.req.Reason, p.req.TTL = "block", row.Reason, 0
			if !row.ExpiresAt.IsZero() {
				p.req.TTL = row.ExpiresAt.Sub(lease)
			}
		}
	}
	p.next.Blocked = append(p.next.Blocked, p.want.Blocked...)
	return p, e.undoFitsLocked(prior, p)
}

func (p journalUndo) targetEnded(before, after JournalRows) bool {
	cur, want := p.cur, p.want
	if p.evicted != "" {
		primary := func(rows JournalRows) JournalRows {
			rows.Blocked = slices.DeleteFunc(slices.Clone(rows.Blocked), func(row BlockedEntry) bool { return row.IP == p.evicted })
			return rows
		}
		before, after = primary(before), primary(after)
		cur, want = primary(cur), primary(want)
	}
	return want.same(cur) || before.contains(cur) && !before.contains(after)
}

func (l liveSets) freeAddress(ip string) (bool, error) {
	blocked, allowed, key, err := l.addressSets(ip)
	if err != nil || blocked == nil {
		return false, err // a disabled family cannot take the old block
	}
	for _, set := range []*nftables.Set{blocked, allowed} {
		found, err := l.holds(set, key)
		if err != nil {
			return false, errors.Join(ErrActionUnknown, err)
		}
		if found {
			return false, nil
		}
	}
	return true, nil
}

func (e *Engine) planRangeUndoLocked(p *journalUndo, prior FirewallState, now, lease time.Time) error {
	cidr := journalSubnet(p.req.Target)
	p.req.Operation, p.req.Target = "unblock_subnet", cidr
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	if set, _, _ := e.resolveSubnetSet(network); set == nil {
		return fmt.Errorf("no matching set for %s (IPv6 disabled?)", network)
	}
	// Replacing the merged ranges rewrites both installed sets. Check
	// the entire union, including any coverage outside this prefix.
	for _, set := range e.subnetSets(blockFamilies{v4: true, v6: true}) {
		if set == nil {
			continue
		}
		got := p.live.elements(set)
		if got.err != nil {
			return errors.Join(ErrActionUnknown, got.err)
		}
		if !slices.Equal(got.actual, got.want) {
			return fmt.Errorf("%w: live subnet blocks differ from the saved ranges", ErrActionStale)
		}
	}
	// A conditional release can leave other owners at this range.
	// Their rows, even expired ones awaiting retirement, stay theirs.
	p.next.BlockedNet = slices.DeleteFunc(p.next.BlockedNet, func(row SubnetEntry) bool {
		return journalSubnet(row.CIDR) == cidr && !row.expired(now, lease)
	})
	remaining := slices.Clone(p.cur.BlockedNet)
	for i := range p.want.BlockedNet {
		row := &p.want.BlockedNet[i]
		if k := slices.IndexFunc(remaining, func(old SubnetEntry) bool { return sameSubnetEntry(old, *row) }); k >= 0 {
			remaining = slices.Delete(remaining, k, k+1)
			continue
		}
		if err := e.validateSubnetBlockLocked(network, prior); err != nil {
			return err
		}
		if row.Unverified || e.unverifiedBlockActions[row.ActionID] || e.failedBlockActions[row.ActionID] {
			return fmt.Errorf("%w: the old range block was never verified", ErrActionStale)
		}
		if row.ActionID != "" && !row.ExpiresAt.IsZero() {
			// This range now expires on the operator clock.
			row.ExpiresAt = now.Add(row.ExpiresAt.Sub(lease))
		}
		row.ActionID = ""
		row.Automatic = false
		p.req.Operation, p.req.Reason, p.req.TTL = "block_subnet", row.Reason, 0
		if !row.ExpiresAt.IsZero() {
			p.req.TTL = row.ExpiresAt.Sub(now)
		}
	}
	p.next.BlockedNet = append(p.next.BlockedNet, p.want.BlockedNet...)
	return nil
}

// Move both snapshots before testing expiry or comparing them to the
// saved rows. ReleaseClock moved those rows by the same amounts.
func (e *Engine) adjustedRowsLocked(rows JournalRows, req ActionRequest, evicted string) JournalRows {
	out := journalRows(FirewallState(rows), req, evicted)
	if e.held.now.IsZero() {
		for i := range out.Blocked {
			row := &out.Blocked[i]
			row.Held.settle(&row.BlockedAt, &row.ExpiresAt, func(time.Time) time.Duration { return e.addressJump })
		}
		for i := range out.BlockedNet {
			row := &out.BlockedNet[i]
			row.Held.settle(&row.BlockedAt, &row.ExpiresAt, func(time.Time) time.Duration { return e.rangeJump })
		}
	}
	return out
}

// undoFitsLocked refuses an undo that would exceed a deny limit: it never
// evicts another block to make room.
func (e *Engine) undoFitsLocked(prior FirewallState, p journalUndo) error {
	if len(p.want.Blocked) == 0 || e.cfg.DenyIPLimit <= 0 && e.cfg.DenyTempIPLimit <= 0 {
		return nil
	}
	types := blockedStateTempByIP(prior)
	admitted := make(map[string]bool)
	for _, row := range prior.Blocked {
		if row.ActionID != "" && row.ExpiresAt.After(p.live.lease) {
			admitted[row.IP] = true
		}
	}
	// Count replacements and occupied slots in the same live image. A
	// missing element frees no slot, even if its saved row still exists.
	was, next := map[bool]int{}, map[bool]int{} // temporary or permanent
	for _, set := range []*nftables.Set{e.setBlocked, e.setBlocked6} {
		if set == nil {
			continue
		}
		got := p.live.elements(set)
		if got.err != nil {
			return errors.Join(ErrActionUnknown, got.err)
		}
		for ip, el := range got.members {
			if admitted[ip] {
				continue
			}
			temp := liveBlockTemporary(el, ip, types)
			was[temp]++
			if ip != p.req.Target && ip != p.evicted {
				next[temp]++
			}
		}
	}
	for _, row := range p.want.Blocked {
		next[!row.ExpiresAt.IsZero()]++
	}
	if limit := e.cfg.DenyIPLimit; limit > 0 && next[false] > was[false] && next[false] > limit {
		return fmt.Errorf("permanent deny limit reached (%d)", limit)
	}
	if limit := e.cfg.DenyTempIPLimit; limit > 0 && next[true] > was[true] && next[true] > limit {
		return fmt.Errorf("temporary deny limit reached (%d)", limit)
	}
	return nil
}

func allowedStateRow(s FirewallState, ip string, now time.Time) bool {
	return slices.ContainsFunc(s.Allowed, func(row AllowedEntry) bool {
		return journalAddress(row.IP) == ip && (row.ExpiresAt.IsZero() || row.ExpiresAt.After(now))
	})
}

// newRow returns the first allow in want that cur lacks.
func newRow(cur, want []AllowedEntry) *AllowedEntry {
	for i := range want {
		if !containsRows(cur, want[i:i+1], sameAllowedEntry) {
			return &want[i]
		}
	}
	return nil
}

// An expired replacement must not bring its predecessor back, and a
// restored row must still be due when the kernel batch is built.
func (a *journalAction) checkUndoExpiryLocked(now time.Time) error {
	if a == nil || a.undo == nil {
		return nil
	}
	lease, wall := a.e.leaseAtLocked(now), a.e.wallNow()
	for _, rows := range []JournalRows{a.undo.cur, a.undo.want} {
		live, _ := rows.unexpired(lease, now, wall)
		if len(live.Blocked) != len(rows.Blocked) || len(live.Allowed) != len(rows.Allowed) || len(live.BlockedNet) != len(rows.BlockedNet) {
			return errors.New("a firewall entry expired before the undo could be sent")
		}
	}
	return nil
}

// undoAddressLocked swaps the covered elements in one batch, so a failure
// leaves both sets as they were.
func (e *Engine) undoAddressLocked(prior FirewallState, p journalUndo) (resultErr error) {
	type element struct {
		set   *nftables.Set
		key   []byte
		until time.Time
	}
	var adds, deletes []element
	timed := false
	checkAllow := len(p.cur.Allowed) > 0 || len(p.want.Allowed) > 0
	for _, ip := range slices.DeleteFunc([]string{p.req.Target, p.evicted}, func(ip string) bool { return ip == "" }) {
		is := func(row BlockedEntry) bool { return row.IP == ip }
		old, back := slices.IndexFunc(p.cur.Blocked, is), slices.IndexFunc(p.want.Blocked, is)
		set, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
		if err != nil {
			return err
		}
		// Expiry can leave a missing element. A new element or another
		// lifetime is a different decision, even if the file did not move.
		got := p.live.elements(set)
		if got.err != nil {
			return fmt.Errorf("the firewall did not answer; nothing was changed: %w", errors.Join(ErrActionUnknown, got.err))
		}
		_, live := got.members[ip]
		if live && (old < 0 || !got.agreeBlock(ip, p.cur.Blocked[old], true)) {
			return fmt.Errorf("%w: the live block for %s changed", ErrActionStale, ip)
		}
		if old >= 0 && back >= 0 && SameBlockedEntry(p.cur.Blocked[old], p.want.Blocked[back]) {
			continue
		}
		if live {
			deletes = append(deletes, element{set: set, key: key})
		}
		if back >= 0 {
			// A new allow also prevents restoring a block. The evicted
			// address was checked separately by freeAddress.
			checkAllow = checkAllow || ip == p.req.Target
			until := p.want.Blocked[back].ExpiresAt
			adds = append(adds, element{set, key, until})
			timed = timed || !until.IsZero()
		}
	}
	if checkAllow {
		set, key, err := e.resolveIPSet(p.req.Target, e.setAllowed, e.setAllowed6)
		if err != nil {
			return err
		}
		live, err := p.live.holds(set, key)
		if err != nil {
			return errors.Join(ErrActionUnknown, err)
		}
		if live && len(p.cur.Allowed) == 0 {
			return fmt.Errorf("%w: %s has a live allow", ErrActionStale, p.req.Target)
		}
		if live && len(p.want.Allowed) == 0 {
			deletes = append(deletes, element{set: set, key: key})
		} else if !live && len(p.want.Allowed) > 0 {
			adds = append(adds, element{set: set, key: key})
		}
	}
	// As for a new block: the clock is saved before a deadline that uses it.
	if timed {
		if err := e.saveLeaseLocked(); err != nil {
			return fmt.Errorf("saving block lease: %w", err)
		}
	}

	act, err := e.beginActionLocked(p.req, p.evicted, prior, p.next)
	if err != nil {
		return err
	}
	defer act.finishFailure(&resultErr)
	if err := e.persistFirewallIntent(prior, p.next); err != nil {
		return fmt.Errorf("persisting undo for %s: %w", p.req.Target, err)
	}
	send := func() error {
		if err := act.checkUndoExpiryLocked(e.expiryNow()); err != nil {
			return err
		}
		conn := e.newMutationConn()
		for _, el := range deletes {
			if err := conn.SetDeleteElements(el.set, []nftables.SetElement{{Key: el.key}}); err != nil {
				return err
			}
		}
		for _, el := range adds {
			var left time.Duration
			if !el.until.IsZero() {
				var ok bool
				if left, ok = blockTimeout(el.until, e.leaseNowLocked()); !ok {
					return errors.New("restored block expired before send")
				}
				if net.IP(el.key).String() == p.req.Target {
					act.recordBlockTimeout(left)
				}
			}
			if err := conn.SetAddElements(el.set, []nftables.SetElement{{Key: el.key, Timeout: left}}); err != nil {
				return err
			}
		}
		return act.flushed(conn.Flush())
	}
	if err := send(); err != nil {
		if restoreErr := act.restored(e.saveState(&prior)); restoreErr != nil {
			return fmt.Errorf("undoing the change of %s: %w (state restore failed: %v)", p.req.Target, err, restoreErr)
		}
		return fmt.Errorf("undoing the change of %s: %w", p.req.Target, err)
	}
	return act.finish(nil)
}
