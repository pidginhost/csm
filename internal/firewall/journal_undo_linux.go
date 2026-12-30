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
	req       ActionRequest
	evicted   string
	next      FirewallState
	cur, want JournalRows
}

// UndoJournaled puts back the rows a journaled change replaced, with their
// original end times. It refuses once anything about the target changed. The
// undo is a journaled change of its own, so it can be undone too.
func (e *Engine) UndoJournaled(id string) (undo JournalRecord, resultErr error) {
	op := &journalOp{}
	var plan journalUndo
	var freed bool
	defer func() {
		if plan.req.Operation != "" {
			e.legacyFirewallFailure(op, plan.req.Operation, plan.req.Target, plan.req.Reason, plan.req.Source, plan.req.TTL, resultErr)
		}
		if freed {
			e.released(plan.req.Target, ReleaseOperator, resultErr, op)
		}
	}()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.journal == nil || e.lifecycle != nil {
		return undo, ErrJournalUnavailable
	}
	rec, err := e.journal.FirewallActionRecord(id)
	if err != nil {
		return undo, err
	}
	if err = rec.undoable(); err != nil {
		return undo, err
	}
	prior := e.loadStateFile()
	if e.stateReadErr != nil {
		return undo, e.stateReadErr
	}
	plan, err = e.planUndoLocked(rec, prior)
	if err != nil {
		return undo, err
	}
	plan.req.op = op
	switch plan.req.Operation {
	case "configure_port_allow", "remove_port_allow":
		err = e.commitPortPolicyLocked(&plan.next, plan.req)
	case "block_subnet", "unblock_subnet":
		err = e.updateSubnetMutation(prior, plan.next, plan.req, nil)
	default:
		freed = plan.req.Operation != "block" && plan.req.Operation != "remove_allow"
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
	case r.Summary != nil:
		return fmt.Errorf("action %s (%s) cannot be undone", id, r.Request.Operation)
	case r.Before.same(r.After):
		return fmt.Errorf("action %s changed nothing", id)
	}
	return nil
}

// changedBy reports whether a later action changed target. A change and
// its undo cancel out.
func (r JournalRecord) changedBy(later JournalRecord, target string) bool {
	if later.Phase == JournalFailed || later.UndoneBy != "" || later.Request.UndoOf != "" {
		return false
	}
	if summarized(later.Request.Operation) {
		return later.Request.Operation == "flush" && (len(r.Before.Blocked) > 0 || len(r.After.Blocked) > 0)
	}
	return !later.Before.same(later.After) && slices.Contains(later.Request.targets(later.Evicted), target)
}

// planUndoLocked works out the undo of rec and checks that it may run.
func (e *Engine) planUndoLocked(rec JournalRecord, prior FirewallState) (journalUndo, error) {
	var p journalUndo
	stale := func(why string) (journalUndo, error) {
		return journalUndo{}, fmt.Errorf("%w: %s", ErrActionStale, why)
	}
	later, err := e.journal.LaterFirewallActions(rec.Request.ID)
	if err != nil {
		return p, err
	}
	changedBy := func(target string) string {
		for _, r := range later {
			if rec.changedBy(r, target) {
				return r.Request.ID
			}
		}
		return ""
	}
	now := e.expiryNow()
	lease := e.leaseAtLocked(now)
	target := journalAddress(rec.Request.Target)

	// The address this block pushed out returns only if it is still free.
	// Its place in the undo of an undo is not optional.
	if victim := journalAddress(rec.Evicted); rec.Evicted != "" {
		held := func(row BlockedEntry) bool { return row.IP == victim }
		_, blocked := blockedStateEntry(prior, victim)
		if slices.ContainsFunc(rec.After.Blocked, held) ||
			!blocked && !allowedStateRow(prior, victim, now) && changedBy(victim) == "" && e.blockProtectionLocked(net.ParseIP(victim), victim) == nil {
			p.evicted = victim
		}
	}
	p.cur, _ = journalRows(prior, rec.Request, p.evicted).unexpired(lease, now)
	p.want, _ = journalRows(FirewallState(rec.Before), rec.Request, p.evicted).unexpired(lease, now)
	left, _ := journalRows(FirewallState(rec.After), rec.Request, p.evicted).unexpired(lease, now)
	if !p.cur.same(left) {
		return stale("its rows are not the ones this action left")
	}
	if id := changedBy(rec.Request.targets("")[0]); id != "" {
		return stale("action " + id + " touched the same target later")
	}
	if p.want.same(p.cur) {
		return p, fmt.Errorf("nothing left to undo: what action %s changed has since ended", rec.Request.ID)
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
		return p, e.planRangeUndoLocked(&p, prior, lease)
	}

	p.req.Target = target
	// An allow removes a block, so its record holds both kinds of rows, and
	// so does an undo. The other changes recorded only the kind they touch.
	op := rec.Request.Operation
	both := op == "allow" || op == "temp_allow" || rec.Request.UndoOf != ""
	if _, blocked := blockedStateEntry(prior, target); !both && op == "remove_allow" && blocked {
		return stale(target + " is blocked")
	}
	if !both && op != "remove_allow" && len(p.want.Blocked) > 0 && allowedStateRow(prior, target, now) {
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
			p.req.Operation, p.req.TTL = "temp_allow", row.ExpiresAt.Sub(now)
		}
	}
	for i := range p.want.Blocked {
		row := &p.want.Blocked[i]
		if !slices.ContainsFunc(p.cur.Blocked, func(old BlockedEntry) bool { return SameBlockedEntry(old, *row) }) {
			if err := e.blockProtectionLocked(net.ParseIP(row.IP), row.IP); err != nil {
				return journalUndo{}, err
			}
			e.adoptRowLocked(&row.ActionID, &row.Unverified, &row.Held, &row.BlockedAt, &row.ExpiresAt)
			row.LoginSpray = row.LoginSpray && row.Automatic
			row.Automatic = row.LoginSpray
		}
		if row.IP == target {
			p.req.Operation, p.req.Reason = "block", row.Reason
			if !row.ExpiresAt.IsZero() {
				p.req.TTL = row.ExpiresAt.Sub(lease)
			}
		}
	}
	p.next.Blocked = append(p.next.Blocked, p.want.Blocked...)
	return p, e.undoFitsLocked(prior, p.next)
}

func (e *Engine) planRangeUndoLocked(p *journalUndo, prior FirewallState, lease time.Time) error {
	cidr := journalSubnet(p.req.Target)
	p.req.Operation, p.req.Target = "unblock_subnet", cidr
	p.next.BlockedNet = slices.DeleteFunc(p.next.BlockedNet, func(row SubnetEntry) bool { return journalSubnet(row.CIDR) == cidr })
	if len(p.want.BlockedNet) == 0 {
		return nil
	}
	_, network, err := net.ParseCIDR(cidr)
	if err == nil {
		err = e.validateSubnetBlockLocked(network, prior)
	}
	if err != nil {
		return err
	}
	for i := range p.want.BlockedNet {
		row := &p.want.BlockedNet[i]
		e.adoptRowLocked(&row.ActionID, &row.Unverified, &row.Held, &row.BlockedAt, &row.ExpiresAt)
		row.Automatic = false
		p.req.Operation, p.req.Reason, p.req.TTL = "block_subnet", row.Reason, 0
		if !row.ExpiresAt.IsZero() {
			p.req.TTL = row.ExpiresAt.Sub(lease)
		}
	}
	p.next.BlockedNet = append(p.next.BlockedNet, p.want.BlockedNet...)
	return nil
}

// adoptRowLocked makes a restored row the operator's: the ledger or the
// automatic path that wrote it has already closed its own action. A row
// written while the clock was held moves with it, as saved rows do.
func (e *Engine) adoptRowLocked(owner *string, unverified *bool, held *HeldStamp, at, until *time.Time) {
	*owner, *unverified = "", false
	if e.held.now.IsZero() {
		held.settle(at, until, func(time.Time) time.Duration { return e.addressJump })
	}
}

// undoFitsLocked refuses an undo that would exceed a deny limit: it never
// evicts another block to make room.
func (e *Engine) undoFitsLocked(prior, next FirewallState) error {
	count := func(s FirewallState) (perm, temp int) {
		s = e.filteredRowsLocked(s)
		s.Blocked = slices.DeleteFunc(slices.Clone(s.Blocked), func(row BlockedEntry) bool { return row.ActionID != "" })
		return blockedStatePermTempCounts(s, "")
	}
	wasPerm, wasTemp := count(prior)
	perm, temp := count(next)
	if limit := e.cfg.DenyIPLimit; limit > 0 && perm > wasPerm && perm > limit {
		return fmt.Errorf("permanent deny limit reached (%d)", limit)
	}
	if limit := e.cfg.DenyTempIPLimit; limit > 0 && temp > wasTemp && temp > limit {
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

// undoAddressLocked swaps the covered elements in one batch, so a failure
// leaves both sets as they were.
func (e *Engine) undoAddressLocked(prior FirewallState, p journalUndo) (resultErr error) {
	type element struct {
		set   *nftables.Set
		key   []byte
		until time.Time
	}
	var adds, deletes []element
	// The kernel can have expired an element a moment ago, and one missing
	// element rejects the whole batch. Delete only what it still holds.
	replace := func(set *nftables.Set, key []byte) error {
		live, _, known := e.liveBlockElementKindLocked(set, key)
		if !known {
			_, err := e.dumpBlockedSetLocked(set)
			return fmt.Errorf("the firewall did not answer; nothing was changed: %w", errors.Join(ErrActionUnknown, err))
		}
		if live {
			deletes = append(deletes, element{set: set, key: key})
		}
		return nil
	}
	timed := false
	for _, ip := range slices.DeleteFunc([]string{p.req.Target, p.evicted}, func(ip string) bool { return ip == "" }) {
		is := func(row BlockedEntry) bool { return row.IP == ip }
		old, back := slices.IndexFunc(p.cur.Blocked, is), slices.IndexFunc(p.want.Blocked, is)
		if old < 0 && back < 0 || old >= 0 && back >= 0 && SameBlockedEntry(p.cur.Blocked[old], p.want.Blocked[back]) {
			continue
		}
		set, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
		if err == nil {
			err = replace(set, key)
		}
		if err != nil {
			return err
		}
		if back >= 0 {
			until := p.want.Blocked[back].ExpiresAt
			adds = append(adds, element{set, key, until})
			timed = timed || !until.IsZero()
		}
	}
	if had, has := len(p.cur.Allowed) > 0, len(p.want.Allowed) > 0; had != has {
		set, key, err := e.resolveIPSet(p.req.Target, e.setAllowed, e.setAllowed6)
		if err == nil && had {
			err = replace(set, key)
		}
		if err != nil {
			return err
		}
		if has {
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
