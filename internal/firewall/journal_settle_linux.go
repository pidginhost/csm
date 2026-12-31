//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/google/nftables"
)

func newJournalSettlement() *JournalSettlement {
	return &JournalSettlement{verdicts: make(map[string]journalVerdict)}
}

// A later change can replace the rows that proved this verdict before
// the journal accepts the write.
func (e *Engine) keepVerdictLocked(id string, v journalVerdict) {
	if e.settlement == nil {
		e.settlement = newJournalSettlement()
	}
	e.settlement.verdicts[id] = v
}

// CompareOpenActions reads the outcome of every open action from the raw
// saved rows. It writes nothing: the outcome is true only once an Apply has
// made the kernel match those rows. Keep the result even on a journal error.
// With rowsLost the saved rows were damaged and replaced by empty ones, which
// say nothing about what an action did.
func (e *Engine) CompareOpenActions(rowsLost bool) (*JournalSettlement, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.journalOn {
		return nil, nil
	}
	return e.compareOpenLocked(rowsLost)
}

func (e *Engine) compareOpenLocked(rowsLost bool) (*JournalSettlement, error) {
	s := newJournalSettlement()
	if e.settlement != nil {
		maps.Copy(s.verdicts, e.settlement.verdicts)
		s.raw = e.settlement.raw
	}
	var open []JournalRecord
	var err error
	if e.journal != nil {
		open, err = e.journal.OpenFirewallActions()
		e.journalReadErr = err
		if err == nil && len(open) == 0 {
			return newJournalSettlement(), nil
		}
	}
	if s.raw == nil {
		s.raw = e.journalSnapshotLocked()
		s.raw.unreadable = s.raw.unreadable || rowsLost
	} else if len(e.settlement.later) > 0 {
		s.compareRows(e, e.journalSnapshotLocked(), slices.Collect(maps.Values(e.settlement.later)))
	}
	if e.journal != nil && err == nil {
		s.compare(e, open)
	}
	return s, err
}

func (e *Engine) journalSnapshotLocked() *journalSnapshot {
	if resumeErr := e.resumeLeaseLocked(); resumeErr != nil {
		e.leaseResumed = false // Apply tries again and reports it
	}
	state, revision, err := e.savedRowsLocked()
	now := e.expiryNow()
	return &journalSnapshot{state: state, now: now, lease: e.leaseAtLocked(now), wall: e.wallNow(), unreadable: err != nil, missing: revision == 0}
}

// compare turns the original image into small verdicts as soon as the
// journal can name the actions. A retry never reconsiders a known outcome.
func (s *JournalSettlement) compare(e *Engine, open []JournalRecord) {
	if s == nil || s.raw == nil && s.later == nil {
		return
	}
	s.compareRows(e, s.raw, open)
	s.raw, s.later = nil, nil
}

func (s *JournalSettlement) compareRows(e *Engine, view *journalSnapshot, open []JournalRecord) {
	var index journalRowIndex
	if view != nil && !view.unreadable {
		index = indexJournalRows(view.state, open)
	}
	for _, rec := range open {
		id := rec.Request.ID
		if _, known := s.verdicts[id]; known {
			continue
		}
		if _, later := s.later[id]; later {
			continue
		}
		var v journalVerdict
		switch {
		case rulesetAction(rec.Request.Operation):
			// A failed startup attempt can come after the comparison.
			v = journalVerdict{JournalSuperseded, journalReplaced}
		case view == nil:
			continue
		case rec.RowsLost, view.unreadable, view.missing && rec.Request.UndoOf != "":
			v = journalVerdict{JournalSuperseded, "the saved rows could not be read"}
		default:
			v = index.verdict(e, rec, index.rows(rec), view.lease, view.now, view.wall)
		}
		s.verdicts[id] = v
	}
}

// A clock release can move both sides of an open action before its outcome
// is saved. Startup still compares any marks left on disk as they stand.
func (e *Engine) journalVerdictLocked(rec JournalRecord, state FirewallState, lease, now, wall time.Time) journalVerdict {
	held := slices.ContainsFunc(state.Blocked, func(row BlockedEntry) bool { return !row.Held.At.IsZero() }) ||
		slices.ContainsFunc(state.BlockedNet, func(row SubnetEntry) bool { return !row.Held.At.IsZero() })
	if !held {
		rec.Before = e.adjustedRowsLocked(rec.Before, rec.Request, rec.Evicted)
		rec.After = e.adjustedRowsLocked(rec.After, rec.Request, rec.Evicted)
	}
	// A single action never changes both ranges and allows.
	if len(rec.Before.Allowed)+len(rec.After.Allowed) > 0 {
		now = wall
	}
	phase, detail := rec.verdict(state, lease, now)
	return journalVerdict{phase, detail}
}

// FinishOpenActions hands the startup verdicts to the running engine after
// Apply succeeds. Keep any that cannot be committed for the next check.
func (e *Engine) FinishOpenActions(s *JournalSettlement) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.journalOn {
		return nil
	}
	if s == nil {
		s = newJournalSettlement()
	}
	return e.finishOpenLocked(s)
}

func (e *Engine) finishOpenLocked(s *JournalSettlement) error {
	if e.settlement != nil {
		// The successful Apply itself may still be waiting for its outcome.
		maps.Copy(s.verdicts, e.settlement.verdicts)
	}
	s.later = make(map[string]JournalRecord)
	e.settlement = s
	e.openActions = true
	if e.journal == nil {
		return nil
	}
	_, err := e.finishComparedLocked(nil)
	return err
}

// finishComparedLocked separates changes already proven by an Apply from
// those that still need a live read. A nil pick finishes an Apply.
func (e *Engine) finishComparedLocked(pick func(JournalRecord) bool) ([]JournalRecord, error) {
	open, err := e.journal.OpenFirewallActions()
	e.journalReadErr = err
	if err != nil {
		return nil, err
	}
	s := e.settlement
	s.compare(e, open)
	if len(open) == 0 {
		clear(e.unsavedTTL)
		if s != nil {
			clear(s.verdicts)
		}
	}
	e.openActions = false
	var errs []error
	left := open[:0]
	for _, rec := range open {
		if pick != nil && !pick(rec) {
			e.openActions = true
			continue
		}
		var v journalVerdict
		var known bool
		if s != nil {
			v, known = s.verdicts[rec.Request.ID]
		}
		if !known {
			e.openActions = true
			if !rulesetAction(rec.Request.Operation) {
				left = append(left, rec)
			}
			continue
		}
		if saveErr := e.settleActionLocked(rec, v); saveErr != nil {
			e.openActions = true
			errs = append(errs, saveErr)
		}
	}
	err = errors.Join(errs...)
	if err != nil {
		e.noteJournalLocked(err)
	}
	return left, err
}

// settleActionLocked closes an open action and delivers its audit.
func (e *Engine) settleActionLocked(rec JournalRecord, v journalVerdict) error {
	closed, err := e.journal.FinishFirewallAction(rec.Request.ID, v.phase, v.detail, time.Now(), e.unsavedTTL[rec.Request.ID])
	if err != nil {
		e.keepVerdictLocked(rec.Request.ID, v)
	} else {
		delete(e.unsavedTTL, rec.Request.ID)
		if e.settlement != nil {
			delete(e.settlement.verdicts, rec.Request.ID)
		}
		what := rec.Request.Operation + " " + rec.Request.Target
		switch {
		case v.phase == JournalSuperseded && !rulesetAction(rec.Request.Operation):
			fmt.Fprintf(os.Stderr, "firewall: the outcome of an interrupted change (%s) is not known: %s\n", what, v.detail)
		case v.phase == JournalApplied && rec.Phase == JournalUnknown:
			fmt.Fprintf(os.Stderr, "firewall: a change reported as failed (%s) is in effect\n", what)
		}
		err = e.deliverJournalAuditLocked(closed)
	}
	e.noteJournalLocked(err)
	return err
}

// SettleOpenActions retries pending audits and closes each open action
// whose saved rows and live element agree. Retry the old audits first so
// a failed acknowledgement is not immediately sent a second time.
func (e *Engine) SettleOpenActions() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.journal == nil {
		return nil
	}
	due, readErr := e.journal.UndeliveredFirewallActions()
	var dueErr error
	for _, rec := range due {
		if dueErr = e.deliverJournalAuditLocked(rec); dueErr != nil {
			break // the next one would wait for the same log
		}
		e.noteJournalLocked(nil)
	}
	silent, err := e.settleOpenLocked(nil, "")
	if readErr != nil {
		e.journalReadErr = errors.Join(readErr, e.journalReadErr)
	}
	if dueErr != nil {
		e.noteJournalLocked(dueErr)
	}
	return errors.Join(silent, err, readErr, dueErr)
}

// A flush replaces all address blocks, including the ones an allow or
// an undo removed. It does not touch ranges or port policy.
func (req ActionRequest) touchesBlocks() bool {
	switch req.Operation {
	case "block", "unblock", "promote", "lift", "allow", "temp_allow", "flush":
		return true
	case "remove_allow":
		return req.UndoOf != ""
	}
	return false
}

// settleOpenLocked checks actions the next change could obscure, or every
// action on a maintenance tick. Only silence on the same target can hold
// up a change. A journal or saved state fault is returned separately.
func (e *Engine) settleOpenLocked(next *ActionRequest, evicted string) (silent, err error) {
	var targets []string
	if next != nil {
		targets = next.targets(evicted)
	}
	open, err := e.finishComparedLocked(func(rec JournalRecord) bool {
		switch {
		case next == nil:
			return true
		case next.Operation == "flush":
			return len(rec.Before.Blocked)+len(rec.After.Blocked) > 0 || rec.Request.Operation == "flush"
		case rec.Request.Operation == "flush":
			return next.touchesBlocks()
		case rulesetAction(rec.Request.Operation):
			return false
		}
		return slices.ContainsFunc(rec.Request.targets(rec.Evicted), func(t string) bool { return slices.Contains(targets, t) })
	})
	if len(open) == 0 {
		return nil, err
	}
	state, revision, readErr := e.savedRowsLocked()
	if readErr != nil {
		e.journalReadErr = readErr
		return nil, errors.Join(err, readErr)
	}
	index := indexJournalRows(state, open)
	live := e.liveSetsLocked(state)
	var faults, unanswered []error
	for _, rec := range open {
		if rec.Request.UndoOf != "" && revision == 0 {
			faults = append(faults, fmt.Errorf("%w: the saved state is missing", ErrActionStale))
			continue
		}
		rows := index.rows(rec)
		agree, liveErr := live.agree(rec, rows)
		if liveErr != nil {
			// A dump for an interrupted flush can fail on another
			// address family. Never turn it into a global hold.
			if next == nil || next.Operation != "flush" && rec.Request.Operation != "flush" {
				unanswered = append(unanswered, fmt.Errorf("%w: %s %s: %w", ErrActionUnknown, rec.Request.Operation, rec.Request.Target, liveErr))
			}
			continue
		}
		if agree {
			v := index.verdict(e, rec, rows, live.lease, live.now, live.wall)
			if saveErr := e.settleActionLocked(rec, v); saveErr != nil {
				faults = append(faults, saveErr)
			}
		}
	}
	if err = errors.Join(err, errors.Join(faults...)); err != nil {
		e.noteJournalLocked(err)
	}
	return errors.Join(unanswered...), err
}

// Index only the requested targets. A heartbeat can have many open
// records but should walk the saved block list just once.
type journalRowIndex struct {
	all     FirewallState
	targets map[string]*FirewallState
	summary *JournalSummary
}

func (idx *journalRowIndex) verdict(e *Engine, rec JournalRecord, rows FirewallState, lease, now, wall time.Time) (v journalVerdict) {
	if rec.Request.Operation == "flush" && rec.Summary != nil {
		if idx.summary == nil {
			idx.summary = summarizeBlocks(idx.all.Blocked)
		}
		v.phase, v.detail = rec.flushVerdict(idx.summary, lease)
	} else {
		v = e.journalVerdictLocked(rec, rows, lease, now, wall)
	}
	return v
}

func indexJournalRows(state FirewallState, open []JournalRecord) journalRowIndex {
	idx := journalRowIndex{all: state, targets: make(map[string]*FirewallState)}
	for _, rec := range open {
		if !summarized(rec.Request.Operation) {
			for _, target := range rec.Request.targets(rec.Evicted) {
				idx.targets[target] = &FirewallState{}
			}
		}
	}
	if len(idx.targets) == 0 {
		return idx
	}
	for _, row := range state.Blocked {
		if s := idx.targets[journalAddress(row.IP)]; s != nil {
			s.Blocked = append(s.Blocked, row)
		}
	}
	for _, row := range state.Allowed {
		if s := idx.targets[journalAddress(row.IP)]; s != nil {
			s.Allowed = append(s.Allowed, row)
		}
	}
	for _, row := range state.BlockedNet {
		if s := idx.targets["range "+journalSubnet(row.CIDR)]; s != nil {
			s.BlockedNet = append(s.BlockedNet, row)
		}
	}
	for _, row := range state.PortAllowed {
		if s := idx.targets[fmt.Sprintf("port %s:%d/%s", journalAddress(row.IP), row.Port, row.Proto)]; s != nil {
			s.PortAllowed = append(s.PortAllowed, row)
		}
	}
	return idx
}

func (idx journalRowIndex) rows(rec JournalRecord) FirewallState {
	if summarized(rec.Request.Operation) {
		return idx.all
	}
	keys := rec.Request.targets(rec.Evicted)
	rows := *idx.targets[keys[0]]
	if len(keys) == 2 && keys[0] != keys[1] {
		rows.Blocked = slices.Concat(rows.Blocked, idx.targets[keys[1]].Blocked)
		rows.Allowed = slices.Concat(rows.Allowed, idx.targets[keys[1]].Allowed)
	}
	return rows
}

// liveSets reads and indexes each kernel set at most once per pass.
// Use the same bounded sockets and lifetime proof as the admission probes.
type liveSets struct {
	e                *Engine
	now, lease, wall time.Time
	read             map[*nftables.Set]*liveSetRead
	nets             []SubnetEntry
	flush            func() (bool, error)
}

type liveSetRead struct {
	members              map[string]nftables.SetElement
	count                int
	want, actual         []addrRange
	before, after, lease time.Time
	err                  error
}

func (e *Engine) liveSetsLocked(state FirewallState) liveSets {
	now := e.expiryNow()
	live := liveSets{e: e, now: now, lease: e.leaseAtLocked(now), wall: e.wallNow(), read: make(map[*nftables.Set]*liveSetRead), nets: state.BlockedNet}
	// All interrupted flushes share one comparison of the complete sets.
	live.flush = sync.OnceValues(func() (bool, error) {
		return live.agreeBlocks(live.savedBlocks(state.Blocked))
	})
	return live
}

func (l liveSets) elements(set *nftables.Set) *liveSetRead {
	if got := l.read[set]; got != nil {
		return got
	}
	got := &liveSetRead{}
	l.read[set] = got
	var conn *nftables.Conn
	if l.e.liveBlockedDump == nil {
		conn, got.err = newLifecycleConn(l.e)
		if got.err != nil {
			return got
		}
	}
	l.e.leaseNowLocked()
	got.before = l.e.lease.at
	elements, err := l.e.blockSnapshotElementsLocked(conn, set)
	got.lease = l.e.leaseNowLocked()
	got.after = l.e.lease.at
	if err != nil {
		got.err = err
		return got
	}
	if set.Interval {
		state := FirewallState{BlockedNet: slices.Clone(l.nets)}
		l.e.overlayUnverifiedBlockActionsLocked(&state)
		v4, v6 := subnetIntervalElements(state.BlockedNet, set == l.e.setBlockedNet6, l.now, l.lease)
		if set == l.e.setBlockedNet6 {
			v4 = v6
		}
		got.want, got.actual = intervalRanges(v4), intervalRanges(elements)
		return got
	}
	got.count = len(elements)
	got.members = make(map[string]nftables.SetElement, got.count)
	for _, el := range elements {
		if ip, ok := blockSetIP(set, el.Key); ok {
			got.members[ip] = el
		}
	}
	return got
}

// holds looks one key up in the image of its set.
func (l liveSets) holds(set *nftables.Set, key []byte) (bool, error) {
	if set == nil {
		return false, errors.New("the firewall ruleset is not installed")
	}
	got := l.elements(set)
	_, found := got.members[net.IP(key).String()]
	return found, got.err
}

func (l liveSets) addressSets(ip string) (blocked, allowed *nftables.Set, key []byte, err error) {
	addr := net.ParseIP(ip)
	if addr == nil {
		return nil, nil, nil, fmt.Errorf("invalid IP: %s", ip)
	}
	if v4 := addr.To4(); v4 != nil {
		return l.e.setBlocked, l.e.setAllowed, v4, nil
	}
	return l.e.setBlocked6, l.e.setAllowed6, addr.To16(), nil
}

func (l liveSets) savedBlocks(rows []BlockedEntry) map[string]BlockedEntry {
	// Select the same row Apply would restore, while preserving all of
	// the original aliases for the journal comparison.
	blocks := make(map[string]BlockedEntry, len(rows))
	for _, row := range rows {
		if l.e.failedBlockActions[row.ActionID] {
			continue
		}
		row.Unverified = row.Unverified || l.e.unverifiedBlockActions[row.ActionID]
		ip := journalAddress(row.IP)
		if prev, ok := blocks[ip]; ok {
			row = preferLongerLivedBlock(prev, row)
		}
		blocks[ip] = row
	}
	return blocks
}

func (l liveSets) agree(rec JournalRecord, rows FirewallState) (bool, error) {
	switch rec.Request.Operation {
	case "configure_port_allow", "remove_port_allow":
		return true, nil // port allows reach the kernel with the next Apply
	case "block_subnet", "unblock_subnet":
		return l.agreeRange(rec.Request.Target)
	case "remove_allow":
		if rec.Request.UndoOf == "" { // an undo can swap the allow for a block
			return l.agreeAllow(rows.Allowed, rec.Request.Target)
		}
	case "flush":
		return l.flush()
	}
	blocks := l.savedBlocks(rows.Blocked)
	for _, ip := range rec.Request.targets(rec.Evicted) {
		set, _, _, err := l.addressSets(ip)
		if err != nil {
			return false, err
		}
		if set == nil {
			if l.e.setBlocked == nil {
				return false, errors.New("the firewall ruleset is not installed")
			}
			continue // without IPv6 rules the row has no element
		}
		got := l.elements(set)
		if got.err != nil {
			return false, got.err
		}
		row, want := blocks[ip]
		if !got.agreeBlock(ip, row, want) {
			return false, nil
		}
	}
	if rec.Request.UndoOf != "" {
		for _, ip := range rec.Request.targets(rec.Evicted) {
			if ok, err := l.agreeAllow(rows.Allowed, ip); !ok || err != nil {
				return false, err
			}
		}
		return true, nil
	}
	if allowAction(rec.Request.Operation) {
		return l.agreeAllow(rows.Allowed, rec.Request.Target)
	}
	return true, nil
}

func (got *liveSetRead) agreeBlock(ip string, row BlockedEntry, want bool) bool {
	el, present := got.members[ip]
	if !want || row.Unverified || !row.ExpiresAt.IsZero() && !row.ExpiresAt.After(got.lease) {
		return !present
	}
	snap := blockSnapshot{at: got.lease, elapsed: got.after}
	return snap.proves(row, blockObservation{el: el, before: got.before, after: got.after}, present)
}

func (l liveSets) agreeAllow(rows []AllowedEntry, target string) (bool, error) {
	if l.e.setAllowed == nil {
		return false, errors.New("allowed set unavailable")
	}
	set := l.e.setAllowed
	if net.ParseIP(target).To4() == nil {
		set = l.e.setAllowed6
		if set == nil {
			return true, nil
		}
	}
	got := l.elements(set)
	ip := journalAddress(target)
	_, present := got.members[ip]
	want := slices.ContainsFunc(rows, func(row AllowedEntry) bool {
		return journalAddress(row.IP) == ip && (row.ExpiresAt.IsZero() || row.ExpiresAt.After(l.wall))
	})
	return present == want, got.err
}

func (l liveSets) agreeBlocks(blocks map[string]BlockedEntry) (bool, error) {
	if l.e.setBlocked == nil {
		return false, errors.New("blocked set unavailable")
	}
	for _, set := range []*nftables.Set{l.e.setBlocked, l.e.setBlocked6} {
		if set == nil {
			continue
		}
		got := l.elements(set)
		if got.err != nil {
			return false, got.err
		}
		n := 0
		for ip, row := range blocks {
			if (net.ParseIP(ip).To4() != nil) != (set == l.e.setBlocked) {
				continue
			}
			if !got.agreeBlock(ip, row, true) {
				return false, nil
			}
			if _, live := got.members[ip]; live {
				n++
			}
		}
		if n != got.count {
			return false, nil
		}
	}
	return true, nil
}

func (l liveSets) agreeRange(cidr string) (bool, error) {
	prefix, ok := subnetPrefix(journalSubnet(cidr))
	if !ok {
		return false, fmt.Errorf("invalid subnet %q", cidr)
	}
	if l.e.setBlockedNet == nil {
		return false, errors.New("blocked subnet set unavailable")
	}
	set := l.e.setBlockedNet
	if prefix.Addr().Is6() {
		set = l.e.setBlockedNet6
		if set == nil {
			return true, nil
		}
	}
	got := l.elements(set)
	if got.err != nil {
		return false, got.err
	}
	// Removing a range can leave part of it covered by another row.
	// Compare exactly the portions inside this target, ignoring neighbours.
	target := prefixRange(prefix)
	clip := func(ranges []addrRange) []addrRange {
		start, _ := slices.BinarySearchFunc(ranges, target.lo, func(r addrRange, lo netip.Addr) int { return r.hi.Compare(lo) })
		var out []addrRange
		for _, r := range ranges[start:] {
			if target.hi.Less(r.lo) {
				break
			}
			if r.lo.Less(target.lo) {
				r.lo = target.lo
			}
			if target.hi.Less(r.hi) {
				r.hi = target.hi
			}
			out = append(out, r)
		}
		return out
	}
	return slices.Equal(clip(got.actual), clip(got.want)), nil
}
