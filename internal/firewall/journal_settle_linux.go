//go:build linux

package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/google/nftables"
)

// CompareOpenActions reads the outcome of every open action from the raw
// saved rows. It writes nothing: the outcome is true only once an Apply has
// made the kernel match those rows. Call it before anything moves them.
func (e *Engine) CompareOpenActions() (*JournalSettlement, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.journal == nil || e.lifecycle != nil {
		return nil, nil
	}
	open, err := e.journal.OpenFirewallActions()
	if err != nil || len(open) == 0 {
		return nil, err
	}
	if resumeErr := e.resumeLeaseLocked(); resumeErr != nil {
		e.leaseResumed = false // Apply tries again and reports it
	}
	state, _, readErr := readClockResetState(e.statePath, "state.json")
	now := e.expiryNow()
	s := &JournalSettlement{verdicts: make(map[string]journalVerdict, len(open))}
	for _, rec := range open {
		v := journalVerdict{JournalSuperseded, "the saved rows could not be read"}
		if readErr == nil || rulesetAction(rec.Request.Operation) {
			v.phase, v.detail = rec.verdict(state, e.leaseAtLocked(now), now)
		}
		s.verdicts[rec.Request.ID] = v
	}
	return s, nil
}

// FinishOpenActions records the outcomes s holds, after an Apply succeeded.
// It also closes older rebuilds of the ruleset, which that Apply replaced.
// An action s does not know stays open.
func (e *Engine) FinishOpenActions(s *JournalSettlement) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.journal == nil || e.lifecycle != nil {
		return nil
	}
	e.openActions = true // until every action below is closed
	open, err := e.journal.OpenFirewallActions()
	if err != nil {
		e.noteJournalLocked(err)
		return err
	}
	left := false
	var errs []error
	for _, rec := range open {
		var v journalVerdict
		known := false
		if s != nil {
			v, known = s.verdicts[rec.Request.ID]
		}
		if !known {
			if !rulesetAction(rec.Request.Operation) {
				left = true
				continue
			}
			v.phase, v.detail = rec.verdict(FirewallState{}, time.Time{}, time.Time{})
		}
		errs = append(errs, e.settleActionLocked(rec, v))
	}
	err = errors.Join(errs...)
	e.openActions = left || err != nil
	return err
}

// settleActionLocked closes an open action and delivers its audit.
func (e *Engine) settleActionLocked(rec JournalRecord, v journalVerdict) error {
	closed, err := e.journal.FinishFirewallAction(rec.Request.ID, v.phase, v.detail, time.Now(), nil)
	if err == nil {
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

// SettleOpenActions closes, while the firewall runs, each open action whose
// saved rows and live element agree, then sends the audits still due. One
// the kernel does not answer for stays open and holds back nothing else.
func (e *Engine) SettleOpenActions() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.journal == nil || e.lifecycle != nil {
		return nil
	}
	silent, err := e.settleOpenLocked(func(JournalRecord) bool { return true })
	due, dueErr := e.journal.UndeliveredFirewallActions()
	for _, rec := range due {
		if dueErr = e.deliverJournalAuditLocked(rec); dueErr != nil {
			break // the next one would wait for the same log
		}
		e.noteJournalLocked(nil)
	}
	if dueErr != nil {
		e.noteJournalLocked(dueErr)
	}
	return errors.Join(silent, err, dueErr)
}

// settleOpenLocked settles the open actions pick selects. silent is the
// kernel's failure to answer, err a fault of the journal or the saved rows.
func (e *Engine) settleOpenLocked(pick func(JournalRecord) bool) (silent, err error) {
	open, err := e.journal.OpenFirewallActions()
	if err != nil {
		return nil, err
	}
	e.openActions = len(open) > 0
	open = slices.DeleteFunc(open, func(rec JournalRecord) bool {
		return rulesetAction(rec.Request.Operation) || !pick(rec) // only an Apply settles an Apply
	})
	if len(open) == 0 {
		return nil, nil
	}
	state, _, err := readClockResetState(e.statePath, "state.json")
	if err != nil {
		return nil, err
	}
	now := e.expiryNow()
	live := liveSets{e: e, now: now, lease: e.leaseAtLocked(now), read: map[string]liveSetRead{}}
	for _, rec := range open {
		agree, liveErr := live.agree(state, rec)
		if liveErr != nil {
			silent = errors.Join(silent, fmt.Errorf("%w: %s %s: %w", ErrActionUnknown, rec.Request.Operation, rec.Request.Target, liveErr))
			continue
		}
		if agree {
			var v journalVerdict
			v.phase, v.detail = rec.verdict(state, live.lease, now)
			err = errors.Join(err, e.settleActionLocked(rec, v))
		}
	}
	return silent, err
}

// liveSets reads each kernel set at most once for one settling pass.
type liveSets struct {
	e          *Engine
	now, lease time.Time
	read       map[string]liveSetRead
}

type liveSetRead struct {
	elements []nftables.SetElement
	err      error
}

func (l liveSets) elements(set *nftables.Set) ([]nftables.SetElement, error) {
	got, ok := l.read[set.Name]
	if !ok {
		if l.e.conn == nil && l.e.liveBlockedDump == nil {
			got.err = errors.New("nftables connection unavailable")
		} else {
			got.elements, got.err = l.e.dumpBlockedSetLocked(set)
		}
		l.read[set.Name] = got
	}
	return got.elements, got.err
}

// agree reports whether the kernel holds what the saved rows say about the
// target of rec.
func (l liveSets) agree(state FirewallState, rec JournalRecord) (bool, error) {
	if l.e.setBlocked == nil || l.e.setBlockedNet == nil || l.e.setAllowed == nil {
		return false, errors.New("the firewall ruleset is not installed")
	}
	blocks := map[string]bool{}
	for _, row := range state.Blocked {
		if !row.Unverified && (row.ExpiresAt.IsZero() || row.ExpiresAt.After(l.lease)) {
			blocks[journalAddress(row.IP)] = true
		}
	}
	switch rec.Request.Operation {
	case "configure_port_allow", "remove_port_allow":
		return true, nil // port allows reach the kernel with the next Apply
	case "block_subnet", "unblock_subnet":
		return l.agreeRange(state, rec.Request.Target)
	case "flush":
		return l.agreeBlocks(blocks)
	}
	for _, ip := range []string{rec.Request.Target, rec.Evicted} {
		if ip == "" {
			continue
		}
		if ok, err := l.agreeAddress(l.e.setBlocked, l.e.setBlocked6, ip, blocks[journalAddress(ip)]); !ok || err != nil {
			return false, err
		}
	}
	switch rec.Request.Operation {
	case "allow", "temp_allow", "remove_allow":
		allowed := slices.ContainsFunc(state.Allowed, func(row AllowedEntry) bool {
			return journalAddress(row.IP) == journalAddress(rec.Request.Target) && (row.ExpiresAt.IsZero() || row.ExpiresAt.After(l.now))
		})
		return l.agreeAddress(l.e.setAllowed, l.e.setAllowed6, rec.Request.Target, allowed)
	}
	return true, nil
}

func (l liveSets) agreeAddress(v4, v6 *nftables.Set, ip string, want bool) (bool, error) {
	parsed := net.ParseIP(ip)
	set, key := v6, []byte(parsed.To16())
	if ip4 := parsed.To4(); ip4 != nil {
		set, key = v4, ip4
	}
	if set == nil || key == nil {
		return true, nil // without IPv6 rules the row has no element
	}
	elements, err := l.elements(set)
	return err == nil && want == slices.ContainsFunc(elements, func(el nftables.SetElement) bool { return bytes.Equal(el.Key, key) }), err
}

func (l liveSets) agreeBlocks(want map[string]bool) (bool, error) {
	live := 0
	for _, set := range []*nftables.Set{l.e.setBlocked, l.e.setBlocked6} {
		if set == nil {
			continue
		}
		elements, err := l.elements(set)
		if err != nil {
			return false, err
		}
		for _, el := range elements {
			if ip, ok := setElementIPString(el.Key); !ok || !want[ip] {
				return false, nil
			}
			live++
		}
	}
	if l.e.setBlocked6 == nil {
		for ip := range want {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
				delete(want, ip)
			}
		}
	}
	return live == len(want), nil
}

func (l liveSets) agreeRange(state FirewallState, cidr string) (bool, error) {
	prefix, ok := subnetPrefix(cidr)
	if !ok {
		return true, nil
	}
	set := l.e.setBlockedNet
	want, want6 := subnetIntervalElements(state.BlockedNet, true, l.now, l.lease)
	if prefix.Addr().Is6() {
		set, want = l.e.setBlockedNet6, want6
	}
	if set == nil {
		return true, nil
	}
	elements, err := l.elements(set)
	return err == nil && rangesCover(intervalRanges(elements), prefix) == rangesCover(intervalRanges(want), prefix), err
}
