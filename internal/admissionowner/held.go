package admissionowner

import (
	"fmt"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// heldEvery spaces bounded held checks. Each batch gets two answered
// calls before the ledger advances to the next batch.
const heldEvery = time.Minute

// exemptRangeReason begins the firewall audit reason of a range lifted
// because a list the range guards read came to cover it. The reason ends
// with that list, as the lookup names it.
const exemptRangeReason = "exempt range"

// observeHeld asks the firewall, at most once every heldEvery and only
// while the ledger counts a verified block, whether each such block is
// still held, and hands the answer to the ledger. A block two consecutive
// answers no longer hold left early (an operator unblock, undo or flush,
// or a lost kernel element): the ledger marks it gone and stops counting
// its slot. A fault marks nothing and waits for the next
// check; like eviction cleanup it never fails the turn.
func (o *Owner) observeHeld() error {
	if !o.mayRetire() || monoNow().Before(o.heldAt) {
		return nil
	}
	asked, err := o.ledger.HeldEffects(firewall.MaxHeldBlockActions)
	if err == nil && len(asked) == 0 {
		o.heldAt = time.Time{}
		o.liftExempt(nil, nil)
		return nil
	}
	o.heldAt = monoNow().Add(heldEvery)
	if err != nil {
		return err
	}
	engine := o.opts.Blocks()
	if engine == nil {
		return nil
	}
	actions := make([]firewall.BlockAction, len(asked))
	for i, h := range asked {
		actions[i] = blockAction(h.Action, h.Target)
	}
	held, err := engine.HeldBlockActions(actions)
	if err != nil {
		return fmt.Errorf("checking held blocks: %w", err)
	}
	// The ledger refuses a short answer whole.
	gone, err := o.ledger.ObserveHeld(asked, held)
	for _, h := range gone {
		// An element lost outside CSM leaves its row behind. Retire it as
		// an evicted victim's row, so a firewall reload cannot restore what
		// the ledger no longer counts.
		o.queueEvicted(blockAction(h.Action, h.Target))
	}
	if len(gone) > 0 {
		// Do not leave restorable rows waiting for the next held check.
		// Cleanup retains failures and schedules its own retry.
		_ = o.retireEvicted()
	}
	if len(held) == len(asked) {
		o.liftExempt(actions, held)
	}
	return err
}

// liftExempt lifts, while execution is live, each range the firewall
// still holds that the lookup refusing new ranges now covers, as when a
// DoS-exempt or verified bot list grows. The next two held checks find it
// gone and free its slots; the address blocks it replaced stay released.
// Nothing is queued: each check decides again, so a fault, a restart or a
// list that shrinks needs no cleanup.
func (o *Owner) liftExempt(actions []firewall.BlockAction, held []bool) {
	// A lift takes one audit reason, and each names its list.
	var reasons []string
	byReason := make(map[string][]firewall.BlockAction)
	if o.mayExecute() && o.opts.Collateral != nil {
		for i, row := range actions {
			if !held[i] || !row.Net.IsValid() {
				continue
			}
			if list, hit := o.opts.Collateral(row.Net); hit {
				reason := exemptRangeReason + ": " + list
				if byReason[reason] == nil {
					reasons = append(reasons, reason)
				}
				byReason[reason] = append(byReason[reason], row)
			}
		}
	}
	// A held check can name more than one lift batch. Try each once so
	// unread IPv6 ranges cannot starve later rows. Only the next held
	// check retries, and a later success must not hide an earlier fault.
	var firstErr error
	var deferred bool
	for _, reason := range reasons {
		for batch := range slices.Chunk(byReason[reason], firewall.MaxBlockBatchMembers) {
			var wait retryBackoff
			var fault error
			if _, tried := o.liftRows(&batch, &fault, &wait, reason, "lifting exempt ranges"); !tried {
				deferred = true
			} else if firstErr == nil {
				firstErr = fault
			}
		}
	}
	if deferred && firstErr == nil {
		return // Keep the previous fault until every batch has answered.
	}
	if firstErr != o.exemptErr {
		o.exemptErr = firstErr
		o.refreshStatus()
	}
}
