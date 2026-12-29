package daemon

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/store"
)

// loadAppliedState lets tests act between the state read and the threat write.
var loadAppliedState = firewall.LoadState

// incidentsReady is the correlator once it exists. Admission starts first and
// must not build it: without the firewall it would never block.
var incidentsReady atomic.Pointer[incident.Correlator]

var errIncidentsStarting = errors.New("incident tracking is still starting")

// deliverAppliedBlocks hands verified blocks to their consumers. Incidents
// settle from the rows themselves, as a lifted block still counts as placed.
// Until they can, the outbox keeps the rows.
func (d *Daemon) deliverAppliedBlocks(rows []admission.AuditRow) error {
	c := incidentsReady.Load()
	if c == nil {
		return errIncidentsStarting
	}
	var blocks []incident.AppliedBlock
	for _, r := range rows {
		if addr, ok := r.Target.Addr(); ok {
			blocks = append(blocks, incident.AppliedBlock{IP: addr.String(), Roots: r.Roots, At: r.At, ExpiresAt: r.ExpiresAt, CustomerTTL: r.CustomerTTL})
		}
	}
	if !c.BlocksApplied(blocks) {
		return errors.New("incident block settlement pending")
	}
	return d.consumeAppliedBlocks(rows)
}

// consumeAppliedBlocks consumes verified outcomes before their audit ack.
// A failed state read is not proof of removal; leave the outbox pending.
// The threat rows are chosen from a state read under the threat writer lock,
// so an unblock that removes the firewall row after that read waits for the
// batch to commit and then removes what it wrote.
func (d *Daemon) consumeAppliedBlocks(rows []admission.AuditRow) error {
	if !slices.ContainsFunc(rows, func(r admission.AuditRow) bool { return r.Kind == admission.KindBlockIP }) {
		blocks, err := d.standingAppliedBlocks(rows)
		if err != nil {
			return err
		}
		return d.enqueueAppliedBlocks(blocks)
	}
	// A destination the daemon has not opened cannot record the block, and
	// acknowledging the rows now would lose their evidence for good.
	tdb, adb := checks.GetThreatDB(), attackdb.Global()
	switch {
	case tdb == nil:
		return errors.New("the threat database is not open yet")
	case adb == nil:
		return errors.New("the attack database is not open yet")
	}
	var readErr error
	var standing []checks.AdmissionBlock
	writeErr := tdb.AddTemporaryBatchFrom(func() []store.PermanentBlockEntry {
		standing, readErr = d.standingAppliedBlocks(rows)
		entries := make([]store.PermanentBlockEntry, 0, len(standing))
		for _, b := range standing {
			// The threat database holds addresses; a range is recorded only
			// where the legacy subnet writer records its own.
			if b.CIDR == "" {
				entries = append(entries, store.PermanentBlockEntry{IP: b.IP, Reason: b.Reason, ExpiresAt: b.ExpiresAt})
			}
		}
		return entries
	})
	if readErr != nil {
		return readErr
	}
	// The attack database records that the block applied, as the legacy
	// path marks it at block time: a block removed or expired before
	// delivery is still marked, and the mark does not wait for the threat
	// store.
	for _, r := range rows {
		if addr, ok := r.Target.Addr(); ok {
			adb.MarkBlocked(addr.String())
		}
	}
	if writeErr != nil {
		return fmt.Errorf("recording applied threat batch: %w", writeErr)
	}
	return d.enqueueAppliedBlocks(standing)
}

func (d *Daemon) enqueueAppliedBlocks(blocks []checks.AdmissionBlock) error {
	if !d.appliedBlocks.add(blocks) {
		return errors.New("the applied-block consumer is full or stopped")
	}
	return nil
}

// standingAppliedBlocks returns each row whose action's verified firewall
// row still stands at the row's address or prefix and expiry, as that row
// records it. A range carries its prefix and no address.
func (d *Daemon) standingAppliedBlocks(rows []admission.AuditRow) ([]checks.AdmissionBlock, error) {
	verifiedAt := time.Now()
	state, err := loadAppliedState(d.currentCfg().StatePath)
	if err != nil {
		return nil, fmt.Errorf("reading verified firewall state for applied blocks: %w", err)
	}
	standing := make(map[string]firewall.BlockedEntry)
	nets := make(map[string]firewall.SubnetEntry)
	if state != nil {
		for _, b := range state.Blocked {
			if b.ActionID != "" {
				standing[b.ActionID] = b
			}
		}
		for _, n := range state.BlockedNet {
			if n.ActionID != "" {
				nets[n.ActionID] = n
			}
		}
	}
	var blocks []checks.AdmissionBlock
	for _, r := range rows {
		addr, ok := r.Target.Addr()
		if !ok {
			n, exists := nets[string(r.Attempt.ID)]
			prefix, parseErr := netip.ParsePrefix(n.CIDR)
			if exists && parseErr == nil && prefix.Masked() == r.Target.Prefix() && n.ExpiresAt.Equal(r.ExpiresAt) {
				blocks = append(blocks, checks.AdmissionBlock{
					CIDR: r.Target.Prefix().String(), ActionID: n.ActionID, Reason: n.Reason,
					Check: r.Check, FindingID: r.FindingID, VerifiedAt: verifiedAt,
					BlockedAt: n.BlockedAt, ExpiresAt: n.ExpiresAt,
				})
			}
			continue
		}
		ip := addr.String()
		b, exists := standing[string(r.Attempt.ID)]
		standingAddr, parseErr := netip.ParseAddr(b.IP)
		if exists && parseErr == nil && standingAddr.Unmap() == addr && b.ExpiresAt.Equal(r.ExpiresAt) {
			blocks = append(blocks, checks.AdmissionBlock{IP: ip, ActionID: b.ActionID, Reason: b.Reason, Check: r.Check, FindingID: r.FindingID, CentralOnly: r.CentralOnly, BlockedAt: b.BlockedAt, ExpiresAt: b.ExpiresAt})
		}
	}
	return blocks, nil
}

// appliedBlockQueue hands applied admission blocks to the legacy consumers
// (tracker row, permanent-block strike, the auto_block finding) in order, on
// a daemon goroutine: the tracker's lock can be held for a whole scan, and
// the admission owner must not wait for it. Local claims of central-only
// blocks share the queue, so each follows the rows delivered before it.
// Delivery is best effort: work still queued when the daemon stops is not
// recorded there.
type appliedBlockQueue struct {
	mu      sync.Mutex
	pending []appliedWork
	// recording is the work the worker took and has not yet recorded.
	recording []appliedWork
	queued    int
	wake      chan struct{}
	stopped   bool
}

// appliedWork is one delivered batch of applied blocks or of claims.
type appliedWork struct {
	blocks []checks.AdmissionBlock
	claims []admission.BlockClaim
}

// push copies adjacent deliveries of the same kind into one tracker batch.
func (q *appliedBlockQueue) push(w appliedWork) bool {
	n := len(w.blocks) + len(w.claims)
	q.mu.Lock()
	defer q.mu.Unlock()
	if n == 0 {
		return true
	}
	if q.stopped || n > int(admission.MaxAuditSlots)-q.queued {
		return false
	}
	if len(q.pending) == 0 || (q.pending[len(q.pending)-1].blocks == nil) != (w.blocks == nil) {
		q.pending = append(q.pending, appliedWork{})
	}
	tail := &q.pending[len(q.pending)-1]
	tail.blocks = append(tail.blocks, w.blocks...)
	tail.claims = append(tail.claims, w.claims...)
	q.queued += n
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// add never waits for consumers. A full or stopped queue refuses the batch,
// which leaves the durable audit delivery unacknowledged, so the owner
// retries it and the next start redelivers what shutdown left. Shutdown
// discards only work already queued.
func (q *appliedBlockQueue) add(blocks []checks.AdmissionBlock) bool {
	return q.push(appliedWork{blocks: blocks})
}

// addClaims queues local claims behind the blocks already delivered. A
// refused notice is lost: the ledger has counted the claim, and the legacy
// tracker keeps the block central-only until it ends.
func (q *appliedBlockQueue) addClaims(claims []admission.BlockClaim) bool {
	return q.push(appliedWork{claims: claims})
}

// serve records queued blocks until stop closes.
func (q *appliedBlockQueue) serve(d *Daemon, stop <-chan struct{}) {
	defer func() {
		q.mu.Lock()
		q.stopped, q.pending, q.recording, q.queued = true, nil, nil, 0
		q.mu.Unlock()
	}()
	for {
		select {
		case <-stop:
			return
		default:
		}
		q.mu.Lock()
		work := q.pending
		q.pending, q.queued, q.recording = nil, 0, work
		q.mu.Unlock()
		for _, w := range work {
			var findings []alert.Finding
			if len(w.claims) > 0 {
				checks.RecordAdmissionClaims(d.currentCfg(), w.claims)
			} else {
				findings = checks.RecordAdmissionBlocks(d.currentCfg(), w.blocks)
			}
			q.mu.Lock()
			q.recording[0] = appliedWork{}
			q.recording = q.recording[1:]
			q.mu.Unlock()
			d.recordAppliedBlocks(findings)
			select {
			case <-stop:
				return
			default:
			}
		}
		select {
		case <-q.wake:
		case <-stop:
			return
		}
	}
}

// centralPending includes the batch the worker took off the queue before
// it acquired the tracker lock. Both slices are stable under the queue lock.
func (q *appliedBlockQueue) centralPending(rows map[string]firewall.BlockedEntry, pending map[string]bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, work := range [][]appliedWork{q.pending, q.recording} {
		for _, w := range work {
			for _, b := range w.blocks {
				if e, ok := rows[b.IP]; ok && b.CentralOnly && e.ActionID == b.ActionID && e.BlockedAt.Equal(b.BlockedAt) && e.ExpiresAt.Equal(b.ExpiresAt) {
					pending[b.IP] = true
				}
			}
		}
	}
}
