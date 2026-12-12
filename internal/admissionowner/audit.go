package admissionowner

import (
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/queuehealth"
)

const (
	// auditBatchesPerRun bounds the writes one delivery makes, so a
	// backlog cannot hold the owner goroutine.
	auditBatchesPerRun = 16
	// deliveryLag is how long pending work may go without progress before
	// its queue reports a stall.
	deliveryLag = time.Minute
)

// auditBatch bounds the rows one durable write carries; deliveryNow dates
// delivery progress. Tests shrink the one and move the other.
var (
	auditBatch  = 64
	deliveryNow = time.Now
)

// deliverAudit writes pending audit rows to the action log, a batch at a
// time with one durable write each, and acknowledges each row by its ID
// and time only after its write. A failed or
// unacknowledged write acknowledges nothing: the rows are written again,
// with the same identity, and readers drop the copy. Rows this process wrote
// whose consumers then failed are not written again before their ack, so a
// long consumer outage cannot flood the action log; a restart writes them
// once more.
func (o *Owner) deliverAudit() (err error) {
	defer func() { o.noteAuditError(err) }()
	for range auditBatchesPerRun {
		rows, err := o.ledger.PendingAudit(auditBatch)
		if err != nil {
			return err
		}
		o.audit.Observe(deliveryNow(), len(rows), o.auditAcked)
		if len(rows) == 0 {
			return nil
		}
		records := make([]actionlog.Record, 0, len(rows))
		acks := make([]admission.AuditAck, len(rows))
		for i, r := range rows {
			acks[i] = r.Ack()
			if !o.auditWritten[auditKeyOf(acks[i])] {
				records = appendAuditRecords(records, r)
			}
		}
		if len(records) > 0 {
			if err = o.opts.WriteAudit(records); err != nil {
				return err
			}
			if o.auditWritten == nil {
				o.auditWritten = make(map[auditKey]bool, len(acks))
			}
			for _, a := range acks {
				o.auditWritten[auditKeyOf(a)] = true
			}
		}
		if err = o.consumeApplied(rows); err != nil {
			return err
		}
		if err = o.ledger.AckAudit(acks); err != nil {
			return err
		}
		// New rows can sort before a failed batch and displace its written
		// rows. Keep their write receipts until their own acknowledgements.
		for _, a := range acks {
			delete(o.auditWritten, auditKeyOf(a))
		}
		o.auditAcked += uint64(len(rows))
	}
	return nil
}

// auditKey names one audit row as its ack does: its identity and its time,
// which tells a re-minted attempt's rows apart.
type auditKey struct {
	id admission.AuditID
	at int64
}

func auditKeyOf(a admission.AuditAck) auditKey {
	return auditKey{id: a.ID, at: a.At.UnixNano()}
}

// noteAuditError keeps the last delivery failure for status. Delivery runs
// every second and status reads the whole ledger on its own timer, so only a
// change is published, on a copy of the cached status.
func (o *Owner) noteAuditError(err error) {
	if errorText(err) == errorText(o.auditErr) {
		o.auditErr = err
		return
	}
	o.auditErr = err
	previous := o.current.Load()
	if previous == nil || previous.Owner == nil {
		return
	}
	snapshot, owner := *previous, *previous.Owner
	owner.AuditError = errorText(err)
	snapshot.Owner = &owner
	o.current.Store(&snapshot)
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// consumeApplied hands the applied block rows among rows, an address's or
// a range's, to the configured consumer. Only a verified block reaches it:
// reservations, executions, failures, unknown outcomes and other kinds
// never mark a target blocked.
func (o *Owner) consumeApplied(rows []admission.AuditRow) error {
	if o.opts.Applied == nil {
		return nil
	}
	var applied []admission.AuditRow
	for _, r := range rows {
		if executesKind(r.Kind) && r.State == admission.StateVerified && r.Disposition == admission.DispositionApplied {
			applied = append(applied, r)
		}
	}
	if len(applied) == 0 {
		return nil
	}
	return o.opts.Applied(applied)
}

// A lift batch of even the longest IPv6 keys fits the action log's
// bounded reason. Keep the transition in the low 32 bits and number
// continuation records above it so retry deduplication retains each part.
func appendAuditRecords(records []actionlog.Record, r admission.AuditRow) []actionlog.Record {
	result := r.State.String()
	if r.Disposition != 0 {
		result = r.Disposition.String()
	}
	reason := r.Lane.String() + " lane, expires " + r.ExpiresAt.UTC().Format(time.RFC3339)
	record := actionlog.Record{
		Timestamp: r.At, Op: "respond.block_ip", Action: r.Kind.String(), Actor: actionlog.Daemon,
		FindingID: r.FindingID, ActionID: string(r.Attempt.ID), ActionVersion: uint64(r.Transition),
		Target: r.Target.Key(), Reason: reason, Result: actionlog.Result(result),
	}
	if len(r.Replaced) == 0 {
		return append(records, record)
	}
	for part := uint64(0); len(r.Replaced) > 0; part++ {
		n := min(len(r.Replaced), firewall.MaxBlockBatchMembers)
		keys := make([]string, n)
		for i, target := range r.Replaced[:n] {
			keys[i] = target.Key()
		}
		record.ActionVersion = part<<32 | uint64(r.Transition)
		record.Reason = reason
		if part > 0 {
			record.Reason += ", continued"
		}
		record.Reason += ", replaced " + strings.Join(keys, " ")
		records = append(records, record)
		r.Replaced = r.Replaced[n:]
	}
	return records
}

// QueueStatuses reports the owner's deliveries through queue health, which
// does not depend on the ledger being writable. An executing owner also
// reports its verdict jobs.
func (o *Owner) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	out := map[string]queuehealth.Status{"audit": o.audit.Snapshot(now), "notices": o.notices.queue.Snapshot(now)}
	if o.verdictQueue != nil {
		out["verdicts"] = o.verdictQueue.Snapshot(now)
	}
	return out
}

// AdmissionBlockOwnership reads the ledger before the consumer queue. Delivery
// enqueues before it acknowledges the audit row, and cannot finish recording
// the block while the calling scan holds the tracker lock.
func (o *Owner) AdmissionBlockOwnership(rows map[string]firewall.BlockedEntry, pending, local map[string]bool) error {
	var err error
	if o.opts.DB != nil {
		err = o.opts.DB.AdmissionBlockOwnership(rows, pending, local)
	}
	if o.opts.QueuedCentralBlocks != nil {
		o.opts.QueuedCentralBlocks(rows, pending)
		for ip := range local {
			delete(pending, ip)
		}
	}
	return err
}
