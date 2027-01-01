package store

import (
	"errors"
	"math"
	"net/netip"
	"sort"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

var (
	queueStateKey    = []byte("queue")
	queueCountersKey = []byte("counters")
	scheduleStateKey = []byte("schedule")
	ingressStateKey  = []byte("ingress")
)

func initializeQueueState(b *bolt.Bucket) error {
	for _, rec := range []struct {
		key   []byte
		value interface{ MarshalBinary() ([]byte, error) }
	}{
		{queueStateKey, admission.QueueState{}},
		{queueCountersKey, admission.QueueCounters{}},
		{scheduleStateKey, admission.ScheduleState{}},
		{ingressStateKey, admission.IngressState{}},
	} {
		data, err := rec.value.MarshalBinary()
		if err != nil {
			return err
		}
		if err = b.Put(rec.key, data); err != nil {
			return err
		}
	}
	return nil
}

// upgradeLedgerToSchemaTwo adds the queue buckets to a schema 1 ledger
// inside the opening transaction. Every live candidate gets an unassessed
// entry holding a general position; the first current reading assesses and
// places it. A damaged candidate or attempt history refuses the upgrade,
// and the transaction leaves the schema 1 ledger exactly as it was. The
// upgrade that completes the chain records the schema.
func upgradeLedgerToSchemaTwo(tx *bolt.Tx) error {
	for _, name := range admissionQueueBuckets {
		if _, err := tx.CreateBucket([]byte(name)); err != nil {
			return err
		}
	}
	queue := tx.Bucket([]byte(admissionQueueBucket))
	live := 0
	var nextSweep time.Time
	err := tx.Bucket([]byte(admissionCandidatesBucket)).ForEach(func(k, v []byte) error {
		c, err := admission.UnmarshalCandidate(v)
		if err != nil {
			return err
		}
		if id, _ := c.ID(); string(id) != string(k) {
			return admission.ErrCorruptRecord
		}
		if c.State.Terminal() {
			return nil
		}
		// The queue reads a live candidate's attempt history on every walk,
		// so the upgrade proves it now rather than commit an unusable queue.
		if c.Attempts > 0 {
			if _, err = currentAttempt(tx, c); err != nil {
				return err
			}
		}
		live++
		if c.State == admission.StateQueued && (nextSweep.IsZero() || c.FirstQueued.Before(nextSweep)) {
			nextSweep = c.FirstQueued
		}
		// Eligibility is unknown until a current reading. Every imported
		// candidate must fit the general partition without borrowing reserve.
		if live > admission.PartitionGeneral.DurableCapacity() {
			return refusal(admission.ReasonQueueOverflow, "legacy queue exceeds unassessed capacity")
		}
		data, err := admission.QueueEntry{Partition: admission.PartitionGeneral}.MarshalBinary()
		if err != nil {
			return err
		}
		return queue.Put(k, data)
	})
	if err != nil {
		return err
	}
	if err := initializeQueueState(tx.Bucket([]byte(admissionQueueStateBucket))); err != nil {
		return err
	}
	// Unassessed queued work is due at the first current reading, even if
	// an arrival reaches the ledger before an explicit recovery sweep.
	return putQueueState(tx, admission.QueueState{NextSweep: nextSweep})
}

func loadQueueState(tx *bolt.Tx) (admission.QueueState, error) {
	raw := tx.Bucket([]byte(admissionQueueStateBucket)).Get(queueStateKey)
	if raw == nil {
		return admission.QueueState{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalQueueState(raw)
}

func loadQueueCounters(tx *bolt.Tx) (admission.QueueCounters, error) {
	raw := tx.Bucket([]byte(admissionQueueStateBucket)).Get(queueCountersKey)
	if raw == nil {
		return admission.QueueCounters{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalQueueCounters(raw)
}

// loadQueueEntry loads the entry of a live candidate. A live candidate
// without one, or an entry without its candidate, is a damaged ledger.
func loadQueueEntry(tx *bolt.Tx, id admission.CandidateID) (admission.QueueEntry, error) {
	raw := tx.Bucket([]byte(admissionQueueBucket)).Get([]byte(id))
	if raw == nil {
		return admission.QueueEntry{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalQueueEntry(raw)
}

func putQueueState(tx *bolt.Tx, s admission.QueueState) error {
	data, err := s.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionQueueStateBucket)).Put(queueStateKey, data)
}

func putQueueCounters(tx *bolt.Tx, q admission.QueueCounters) error {
	data, err := q.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionQueueStateBucket)).Put(queueCountersKey, data)
}

func putQueueEntry(tx *bolt.Tx, id admission.CandidateID, q admission.QueueEntry) error {
	data, err := q.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionQueueBucket)).Put([]byte(id), data)
}

// queueTx is the queue bookkeeping of one write transaction. State and
// counters load once, the view is built on first use, and flush writes back
// what changed, so every queue change commits with the candidate records it
// depends on.
type queueTx struct {
	tx       *bolt.Tx
	reg      *admission.Registry
	inv      *admission.Inventory
	now      time.Time
	state    admission.QueueState
	counters admission.QueueCounters
	view     *admission.QueueView
	// seq orders the arrivals decided in this transaction.
	seq                     uint64
	stateDirty, countsDirty bool
	// storage is loaded on first use; flush trims its rings and writes it
	// back if it changed.
	storage                     admission.StorageState
	storageLoaded, storageDirty bool
	// outcomes are the events this transaction counts into the outcome
	// windows when it flushes.
	outcomes admission.OutcomeCounts
	// held is the handle's recovery hold when the transaction began and
	// heldDelta its pending changes (see AdmissionLedger.held). Without
	// them, heldTargets is derived once from the intents, never episode
	// rows.
	held, heldDelta map[string]int
	heldTargets     map[string]bool
	// refused collects the candidates refuse ends, for the handle to report
	// once the transaction commits (AdmissionLedger.refused); nil reports
	// nothing.
	refused *[]refusedEnding
	// started is the handle's live start (AdmissionLedger.live) and set
	// the handle's set occupancy (AdmissionLedger.set). degraded is the
	// handle's last reading (AdmissionLedger.degraded): no record rotates
	// on it.
	started, degraded bool
	set               *admission.SetOccupancy
	imports           []admission.EvictionVictim
	// waiting is the handle's waiting scopes (AdmissionLedger.waiting) or a
	// schedule cycle's own; shared is set once slots shared the set.
	waiting map[admission.Partition][]string
	shared  bool
	// executed is the handle's execute readings (AdmissionLedger.executed).
	executed map[admission.ActionID]admission.EpisodeClock
	// requested belongs to the handle and loses entries only on commit.
	requested map[admission.CandidateID]time.Time
	// long is the handle's long-block rule (AdmissionLedger.long).
	long admission.LongPolicy
	// netblock and c2Listed are the handle's netblock rule and C2 lookup
	// (AdmissionLedger.netblock, AdmissionLedger.c2Listed).
	netblock admission.NetblockPolicy
	c2Listed func(netip.Addr) bool
	// netblockDue is the source range a block counted in this transaction
	// brought to the netblock threshold, until deriveNetblock takes it.
	netblockDue netip.Prefix
	// standing is the handle's standing lookup (AdmissionLedger.standing).
	standing admission.StandingLookup
	// collateral is the handle's collateral lookup
	// (AdmissionLedger.collateral).
	collateral admission.CollateralLookup
}

func (l *AdmissionLedger) openQueue(tx *bolt.Tx, now time.Time) (*queueTx, error) {
	q, err := openQueueWith(tx, l.reg, l.Inventory(), now)
	if err != nil {
		return nil, err
	}
	q.held, q.heldDelta, q.started, q.degraded, q.set, q.imports, q.waiting = l.held, l.heldDelta, l.live, l.degraded, l.set, l.imports, l.waiting
	q.executed, q.refused, q.long, q.standing, q.collateral = l.executed, &l.refused, l.long, l.standing, l.collateral
	q.requested = l.requested
	q.netblock, q.c2Listed = l.netblock, l.c2Listed
	return q, nil
}

func openQueueWith(tx *bolt.Tx, reg *admission.Registry, inv *admission.Inventory, now time.Time) (*queueTx, error) {
	state, err := loadQueueState(tx)
	if err != nil {
		return nil, err
	}
	counters, err := loadQueueCounters(tx)
	if err != nil {
		return nil, err
	}
	return &queueTx{tx: tx, reg: reg, inv: inv, now: now, state: state, counters: counters}, nil
}

func (q *queueTx) flush() error {
	if q.view != nil && q.view.Cursors() != q.state.Cursors {
		q.state.Cursors, q.stateDirty = q.view.Cursors(), true
	}
	if q.stateDirty {
		if err := putQueueState(q.tx, q.state); err != nil {
			return err
		}
	}
	if q.countsDirty {
		if err := putQueueCounters(q.tx, q.counters); err != nil {
			return err
		}
	}
	if err := q.flushOutcomes(); err != nil {
		return err
	}
	return q.flushStorage()
}

func queueRange(c admission.Candidate, started bool) netip.Prefix {
	if !started || c.Preview || c.Key.Kind != admission.KindBlockIP {
		return netip.Prefix{}
	}
	p, _ := admission.ShareRange(c.Key.Kind, c.Key.Target)
	return p
}

func queueItem(id admission.CandidateID, c admission.Candidate, e admission.QueueEntry, started bool) admission.QueueItem {
	return admission.QueueItem{
		Key: string(id), Scope: c.Scope.Key(), Partition: e.Partition, Tier: e.Tier, Eligible: e.Eligible(),
		Queued: c.FirstQueued, Fixed: c.State != admission.StateQueued || !e.Assessed(),
		Range: queueRange(c, started),
	}
}

type liveCandidate struct {
	id    admission.CandidateID
	c     admission.Candidate
	entry admission.QueueEntry
	// fresh is set by markFresh for work whose episode had no verified
	// response.
	fresh bool
}

// live loads every live candidate with its entry. An entry must name a
// live candidate: an ended or missing one is a damaged ledger.
func (q *queueTx) live() ([]liveCandidate, error) {
	var out []liveCandidate
	err := q.tx.Bucket([]byte(admissionQueueBucket)).ForEach(func(k, raw []byte) error {
		entry, err := admission.UnmarshalQueueEntry(raw)
		if err != nil {
			return err
		}
		id := admission.CandidateID(k)
		c, err := loadCandidate(q.tx, id)
		if err != nil || c.State.Terminal() {
			return admission.ErrCorruptRecord
		}
		if c.Attempts > 0 {
			if _, err = currentAttempt(q.tx, c); err != nil {
				return err
			}
		}
		out = append(out, liveCandidate{id: id, c: c, entry: entry})
		return nil
	})
	return out, err
}

func (q *queueTx) queueView() (*admission.QueueView, error) {
	if q.view != nil {
		return q.view, nil
	}
	all, err := q.live()
	if err != nil {
		return nil, err
	}
	v := admission.NewDurableQueueView(q.state.Cursors)
	for _, lc := range all {
		if err := v.Add(queueItem(lc.id, lc.c, lc.entry, q.started)); err != nil {
			return nil, admission.ErrCorruptRecord
		}
	}
	q.view = v
	return v, nil
}

func (q *queueTx) count(event admission.QueueEvent, reason admission.Reason, tier admission.Tier) error {
	q.countsDirty = true
	if err := q.counters.Add(admission.CountKey{Event: event, Reason: reason, Class: tier.Class, Severity: tier.Severity}); err != nil {
		return err
	}
	return q.outcomes.Add(admission.QueueOutcome(event, reason, tier))
}

// noteDeadlines brings the next sweep forward to the earliest time the
// queued candidate may need attention without a new report.
func (q *queueTx) noteDeadlines(c admission.Candidate, e admission.QueueEntry) {
	due := c.AgeOut
	if c.Attempts > 0 && c.ExpiresAt.Before(due) {
		due = c.ExpiresAt
	}
	if !e.Assessed() {
		due = q.now
	} else if e.NextChange.Before(due) {
		due = e.NextChange
	}
	if q.state.NextSweep.IsZero() || due.Before(q.state.NextSweep) {
		q.state.NextSweep, q.stateDirty = due, true
	}
}

// release deletes a candidate's entry when it leaves the queue for good and
// counts why. A queue event with no reason counts nothing.
func (q *queueTx) release(id admission.CandidateID, e admission.QueueEntry, event admission.QueueEvent, reason admission.Reason) error {
	if err := q.tx.Bucket([]byte(admissionQueueBucket)).Delete([]byte(id)); err != nil {
		return err
	}
	q.tx.OnCommit(func() { delete(q.requested, id) })
	if q.view != nil {
		q.view.Remove(string(id))
	}
	if event == 0 {
		return nil
	}
	return q.count(event, reason, e.Tier)
}

// end ends a queued candidate for reason, releases its position and
// returns the ended candidate.
func (q *queueTx) end(lc liveCandidate, reason admission.Reason) (admission.Candidate, error) {
	state, ok := terminalFor[reason.Disposition()]
	if !ok || lc.c.State != admission.StateQueued || !admission.CanTransition(lc.c.State, state) {
		return lc.c, admission.ErrTransitionConflict
	}
	c := lc.c
	if err := q.trimUnreservedRoots(&c); err != nil {
		return c, err
	}
	c.State, c.Disposition, c.Reason, c.NotBefore = state, reason.Disposition(), reason, time.Time{}
	c.Transitions++
	if err := putCandidate(q.tx, c); err != nil {
		return c, err
	}
	if err := q.release(lc.id, lc.entry, admission.EventEnded, reason); err != nil {
		return c, err
	}
	if err := q.gap(admission.GapEnded, reason, 0, lc.entry, lc.id, c, c.Transitions); err != nil {
		return c, err
	}
	return c, q.ended(lc.id, c)
}

// refuse ends a queued candidate a check refused and keeps the refusal, with
// its cause, for the handle to report once the transaction commits.
func (q *queueTx) refuse(lc liveCandidate, reason admission.Reason, cause admission.Cause) error {
	if _, err := q.end(lc, reason); err != nil {
		return err
	}
	if q.refused != nil {
		*q.refused = append(*q.refused, refusedEnding{c: lc.c, err: &admission.Error{Reason: reason, Cause: cause, Detail: "candidate no longer qualifies for a response"}, at: q.now})
	}
	return nil
}

// endByKey ends the queued candidate a view decision displaced and reports
// it as refused, with no attribution cause.
func (q *queueTx) endByKey(key string, reason admission.Reason) error {
	id := admission.CandidateID(key)
	c, err := loadCandidate(q.tx, id)
	if err != nil {
		return err
	}
	e, err := loadQueueEntry(q.tx, id)
	if err != nil {
		return err
	}
	return q.refuse(liveCandidate{id: id, c: c, entry: e}, reason, 0)
}

// entryFor turns an assessment into the entry fields it decides.
func entryFor(a admission.Assessment) admission.QueueEntry {
	return admission.QueueEntry{Tier: a.Tier, Direct: a.DirectC3, Corroborated: a.Corroborated, NextChange: a.NextChange}
}

// rangeFull refuses work its source range has no room for.
func rangeFull() error {
	return refusal(admission.ReasonQueueOverflow, "the source range holds all the positions its share can serve")
}

// rangeLimit checks eligibility before a block can displace queued work.
func (q *queueTx) rangeLimit(c admission.Candidate, p netip.Prefix) (int, error) {
	if !p.IsValid() {
		return math.MaxInt, nil
	}
	if !q.netblockSupported(c) {
		return 0, refusal(admission.ReasonDisabled, "the netblock rule does not support the block")
	}
	ceiling, err := loadCeilingState(q.tx)
	if err != nil {
		return 0, err
	}
	return admission.RangeQueueCap(int(ceiling.Limit), q.netblock.Threshold), nil
}

// rangeRoom judges an upgrade at its merged rank before changing the
// preview, since a refused arrival commits alongside the rest of its group.
func (q *queueTx) rangeRoom(c admission.Candidate, a admission.Assessment) error {
	p := queueRange(c, q.started)
	if !p.IsValid() {
		return nil
	}
	limit, err := q.rangeLimit(c, p)
	if err != nil {
		return err
	}
	v, err := q.queueView()
	if err != nil || v.RangeCount(p) < limit {
		return err
	}
	victim, ok := v.RangeVictim(admission.QueueItem{Range: p, Eligible: a.Reserved(), Tier: a.Tier})
	if !ok || v.RangeCount(p) > limit {
		return rangeFull()
	}
	return q.endByKey(victim.Key, admission.ReasonQueueOverflow)
}

// insert decides a queue position for a new candidate and records its
// entry. A displaced candidate ends as queue overflow in the same
// transaction; a refused arrival is a queue overflow refusal.
func (q *queueTx) insert(id admission.CandidateID, c admission.Candidate, e admission.QueueEntry) error {
	v, err := q.queueView()
	if err != nil {
		return err
	}
	q.seq++
	it := queueItem(id, c, e, q.started)
	it.Seq = q.seq
	limit, err := q.rangeLimit(c, it.Range)
	if err != nil {
		return err
	}
	placed, ok := v.AdmitWithin(it, limit)
	switch {
	case !ok && v.RangeCount(it.Range) >= limit:
		return rangeFull()
	case !ok:
		return refusal(admission.ReasonQueueOverflow, "queue has no position for the candidate")
	case placed.RangeDisplaced:
		if err = q.endByKey(placed.RangeVictim.Key, admission.ReasonQueueOverflow); err != nil {
			return err
		}
	}
	if placed.Displaced {
		if err := q.endByKey(placed.Victim.Key, admission.ReasonQueueOverflow); err != nil {
			return err
		}
	}
	e.Partition = placed.Partition
	q.noteDeadlines(c, e)
	return putQueueEntry(q.tx, id, e)
}

// reassess records a new assessment for a queued candidate and returns the
// candidate as stored. One that lost its reserved eligibility leaves the
// reserved partition and is placed again among general work, where it can
// displace newer work or, finding no position, end as queue overflow. One
// that gained eligibility moves to a free reserved position.
func (q *queueTx) reassess(lc liveCandidate, next admission.QueueEntry, seq uint64) (admission.Candidate, error) {
	v, err := q.queueView()
	if err != nil {
		return lc.c, err
	}
	next.Partition = lc.entry.Partition
	v.Remove(string(lc.id))
	it := queueItem(lc.id, lc.c, next, q.started)
	it.Seq = seq
	switch {
	case lc.entry.Partition == admission.PartitionReserved && !next.Eligible():
		placed, ok := v.Admit(it)
		if !ok {
			lc.entry = next
			if err = q.refuse(lc, admission.ReasonQueueOverflow, 0); err != nil {
				return lc.c, err
			}
			return loadCandidate(q.tx, lc.id)
		}
		if placed.Displaced {
			if err = q.endByKey(placed.Victim.Key, admission.ReasonQueueOverflow); err != nil {
				return lc.c, err
			}
		}
		next.Partition = placed.Partition
	default:
		if next.Eligible() && v.Room(admission.PartitionReserved) {
			next.Partition, it.Partition = admission.PartitionReserved, admission.PartitionReserved
		}
		err = v.Add(it)
	}
	if err != nil {
		return lc.c, err
	}
	q.noteDeadlines(lc.c, next)
	return lc.c, putQueueEntry(q.tx, lc.id, next)
}

// check revalidates a queued candidate against current policy and
// inventory and, when timed, assesses it at q.now. A refusal is the reason
// the candidate must end and, for an attribution refusal, its cause; any
// other error is returned. A root that is no longer published is damage,
// not a refusal: evidence is never removed.
func (q *queueTx) check(lc liveCandidate, timed bool) (admission.Assessment, admission.Reason, admission.Cause, error) {
	c := lc.c
	roots, err := loadRoots(q.tx, q.reg, c.Roots)
	if errors.Is(err, admission.ErrEvidenceUnpublished) {
		return admission.Assessment{}, 0, 0, admission.ErrCorruptRecord
	}
	if _, refused := admission.ReasonOf(err); err != nil && !refused {
		return admission.Assessment{}, 0, 0, err
	}
	if timed && !q.netblockSupported(c) {
		return admission.Assessment{}, admission.ReasonDisabled, 0, nil
	}
	if timed && (!q.now.Before(c.AgeOut) || (c.Attempts > 0 && !q.now.Before(c.ExpiresAt))) {
		return admission.Assessment{}, admission.ReasonStale, 0, nil
	}
	if err == nil {
		err = validateCandidateEntry(q.reg, c, roots)
	}
	if err == nil {
		_, err = scopeOwner(q.inv, roots)
	}
	var a admission.Assessment
	if err == nil && timed {
		a, err = admission.Assess(c.Key.Target, roots, q.now)
	}
	if reason, refused := admission.ReasonOf(err); refused {
		return admission.Assessment{}, reason, admission.CauseOf(err), nil
	}
	return a, 0, 0, err
}

// revalidate checks queued candidates in queue order, oldest first. With
// all, every one is checked against policy, inventory and time; otherwise
// only those whose deadline has passed or that were never assessed. It then
// recomputes the next sweep from what is still queued.
func (q *queueTx) revalidate(all bool) error {
	live, err := q.live()
	if err != nil {
		return err
	}
	if _, err = q.queueView(); err != nil {
		return err
	}
	sort.Slice(live, func(i, j int) bool {
		if !live[i].c.FirstQueued.Equal(live[j].c.FirstQueued) {
			return live[i].c.FirstQueued.Before(live[j].c.FirstQueued)
		}
		return live[i].id < live[j].id
	})
	type assessedCandidate struct {
		liveCandidate
		next admission.QueueEntry
		seq  uint64
	}
	var staying, moving []assessedCandidate
	for _, lc := range live {
		if lc.c.State != admission.StateQueued {
			continue
		}
		due := !lc.entry.Assessed() || !q.now.Before(lc.entry.NextChange) || !q.now.Before(lc.c.AgeOut) ||
			(lc.c.Attempts > 0 && !q.now.Before(lc.c.ExpiresAt))
		if !all && !due {
			continue
		}
		a, reason, cause, checkErr := q.check(lc, true)
		if checkErr != nil {
			return checkErr
		}
		if reason != 0 {
			if err = q.refuse(lc, reason, cause); err != nil {
				return err
			}
			continue
		}
		next := entryFor(a)
		// A sweep rebuilds positions from durable records, which lack
		// this group's tie breaker. Only a preview entering its range
		// for the first time takes a new place in the group.
		old, _ := q.view.Item(string(lc.id))
		seq := old.Seq
		if !old.Range.IsValid() && queueRange(lc.c, q.started).IsValid() {
			q.seq++
			seq = q.seq
		}
		if lc.entry.Partition == admission.PartitionReserved && !next.Eligible() {
			q.view.Remove(string(lc.id))
			moving = append(moving, assessedCandidate{lc, next, seq})
		} else {
			staying = append(staying, assessedCandidate{lc, next, seq})
		}
	}
	// Release invalid work and refresh every retained tier before choosing
	// victims. Otherwise an older demotion competes with expired occupancy
	// or yesterday's priority, and can be dropped despite available room.
	for _, pending := range append(staying, moving...) {
		if _, err = q.reassess(pending.liveCandidate, pending.next, pending.seq); err != nil {
			return err
		}
	}
	return q.resweep()
}

// resweep recomputes the next sweep from the queued candidates.
func (q *queueTx) resweep() error {
	live, err := q.live()
	if err != nil {
		return err
	}
	q.state.NextSweep, q.stateDirty = time.Time{}, true
	for _, lc := range live {
		if lc.c.State == admission.StateQueued {
			q.noteDeadlines(lc.c, lc.entry)
		}
	}
	return nil
}

func (q *queueTx) sweepDue() bool {
	return !q.state.NextSweep.IsZero() && !q.now.Before(q.state.NextSweep)
}

// sweep revalidates the candidates whose deadlines have passed, if any.
func (q *queueTx) sweep() error {
	if !q.sweepDue() {
		return nil
	}
	return q.revalidate(false)
}

// checkOwners ends every queued candidate whose roots no longer resolve to
// a current owner or pass current policy. It needs no clock.
func (q *queueTx) checkOwners() error {
	live, err := q.live()
	if err != nil {
		return err
	}
	for _, lc := range live {
		if lc.c.State != admission.StateQueued {
			continue
		}
		_, reason, cause, err := q.check(lc, false)
		if err != nil {
			return err
		}
		if reason != 0 {
			if err = q.refuse(lc, reason, cause); err != nil {
				return err
			}
		}
	}
	return nil
}

// Revalidate checks every queued candidate against current policy,
// inventory and the admission clock. A candidate that no longer qualifies
// ends with the refusal's reason; the others take their new assessment,
// which can move them between partitions.
func (l *AdmissionLedger) Revalidate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return err
	}
	err = l.update("revalidate", func(tx *bolt.Tx) error {
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if txErr = q.revalidate(true); txErr != nil {
			return txErr
		}
		return q.flush()
	})
	if err == nil {
		l.revalidated = true
	}
	return err
}

func loadScheduleState(tx *bolt.Tx) (admission.ScheduleState, error) {
	raw := tx.Bucket([]byte(admissionQueueStateBucket)).Get(scheduleStateKey)
	if raw == nil {
		return admission.ScheduleState{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalScheduleState(raw)
}

func putScheduleState(tx *bolt.Tx, s admission.ScheduleState) error {
	data, err := s.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionQueueStateBucket)).Put(scheduleStateKey, data)
}

// unitCost is the fair cost of one queued address, prefix or service tuple.
// Ceiling demand comes from the candidate kind.
const unitCost = 1

// Schedule picks the next candidates to serve under lim and records the
// scheduler's new position; the picks stay queued until the engine
// reserves or ends them. Each lane serves at most what the ceiling lets it
// charge and its history allowance can take now; work that would not fit
// the recovery reserve waits. The first schedule of a reopened ledger
// checks every queued candidate first; later ones end the candidates whose
// deadlines passed. Each pick is revalidated before it is returned: one
// that no longer qualifies ends, and its turn goes to the next candidate.
// Pending candidates wait on an outside answer, such as the panel's
// verdict: they are passed over as a retry in its backoff is, never picked
// or deferred, and their scopes keep their turns. An allowed candidate is
// picked as uncharged work whatever the budgets, and so is work of a kind
// a live ledger only previews.
func (l *AdmissionLedger) Schedule(lim admission.ScheduleLimits, answers map[admission.CandidateID]admission.Answer) ([]admission.Pick, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, err
	}
	var picks []admission.Pick
	var waiting map[admission.Partition][]string
	if err = l.update("schedule", func(tx *bolt.Tx) error {
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if picks, txErr = l.scheduleTx(q, lim, answers); txErr != nil {
			return txErr
		}
		waiting = q.waiting
		return q.flush()
	}); err != nil {
		return nil, err
	}
	l.revalidated, l.waiting = true, waiting
	return picks, nil
}

func (l *AdmissionLedger) scheduleTx(q *queueTx, lim admission.ScheduleLimits, answers map[admission.CandidateID]admission.Answer) ([]admission.Pick, error) {
	// Revalidate directly rather than through sweep: an upgraded ledger's
	// unassessed candidates are due before any deadline is recorded.
	if err := q.revalidate(!l.revalidated); err != nil {
		return nil, err
	}
	st, err := loadScheduleState(q.tx)
	if err != nil {
		return nil, err
	}
	lim, ceiling, err := q.scheduleLimits(lim)
	if err != nil {
		return nil, err
	}
	lim.Shares, _, err = rangeShares(q.tx, ceiling, q.netblock.Threshold)
	if err != nil {
		return nil, err
	}
	live, err := q.live()
	if err != nil {
		return nil, err
	}
	items, byID, err := q.scheduleItems(live, lim.RecoveryBytes, answers)
	if err != nil {
		return nil, err
	}
	q.waiting = waitingScopes(items, byID, lim.Shares)
	slots, err := q.slots()
	if err != nil {
		return nil, err
	}
	// Each cycle under pressure moves the share cursors once, before any
	// pick, so the reservations of its picks share the set as it did.
	if q.shared {
		if next := slots.Advance(); next != q.state.SetCursors {
			q.state.SetCursors, q.stateDirty = next, true
		}
	}
	if err = q.markFresh(byID); err != nil {
		return nil, err
	}
	// A pick that fails revalidation ends, and the schedule is computed
	// again from the stored position without it, so its turn is not spent.
	// So is the schedule after a pick that earlier picks left no room for
	// in the set. The scheduler checks range shares as it picks.
	sched := slotReady(items, byID, slots)
	for {
		picks, next, schedErr := admission.Schedule(sched, st, limitBySlots(lim, slots))
		if schedErr != nil {
			return nil, schedErr
		}
		unfit := map[admission.CandidateID]admission.Lane{}
		room := slots.Clone()
		for _, p := range picks {
			for _, it := range sched {
				if it.ID != p.ID {
					continue
				}
				if _, ok := room.Take(p.Lane, demandOf(it, byID[p.ID])); !ok {
					unfit[p.ID] = p.Lane
				}
				break
			}
		}
		refused := map[admission.CandidateID]bool{}
		for _, p := range picks {
			_, reason, cause, checkErr := q.check(byID[p.ID], true)
			if checkErr != nil {
				return nil, checkErr
			}
			if reason == 0 {
				continue
			}
			if checkErr = q.refuse(byID[p.ID], reason, cause); checkErr != nil {
				return nil, checkErr
			}
			refused[p.ID] = true
		}
		if len(refused) == 0 && len(unfit) == 0 {
			if err = q.deferUnserved(items, byID, picks, lim, slots, answers); err != nil {
				return nil, err
			}
			return picks, putScheduleState(q.tx, next)
		}
		kept, keptSched := items[:0:0], sched[:0:0]
		for i, it := range items {
			if !refused[it.ID] {
				kept = append(kept, it)
				if lane, blocked := unfit[it.ID]; blocked {
					if lane == admission.LaneGeneral {
						sched[i].BlockedGeneral = true
					} else {
						sched[i].BlockedReserved = true
					}
				}
				keptSched = append(keptSched, sched[i])
			}
		}
		items, sched = kept, keptSched
		if len(refused) > 0 {
			// Refused picks consumed no room. Reconsider every surviving
			// lane against the original pool and fair position.
			sched = slotReady(items, byID, slots)
		}
	}
}

// previewReservedMembers bounds the reserved lane's share of a preview
// selection: an unlimited reserved lane could starve general work, and the
// bound is not ceiling credit.
const previewReservedMembers = 13

// SchedulePreview selects up to MaxBatchMembers queued candidates for a
// dry-run forecast and records the scheduler's new position. Selection is
// not admission: the live ceiling and history budgets do not bound it, and
// it reserves, charges and defers nothing for capacity; the forecast ends
// each pick. Every candidate weighs one fair unit and no history. A
// challenge's comparison preview spends live history, so a challenge the
// live history budget cannot pay for is passed over as pending work is,
// and one only its reserved lane can pay for is served on that lane; on a
// ledger that has started live its preview spends none and it is served
// as any other work. The
// reserved lane alternates direct and corroborated work for at most 13
// members, then the general lane serves the rest by class and severity;
// reserved-eligible work competes there too. Revalidation, age-out, retry
// backoff and recovery holds gate it as they gate Schedule, a held target
// is deferred as pending recovery, a stale live budget wait clears, and
// pending work is passed over.
func (l *AdmissionLedger) SchedulePreview(answers map[admission.CandidateID]admission.Answer) ([]admission.Pick, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, err
	}
	var picks []admission.Pick
	if err = l.update("preview", func(tx *bolt.Tx) error {
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if picks, txErr = l.previewTx(q, answers); txErr != nil {
			return txErr
		}
		return q.flush()
	}); err != nil {
		return nil, err
	}
	l.revalidated = true
	return picks, nil
}

func (l *AdmissionLedger) previewTx(q *queueTx, answers map[admission.CandidateID]admission.Answer) ([]admission.Pick, error) {
	if err := q.revalidate(!l.revalidated); err != nil {
		return nil, err
	}
	st, err := loadScheduleState(q.tx)
	if err != nil {
		return nil, err
	}
	live, err := q.live()
	if err != nil {
		return nil, err
	}
	if err = q.checkPreviewStorage(live); err != nil {
		return nil, err
	}
	byID := map[admission.CandidateID]liveCandidate{}
	held := map[admission.CandidateID]bool{}
	var history liveHistory
	var items []admission.ScheduleItem
	for _, lc := range live {
		if lc.c.State != admission.StateQueued {
			continue
		}
		h, heldErr := q.heldTarget(lc.c.Key.Target)
		if heldErr != nil {
			return nil, heldErr
		}
		byID[lc.id], held[lc.id] = lc, h
		item := admission.ScheduleItem{
			ID: lc.id, Scope: lc.c.Scope.Key(), Source: turnSource(lc.c), Tier: lc.entry.Tier, Direct: lc.entry.Direct, Corroborated: lc.entry.Corroborated,
			Queued: lc.c.FirstQueued, Cost: unitCost, CeilingCost: unitCost,
			Ready: !h && !q.now.Before(lc.c.NotBefore) && answers[lc.id] != admission.AnswerPending,
		}
		// A challenge preview spends history only until the ledger starts
		// live; after that it ends uncharged and needs none.
		if lc.c.Key.Kind == admission.KindChallenge && !q.started {
			_, fits, general, reserved, judgeErr := history.challenge(q, lc)
			if judgeErr != nil {
				return nil, judgeErr
			}
			// Not ready: passed over without a wait or a fair turn.
			item.Ready = item.Ready && fits && (general || reserved)
			if !reserved {
				item.Direct, item.Corroborated = false, false
			}
		}
		items = append(items, item)
	}
	lim := admission.ScheduleLimits{General: admission.MaxBatchMembers, Reserved: previewReservedMembers, Members: admission.MaxBatchMembers}
	// As in a schedule, a pick that fails revalidation ends and the
	// selection is computed again from the stored position without it.
	for {
		picks, next, schedErr := admission.Schedule(items, st, lim)
		if schedErr != nil {
			return nil, schedErr
		}
		refused := map[admission.CandidateID]bool{}
		remaining := history
		skipped := map[admission.CandidateID]bool{}
		for i, p := range picks {
			_, reason, cause, checkErr := q.check(byID[p.ID], true)
			if checkErr != nil {
				return nil, checkErr
			}
			if reason == 0 {
				if byID[p.ID].c.Key.Kind == admission.KindChallenge && !q.started {
					lane, fits, budgetErr := remaining.take(q, byID[p.ID], p)
					if budgetErr != nil {
						return nil, budgetErr
					}
					if !fits {
						// Recompute from the original fair position without
						// spending a turn on an unaffordable comparison.
						skipped[p.ID] = true
					} else {
						picks[i].Lane = lane
					}
				}
				continue
			}
			if checkErr = q.refuse(byID[p.ID], reason, cause); checkErr != nil {
				return nil, checkErr
			}
			refused[p.ID] = true
		}
		if len(refused) == 0 && len(skipped) == 0 {
			if err = q.deferHeld(items, byID, held, answers); err != nil {
				return nil, err
			}
			return picks, putScheduleState(q.tx, next)
		}
		kept := items[:0:0]
		for _, it := range items {
			if !refused[it.ID] {
				if skipped[it.ID] {
					it.Ready = false
				}
				kept = append(kept, it)
			}
		}
		items = kept
	}
}

// liveHistory is the live history budget a challenge's comparison preview
// spends, read once for a selection or a wake: what the recovery reserve
// has left and what each lane may charge now.
type liveHistory struct {
	loaded                  bool
	room, general, reserved uint64
}

// take accounts for earlier challenge picks in this selection, without
// charging the ledger or changing their unit fair-turn weight.
func (h *liveHistory) take(q *queueTx, lc liveCandidate, p admission.Pick) (admission.Lane, bool, error) {
	bytes, recovery, fits, err := q.historyNeed(lc, h.room)
	if err != nil || !fits {
		return 0, false, err
	}
	lanes := []admission.Lane{p.Lane}
	if p.Lane != admission.LaneGeneral {
		lanes = append(lanes, admission.LaneGeneral)
	} else if p.Reserved != 0 {
		lanes = append(lanes, p.Reserved)
	}
	for _, lane := range lanes {
		budget := &h.general
		if lane != admission.LaneGeneral {
			budget = &h.reserved
		}
		if uint64(bytes) <= *budget {
			*budget -= uint64(bytes)
			h.room -= uint64(recovery)
			return lane, true, nil
		}
	}
	return 0, false, nil
}

// challenge judges queued challenge lc as a schedule judges its item: the
// history bytes its comparison preview charges, whether the recovery
// reserve takes it, and whether the general lane and, when lc is eligible
// for one, its reserved lane can pay for it now.
func (h *liveHistory) challenge(q *queueTx, lc liveCandidate) (bytes uint32, fits, general, reserved bool, err error) {
	if !h.loaded {
		if h.room, err = q.recoveryRoom(); err != nil {
			return 0, false, false, false, err
		}
		if h.general, h.reserved, err = q.historyBudgets(); err != nil {
			return 0, false, false, false, err
		}
		h.loaded = true
	}
	if bytes, _, fits, err = q.historyNeed(lc, h.room); err != nil {
		return 0, false, false, false, err
	}
	eligible := lc.entry.Direct || lc.entry.Corroborated
	return bytes, fits, uint64(bytes) <= h.general, eligible && uint64(bytes) <= h.reserved, nil
}

// Preview ignores capacity pressure, not damaged accounting. Read the same
// ceiling, storage and live-history records as live scheduling without granting
// any history or recovery budget.
func (q *queueTx) checkPreviewStorage(live []liveCandidate) error {
	if _, err := loadCeilingState(q.tx); err != nil {
		return err
	}
	if _, err := q.storageState(); err != nil {
		return err
	}
	for _, lc := range live {
		if _, _, _, err := q.historyNeed(lc, 0); err != nil {
			return err
		}
	}
	return nil
}

// deferHeld records the real holds a preview selection passed over, as a
// schedule records them: work an unresolved attempt holds waits as pending
// recovery once its retry backoff is over, unless customer standing or
// collateral withholds it, which ends it. A selection judges no live
// budget, so it records no other reason, and a live ceiling, range share
// or storage share wait left on other work is stale: it clears as a
// schedule clears a resolved one. Pending work keeps its reason.
func (q *queueTx) deferHeld(items []admission.ScheduleItem, byID map[admission.CandidateID]liveCandidate, held map[admission.CandidateID]bool, answers map[admission.CandidateID]admission.Answer) error {
	for _, it := range items {
		lc := byID[it.ID]
		if answers[it.ID] == admission.AnswerPending {
			continue
		}
		c := lc.c
		switch {
		case held[it.ID] && !q.now.Before(c.NotBefore):
			ended, err := q.withheld(lc)
			if err != nil {
				return err
			}
			if ended || c.Reason == admission.ReasonPendingRecovery {
				continue
			}
			if err := q.deferred(lc.id, &c, lc.entry, admission.ReasonPendingRecovery); err != nil {
				return err
			}
		case c.Reason == admission.ReasonCeiling, c.Reason == admission.ReasonRangeShare, c.Reason == admission.ReasonStorageShare:
			c.Reason = 0
		default:
			continue
		}
		c.Transitions++
		if err := putCandidate(q.tx, c); err != nil {
			return err
		}
	}
	return nil
}

// PreviewWake is the earliest admission time at which a dry-run forecast
// has work without a new report: now while selectable work waits, or a
// retry's backoff end, a queued deadline, or, until the ledger starts
// live, when the live history budget can pay for a challenge the
// selection passes over. Other live budgets never delay it, and pending
// work wakes only at its deadlines. ok is false when nothing waits.
func (l *AdmissionLedger) PreviewWake(answers map[admission.CandidateID]admission.Answer) (time.Time, bool, error) {
	// The lock guards the recovery hold this read shares with writers.
	l.mu.Lock()
	defer l.mu.Unlock()
	var wake time.Time
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		clock, err := loadLedgerClock(tx.Bucket([]byte(admissionMetaBucket)))
		if err != nil {
			return err
		}
		now := clock.Now()
		q, err := openQueueWith(tx, l.reg, l.Inventory(), now)
		if err != nil {
			return err
		}
		q.held, q.started = l.held, l.live
		live, err := q.live()
		if err != nil {
			return err
		}
		if err = q.checkPreviewStorage(live); err != nil {
			return err
		}
		q.state.NextSweep = time.Time{}
		earliest := func(t time.Time) {
			if q.state.NextSweep.IsZero() || t.Before(q.state.NextSweep) {
				q.state.NextSweep = t
			}
		}
		var history liveHistory
		for _, lc := range live {
			if lc.c.State != admission.StateQueued {
				continue
			}
			q.noteDeadlines(lc.c, lc.entry)
			if answers[lc.id] == admission.AnswerPending {
				continue
			}
			held, heldErr := q.heldTarget(lc.c.Key.Target)
			if heldErr != nil {
				return heldErr
			}
			switch {
			case held:
			case lc.c.NotBefore.After(now):
				earliest(lc.c.NotBefore)
			case lc.c.Key.Kind == admission.KindChallenge && !q.started:
				if err = q.challengeWake(&history, lc, earliest); err != nil {
					return err
				}
			default:
				earliest(now)
			}
		}
		wake = q.state.NextSweep
		if !wake.IsZero() && wake.Before(now) {
			wake = now
		}
		return nil
	})
	return wake, !wake.IsZero(), err
}

// challengeWake notes when queued challenge lc can be selected: now when
// the live history budget can pay for its comparison preview, otherwise
// when a lane it may use can. Like a schedule's wake, it notes nothing
// while the recovery reserve cannot take it.
func (q *queueTx) challengeWake(history *liveHistory, lc liveCandidate, earliest func(time.Time)) error {
	bytes, fits, general, reserved, err := history.challenge(q, lc)
	switch {
	case err != nil:
		return err
	case !fits:
		return nil
	case general || reserved:
		earliest(q.now)
		return nil
	}
	storage, err := q.storageState()
	if err != nil {
		return err
	}
	lanes := []admission.Lane{admission.LaneGeneral}
	if lc.entry.Direct || lc.entry.Corroborated {
		lanes = append(lanes, admission.LaneDirect)
	}
	for _, lane := range lanes {
		room := history.general
		if lane != admission.LaneGeneral {
			room = history.reserved
		}
		at, ok, wakeErr := q.historyWake(storage, lane, room, bytes, 0)
		if wakeErr != nil {
			return wakeErr
		}
		if ok {
			earliest(at)
		}
	}
	return nil
}

// deferUnserved records why ready work the schedule left queued waits: its
// lanes ran out of ceiling budget, of its source range's share, of free
// set slots in the partitions they occupy or of history budget, or its
// details do not fit the recovery reserve. Work passed over for the member
// bound or another scope's fair turn waits without a reason, and so does a
// retry in its backoff. A changed reason is one transition, counted and announced once,
// as Defer records it. Work this turn would defer with a reason ends
// instead when customer standing or collateral withholds it; work that
// waits without a reason is not checked. Pending work keeps its reason,
// and so does set_full work while the ledger has no set to judge it by:
// the engine refused it. So does pending_recovery work the caller
// names in lim.Held: the engine holds its target, which the ledger cannot
// see, and clearing it would report the same wait anew every turn.
func (q *queueTx) deferUnserved(items []admission.ScheduleItem, byID map[admission.CandidateID]liveCandidate, picks []admission.Pick, lim admission.ScheduleLimits, slots *admission.SlotLimits, answers map[admission.CandidateID]admission.Answer) error {
	features, err := loadFeatures(q.tx)
	if err != nil {
		return err
	}
	picked := make(map[admission.CandidateID]bool, len(picks))
	general, reserved := lim.General, lim.Reserved
	generalBytes, reservedBytes := lim.GeneralBytes, lim.ReservedBytes
	rest, taken := slots.Clone(), lim.Shares.Clone()
	for _, p := range picks {
		picked[p.ID] = true
		if p.Lane == admission.LaneGeneral {
			general, generalBytes = general-p.Cost, generalBytes-uint64(p.Bytes)
		} else {
			reserved, reservedBytes = reserved-p.Cost, reservedBytes-uint64(p.Bytes)
		}
		for _, it := range items {
			if it.ID == p.ID {
				rest.Take(p.Lane, demandOf(it, byID[p.ID]))
				if it.Range.IsValid() {
					taken.Take(it.Range, p.Lane)
				}
			}
		}
	}
	recovery := lim.RecoveryBytes
	for _, it := range items {
		if picked[it.ID] {
			recovery -= uint64(it.Recovery)
		}
	}
	for _, it := range items {
		if answers[it.ID] == admission.AnswerPending {
			continue
		}
		lc := byID[it.ID]
		eligible := it.Direct || it.Corroborated
		generalCeiling := general >= it.CeilingCost
		reservedCeiling := eligible && reserved >= it.CeilingCost
		generalShare := generalCeiling && taken.Fits(it.Range, admission.LaneGeneral)
		reservedShare := reservedCeiling && taken.Fits(it.Range, admission.LaneDirect)
		generalSet, reservedSet := roomOn(rest, it, lc)
		generalRoom := generalShare && generalSet
		reservedRoom := reservedShare && reservedSet
		held, err := q.heldTarget(lc.c.Key.Target)
		if err != nil {
			return err
		}
		var reason admission.Reason
		switch {
		case picked[it.ID]:
		case q.now.Before(lc.c.NotBefore):
		case held:
			reason = admission.ReasonPendingRecovery
		case !generalCeiling && !reservedCeiling:
			reason = admission.ReasonCeiling
		case !generalShare && !reservedShare:
			// A pick may fail its engine check. Until a reservation
			// commits, even a speculative wait would prevent rollback.
			if features&featureRangeShare != 0 {
				reason = admission.ReasonRangeShare
			}
		case !generalRoom && !reservedRoom:
			reason = admission.ReasonSetFull
		case (!generalRoom || generalBytes < uint64(it.Bytes)) && (!reservedRoom || reservedBytes < uint64(it.Bytes)):
			reason = admission.ReasonStorageShare
		case uint64(it.Recovery) > recovery:
			reason = admission.ReasonPendingRecovery
		}
		if reason != 0 {
			ended, err := q.withheld(lc)
			if err != nil {
				return err
			}
			if ended {
				continue
			}
		}
		// A ledger hold can have the same label as the engine's wait.
		// Count that change once and let the ledger clear it when it ends.
		// A rolled-back schedule must leave the engine's wait intact.
		engineWait := lim.Held[it.ID] && lc.c.Reason == admission.ReasonPendingRecovery
		if engineWait && reason == 0 {
			continue
		}
		if lim.Held[it.ID] {
			q.tx.OnCommit(func() { delete(lim.Held, it.ID) })
		}
		// Without a set reading, retain the engine's full-set label. The
		// withhold check above ran only if this turn found its own reason.
		if (!engineWait && lc.c.Reason == reason) || (lc.c.Reason == admission.ReasonSetFull && slots == nil) {
			continue
		}
		c := lc.c
		if reason == 0 {
			switch c.Reason {
			case admission.ReasonCeiling, admission.ReasonRangeShare, admission.ReasonSetFull, admission.ReasonStorageShare, admission.ReasonPendingRecovery:
			default:
				continue
			}
			c.Reason = 0
		} else {
			if err := q.deferred(lc.id, &c, lc.entry, reason); err != nil {
				return err
			}
		}
		c.Transitions++
		if err := putCandidate(q.tx, c); err != nil {
			return err
		}
	}
	return nil
}

// ClearEngineWait releases a pick the engine no longer finds held.
// As in Schedule, clearing a reason counts no deferral or notice.
func (l *AdmissionLedger) ClearEngineWait(id admission.CandidateID) (admission.Candidate, error) {
	return l.modify("clear_engine_wait", id, func(q *queueTx, c *admission.Candidate) (bool, error) {
		if c.State != admission.StateQueued || c.Reason != admission.ReasonPendingRecovery {
			return false, nil
		}
		if held, err := q.heldTarget(c.Key.Target); err != nil || held {
			return false, err
		}
		c.Reason = 0
		return true, nil
	})
}

// A restart loses the choice between observations sharing a finding.
// Use the latest possible match so a shorter block cannot answer a
// longer request. The stored clock bounds even a skewed observation.
func (l *AdmissionLedger) restoreBlockRequests(tx *bolt.Tx) error {
	l.requested = make(map[admission.CandidateID]time.Time)
	return tx.Bucket([]byte(admissionQueueBucket)).ForEach(func(key, _ []byte) error {
		id := admission.CandidateID(key)
		c, err := loadCandidate(tx, id)
		if err != nil {
			return err
		}
		if !c.Key.Kind.Block() || c.Attempts != 0 || c.Preview || c.Transitions == 1 {
			return nil
		}
		var at time.Time
		for _, root := range c.Roots {
			e, err := loadStoredEvidence(tx, root)
			if err != nil {
				return corruptRecord(err)
			}
			if e.Check() == c.Check && e.FindingID() == c.FindingID && e.ObservedAt().After(at) {
				at = e.ObservedAt()
			}
		}
		if at.After(c.FirstQueued) {
			l.requested[id] = minTime(at, l.now)
		}
		return nil
	})
}

// RequestedAt dates the lifetime of a queued block on the admission
// clock. A replacement keeps its queue age, and an observation from
// before queueing cannot take time off the requested lifetime.
func (l *AdmissionLedger) RequestedAt(c admission.Candidate) (time.Time, error) {
	id, err := c.ID()
	if err != nil {
		return time.Time{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	at := l.requested[id]
	if at.Before(c.FirstQueued) {
		at = c.FirstQueued
	}
	return at, nil
}

// scheduleLimits lowers the caller's lane bounds to what the ceiling can
// charge now and sets each lane's history budget.
func (q *queueTx) scheduleLimits(lim admission.ScheduleLimits) (admission.ScheduleLimits, admission.CeilingState, error) {
	ceiling, err := loadCeilingState(q.tx)
	if err != nil {
		return lim, ceiling, err
	}
	lim.General = min(lim.General, ceiling.Budget(admission.LaneGeneral))
	lim.Reserved = min(lim.Reserved, ceiling.Budget(admission.LaneDirect))
	lim.RecoveryBytes, err = q.recoveryRoom()
	if err != nil {
		return lim, ceiling, err
	}
	lim.GeneralBytes, lim.ReservedBytes, err = q.historyBudgets()
	return lim, ceiling, err
}

// turnSource is the entry and check that asked for c. A burst through one
// entry, such as an incident block for every mail guesser, then leaves turns
// to the same check through another entry and to every other check.
func turnSource(c admission.Candidate) string { return c.Entry.String() + "/" + c.Check }

// scheduleItems are the queued candidates as the scheduler sees them, each
// with the history a reservation of it would charge now. One whose details
// would not fit the recovery reserve is not ready: it waits for recovery to
// settle unresolved outcomes. Nor is pending work. An allowed candidate
// ends without a charge: it needs no ceiling, history or recovery room.
func (q *queueTx) scheduleItems(live []liveCandidate, room uint64, answers map[admission.CandidateID]admission.Answer) ([]admission.ScheduleItem, map[admission.CandidateID]liveCandidate, error) {
	byID := map[admission.CandidateID]liveCandidate{}
	var items []admission.ScheduleItem
	for _, lc := range live {
		if lc.c.State != admission.StateQueued {
			continue
		}
		bytes, recovery, fits, err := q.historyNeed(lc, room)
		if err != nil {
			return nil, nil, err
		}
		held, err := q.heldTarget(lc.c.Key.Target)
		if err != nil {
			return nil, nil, err
		}
		byID[lc.id] = lc
		cost := lc.c.Key.Kind.CeilingCost()
		// On a live ledger only address and range blocks are charged; a
		// preview of any kind spends nothing, so it takes no lane's room
		// from work that does.
		block := lc.c.Key.Kind == admission.KindBlockIP || lc.c.Key.Kind == admission.KindBlockSubnet
		if answers[lc.id] == admission.AnswerAllow || (q.started && (!block || lc.c.Preview)) {
			cost, bytes, recovery, fits = 0, 0, 0, true
		}
		// Before live start even charged picks are observe comparisons.
		var rng netip.Prefix
		if q.started && cost != 0 {
			rng, _ = admission.ShareRange(lc.c.Key.Kind, lc.c.Key.Target)
		}
		items = append(items, admission.ScheduleItem{
			ID: lc.id, Range: rng, Scope: lc.c.Scope.Key(), Source: turnSource(lc.c), Tier: lc.entry.Tier, Direct: lc.entry.Direct,
			Corroborated: lc.entry.Corroborated, Queued: lc.c.FirstQueued, Cost: unitCost, CeilingCost: cost, Bytes: bytes, Recovery: recovery,
			Ready: fits && !held && !q.now.Before(lc.c.NotBefore) && answers[lc.id] != admission.AnswerPending,
		})
	}
	return items, byID, nil
}

// NextWake is the earliest admission time at which queued work changes
// without a new report: a retry wait ends, a queued deadline passes, or
// ready work gains ceiling budget, room in its source range's share, a set
// slot or history budget on a lane it can use. Work waiting for a set slot
// on either eligible lane wakes at the next future effect expiry or
// setRecheck, whichever is sooner.
// It is the stored admission time when a schedule would serve ready work
// or record the first range wait. The engine's timer ticks and schedules
// then. ok is false when nothing waits. Pending work, as Schedule passes
// it over, wakes only at its deadlines: its answer brings its next turn.
func (l *AdmissionLedger) NextWake(answers map[admission.CandidateID]admission.Answer) (time.Time, bool, error) {
	// The lock guards the recovery hold this read shares with writers.
	l.mu.Lock()
	defer l.mu.Unlock()
	var wake time.Time
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		clock, err := loadLedgerClock(tx.Bucket([]byte(admissionMetaBucket)))
		if err != nil {
			return err
		}
		q, err := l.openQueue(tx, clock.Now())
		if err != nil {
			return err
		}
		live, err := q.live()
		if err != nil {
			return err
		}
		// Stored sweep times may outlive a released position. Derive the
		// wake from live queued work in this same read transaction.
		q.state.NextSweep = time.Time{}
		for _, lc := range live {
			if lc.c.State == admission.StateQueued {
				q.noteDeadlines(lc.c, lc.entry)
			}
		}
		wake = q.state.NextSweep
		earliest := func(t time.Time) {
			if wake.IsZero() || t.Before(wake) {
				wake = t
			}
		}
		lim, ceiling, err := q.scheduleLimits(admission.ScheduleLimits{General: admission.MaxCeiling, Reserved: admission.MaxCeiling, Members: admission.MaxBatchMembers})
		if err != nil {
			return err
		}
		var charges []admission.Charge
		lim.Shares, charges, err = rangeShares(tx, ceiling, q.netblock.Threshold)
		if err != nil {
			return err
		}
		items, byID, err := q.scheduleItems(live, lim.RecoveryBytes, answers)
		if err != nil {
			return err
		}
		q.waiting = waitingScopes(items, byID, lim.Shares)
		slots, err := q.slots()
		if err != nil {
			return err
		}
		// The next cycle moves the share cursors first; so does its probe.
		if q.shared {
			slots.Advance()
		}
		if err = q.markFresh(byID); err != nil {
			return err
		}
		// A due sweep must assess imported entries before the scheduler
		// can use their tiers. Overdue work needs attention now.
		if !wake.IsZero() && !wake.After(clock.Now()) {
			wake = clock.Now()
			return nil
		}
		var general, reserved, full bool
		// Many items share a range and a lane: each (range, lane) release
		// and each lane's budget walks the charges once per call.
		type rangeLane struct {
			rng  netip.Prefix
			lane admission.Lane
		}
		type laneWait struct {
			d  time.Duration
			ok bool
		}
		shareWaited := map[rangeLane]bool{}
		budgetWaits := map[admission.Lane]laneWait{}
		for _, it := range items {
			// A retry cannot become ready at its backoff while recovery
			// space is unavailable, nor while it waits on an outside
			// answer. Its validity deadlines still apply.
			if uint64(it.Recovery) > lim.RecoveryBytes || answers[it.ID] == admission.AnswerPending {
				continue
			}
			if nb := byID[it.ID].c.NotBefore; nb.After(clock.Now()) {
				earliest(nb)
			}
			if it.Ready {
				general, reserved = true, reserved || it.Direct || it.Corroborated
				// Either lane can free a slot before the other earns enough
				// ceiling or history credit to use its existing room.
				generalSet, reservedSet := roomOn(slots, it, byID[it.ID])
				full = full || !generalSet || (reservedLane(it) != 0 && !reservedSet)
				// Over-share work wakes when its range's counted charges
				// leave the window and the lane it waits on can charge.
				if rng := it.Range; rng.IsValid() {
					// The first reservation can make a speculative wait
					// recordable. Give it one turn before sleeping.
					res := reservedLane(it)
					reservedRoom := res != 0 && lim.Reserved >= it.CeilingCost && lim.Shares.Fits(rng, res)
					if byID[it.ID].c.Reason == 0 && !reservedRoom && !lim.Shares.Fits(rng, admission.LaneGeneral) {
						wake = clock.Now()
						return nil
					}
					for _, lane := range []admission.Lane{admission.LaneGeneral, reservedLane(it)} {
						k := rangeLane{rng, lane}
						if lane == 0 || shareWaited[k] || lim.Shares.Fits(rng, lane) {
							continue
						}
						shareWaited[k] = true
						share, released := lim.Shares.Until(rng, lane, charges, clock.Now(), ceiling.Elapsed)
						budget, seen := budgetWaits[lane]
						if !seen {
							budget.d, budget.ok = ceiling.UntilBudget(lane, charges, clock.Now())
							budgetWaits[lane] = budget
						}
						if released && budget.ok {
							earliest(clock.Now().Add(max(share, budget.d)))
						}
					}
				}
			}
		}
		if !general {
			return nil
		}
		st, err := loadScheduleState(tx)
		if err != nil {
			return err
		}
		// Work no lane has room for is not ready, so a victim it cannot
		// take never wakes the owner at once, nor does over-share work.
		items = slotReady(items, byID, slots)
		picks, _, err := admission.Schedule(items, st, limitBySlots(lim, slots))
		if err != nil {
			return err
		}
		if len(picks) > 0 {
			earliest(clock.Now())
			return nil
		}
		if full {
			earliest(clock.Now().Add(setRecheck))
			at, ok, soonErr := soonestEffect(tx, clock.Now())
			if soonErr != nil {
				return soonErr
			}
			if ok {
				earliest(at)
			}
		}
		storage, err := q.storageState()
		if err != nil {
			return err
		}
		for _, lane := range []admission.Lane{admission.LaneGeneral, admission.LaneDirect} {
			if lane == admission.LaneDirect && !reserved {
				continue
			}
			probes := []struct {
				units uint32
				wait  time.Duration
			}{{ceiling.Budget(lane), 0}}
			if ceiling.Budget(lane) == 0 {
				if d, ok := ceiling.UntilBudget(lane, charges, clock.Now()); ok {
					// Every charged ledger member needs one unit. Its next
					// turn can differ from the challenge borrowing it now.
					probes = append(probes, struct {
						units uint32
						wait  time.Duration
					}{unitCost, d})
				}
			}
			for _, budget := range probes {
				// Probe the actual next head with a full byte budget. Its
				// earned turn, rather than a fixed quantum, sets the timer.
				probe := lim
				probe.Members = 1
				room := lim.GeneralBytes
				if lane == admission.LaneGeneral {
					probe.General = budget.units
					probe.Reserved, probe.ReservedBytes, probe.GeneralBytes = 0, 0, admission.MaxHistoryBytes
				} else {
					probe.Reserved = budget.units
					probe.General, probe.GeneralBytes, probe.ReservedBytes = 0, 0, admission.MaxHistoryBytes
					room = lim.ReservedBytes
				}
				var laneItems []admission.ScheduleItem
				for _, item := range items {
					if lane == admission.LaneGeneral {
						item.Direct, item.Corroborated = false, false
					} else if !item.Direct && !item.Corroborated {
						continue
					}
					laneItems = append(laneItems, item)
				}
				heads, _, probeErr := admission.Schedule(laneItems, st, limitBySlots(probe, slots))
				if probeErr != nil {
					return probeErr
				}
				if len(heads) > 0 {
					at, ok, wakeErr := q.historyWake(storage, lane, room, heads[0].Bytes, budget.wait)
					if wakeErr != nil {
						return wakeErr
					}
					if ok {
						earliest(at)
					}
				}
			}
		}
		return nil
	})
	return wake, !wake.IsZero(), err
}

// historyWake is when lane can pay need bytes of history, no sooner than
// after from now. room is what the lane may charge now. When its allowance
// has room for need once retirable history is retired, that is when its
// credit covers need, and nothing when no wait is needed; otherwise it is
// when its oldest history that may not be retired yet becomes retirable.
func (q *queueTx) historyWake(storage *admission.StorageState, lane admission.Lane, room uint64, need uint32, after time.Duration) (time.Time, bool, error) {
	if room < uint64(need) {
		// Recompute room without the credit cap, including an
		// upgrade's excess, before choosing credit or retirement.
		copy := *storage
		full := admission.NewStorageState()
		copy.General.Credit, copy.Reserved.Credit = full.General.Credit, full.Reserved.Credit
		size, _ := admission.HistoryLanes()
		used := copy.General.Used
		if lane != admission.LaneGeneral {
			_, size = admission.HistoryLanes()
			used = copy.Reserved.Used
		}
		r, err := q.retirable(lane, used-min(used, size-uint64(need)))
		if err != nil {
			return time.Time{}, false, err
		}
		room = copy.HistoryBudget(lane, r)
	}
	if room >= uint64(need) {
		wait := after
		if d, ok := storage.UntilHistoryCost(lane, need); ok {
			wait = max(wait, d)
		}
		return q.now.Add(wait), wait > 0, nil
	}
	at, ok, err := q.nextRetirable(lane)
	if err != nil || !ok {
		return time.Time{}, false, err
	}
	if ceilingAt := q.now.Add(after); at.Before(ceilingAt) {
		at = ceilingAt
	}
	return at, true, nil
}
