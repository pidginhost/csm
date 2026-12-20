package admission

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Submission is the response kind, target and producer-minted evidence. Via
// names the derived entry, such as a challenge timeout or an incident,
// that answers the root evidence again; zero is the evidence's own entry.
type Submission struct {
	Kind     Kind
	Target   Target
	Evidence Evidence
	Via      Entry
	// PreviewTTL is a selected legacy lifetime; zero uses the owner fallback.
	PreviewTTL time.Duration
	// Preview marks a block the legacy writer still applies.
	Preview bool
}

func (s Submission) previewIndex() int {
	if !s.Preview {
		return 0
	}
	return previewIndex(s.entry(), s.PreviewTTL)
}

// held identifies one held response: an observation may ask for several
// kinds, a derived entry answers the same root as its own response, and a
// range entry may name several prefixes holding it.
type held struct {
	id     EvidenceID
	kind   Kind
	via    Entry
	target Target
}

func (s Submission) entry() Entry {
	if s.Via != 0 {
		return s.Via
	}
	return s.Evidence.Entry()
}

func heldKeyOf(s Submission) held {
	return held{id: s.Evidence.ID(), kind: s.Kind, via: s.entry(), target: s.Target}
}

// IngressCheckpoint records the ingress decisions preceding a drain. Counters
// are a canonical QueueCounters record, copied at the handoff boundary.
// They count in-memory decisions, not durable candidate acceptance.
type IngressCheckpoint struct {
	Generation uint64       `json:"generation"`
	Sequence   uint64       `json:"sequence"`
	Cursors    QueueCursors `json:"cursors"`
	Counters   []byte       `json:"counters"`
}

// QueueSnapshot is an immutable owner publication. Revision orders committed
// database snapshots; Checkpoint acknowledges only the decisions it contains.
type QueueSnapshot struct {
	Now time.Time
	// ReadAt is the monotonic instant of the clock reading Now came from.
	// The ingress advances Now by the time elapsed since then, so work the
	// owner did between the reading and publication does not hold the
	// admission time back. Zero counts from publication.
	ReadAt     time.Time
	Inventory  *Inventory
	Items      []QueueItem
	Cursors    QueueCursors
	Revision   int
	Generation uint64
	Checkpoint *IngressCheckpoint
}

// IngressItem is an accepted submission waiting for the owner. Reports and
// Dropped are the unacknowledged tail frozen by Take.
type IngressItem struct {
	Submission Submission
	Reports    []string
	Dropped    uint32
	// Selected is the unacknowledged count, including memory merges.
	Selected    uint64
	ReportsOnly bool
	// LeaseNow is the firewall time the owner sampled for this drain.
	LeaseNow time.Time
	// selections retains each original label across execution upgrades.
	selections      [len(previewShapes)]uint64
	previews        [len(previewShapes)][]PreviewSelection
	lost            [len(previewShapes)]uint64
	lifetimes       blockLifetimes
	decision        ArrivalResult
	primaryReported bool
	key             string
}

// IngressStats counts in-memory decisions. Its counters are checkpointed;
// accepted and duplicate totals and the Critical latch are process-local.
type IngressStats struct {
	Accepted     uint64
	Duplicates   uint64
	Counters     QueueCounters
	CriticalLost uint64
}

type pending struct {
	item         IngressItem
	pos          QueueItem
	taken        bool
	ackReports   int
	ackDropped   uint32
	ackPreview   bool
	ackLifetimes blockLifetimes
	ackPreviews  [len(previewShapes)]int
}

// Ingress holds at most IngressPositions items per partition. Stored work
// cannot borrow this allocation, including while a commit awaits completion.
// Submit takes only the ingress mutex and never calls a ledger method.
type Ingress struct {
	reg         *Registry
	mu          sync.Mutex
	snap        *QueueSnapshot
	view        *QueueView
	items       []*pending
	byKey       map[string]*pending
	byEvidence  map[held]*pending
	seq         uint64
	stats       IngressStats
	cursors     QueueCursors
	generation  uint64
	revision    int
	initialized bool
	// closed refuses every later submission and snapshot for good.
	closed bool
	// mono reads the monotonic clock. Submissions are judged at the
	// snapshot's admission time plus the time elapsed since its reading.
	mono      func() time.Time
	published time.Time
	// stoppedAt is when admission last closed, zero while a usable
	// snapshot is published; criticalRefused counts the Critical arrivals
	// refused since.
	stoppedAt       time.Time
	criticalRefused uint64
	// These observers are set before any submission or drain.
	arrived   func(DrainedArrival)
	displaced func(DrainedArrival)
	// pressure wakes the owner to drain before its timer. A periodic scan
	// hands over its burst within a second; waiting for the timer lets a
	// burst past the transfer space displace held work.
	pressure chan struct{}
}

func NewIngress(reg *Registry) (*Ingress, error) {
	if reg == nil || !reg.Sealed() {
		return nil, fmt.Errorf("ingress needs a sealed producer registry")
	}
	return &Ingress{reg: reg, byKey: map[string]*pending{}, byEvidence: map[held]*pending{}, mono: time.Now, stoppedAt: time.Now(), pressure: make(chan struct{}, 1)}, nil
}

// setSnapshot publishes s, or closes admission when s is nil. Closing an
// open ingress records when it stopped; a usable snapshot clears that.
func (in *Ingress) setSnapshot(s *QueueSnapshot) {
	switch {
	case s == nil && in.snap != nil:
		in.stoppedAt, in.criticalRefused = in.mono(), 0
	case s != nil:
		in.stoppedAt, in.criticalRefused = time.Time{}, 0
	}
	in.snap = s
}

// Health reports whether the ingress admits and, while it does not, since
// when and how many Critical arrivals it refused. It is process-local, so
// it holds when the ledger is the damaged part.
func (in *Ingress) Health() IngressHealth {
	in.mu.Lock()
	defer in.mu.Unlock()
	return IngressHealth{Admitting: in.snap != nil, StoppedSince: in.stoppedAt, CriticalRefused: in.criticalRefused}
}

func (in *Ingress) lose(event QueueEvent, reason Reason, tier Tier, sev Severity) {
	_ = in.stats.Counters.Add(CountKey{Event: event, Reason: reason, Class: tier.Class, Severity: tier.Severity})
	if sev == SeverityCritical && reason != ReasonCollateral {
		in.stats.CriticalLost++
		if event == EventRefused && in.snap == nil {
			in.criticalRefused++
		}
	}
}

// Submit acknowledges memory acceptance only. An equal evidence record merges;
// a later finding is retained even while the owner persists an earlier tail.
func (in *Ingress) Submit(s Submission) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.seq++
	e := s.Evidence
	refused := func(err error, tier Tier) error {
		reason, _ := ReasonOf(err)
		in.lose(EventRefused, reason, tier, e.Severity())
		return err
	}
	if in.snap == nil {
		return refused(refuse(ReasonEngineUnavailable, "the ledger owner has published no queue snapshot"), Tier{})
	}
	if err := in.reg.Validate(e); err != nil {
		return refused(err, Tier{})
	}
	if s.PreviewTTL < 0 {
		return refused(refuse(ReasonInvalid, "response lifetime is negative"), Tier{})
	}
	if s.Preview && s.Kind != KindBlockIP && s.Kind != KindBlockSubnet {
		return refused(refuse(ReasonInvalid, "only a block can be preview-only"), Tier{})
	}
	if s.Via != 0 {
		if err := in.reg.ValidateVia(s.Via, e); err != nil {
			return refused(err, Tier{})
		}
	}
	if err := ValidateKindTarget(s.Kind, s.Target); err != nil {
		return refused(err, Tier{})
	}
	// Validate the submission envelope before merging by evidence identity.
	if err := BindTarget(s.Target, s.Via, e); err != nil {
		return refused(err, Tier{})
	}
	if h := in.byEvidence[heldKeyOf(s)]; h != nil {
		switch {
		case h.item.Submission.Evidence.Equal(e):
			in.stats.Duplicates++
		case h.item.Submission.Evidence.SameExceptFinding(e):
			in.stats.Duplicates++
			h.addReport(e.FindingID())
		default:
			return refused(h.item.Submission.Evidence.Conflict(e), Tier{})
		}
		// Legacy skipped a block any duplicate does not preview.
		if h.item.Submission.Preview && !s.Preview {
			h.item.Submission.Preview = false
			h.item.Submission.PreviewTTL = s.PreviewTTL
		}
		h.item.selectRequest(s)
		return nil
	}
	// Neither an idle owner nor a slow publication may make fresh evidence
	// look future-dated, and wall-clock steps must not move this time:
	// advance the snapshot's admission time by the monotonic time elapsed
	// since its reading.
	at := in.snap.Now
	if elapsed := in.mono().Sub(in.published); elapsed > 0 {
		at = at.Add(elapsed)
	}
	a, err := Assess(s.Target, []Evidence{e}, at)
	if err != nil {
		return refused(err, Tier{})
	}
	scope, eligible := Scope{Owner: e.Owner(), Effect: s.Kind.Effect()}, a.Reserved()
	if in.snap.Inventory == nil || !in.snap.Inventory.Current(scope.Owner) {
		scope.Owner, eligible = HostOwner(), false
	}
	p := &pending{item: IngressItem{Submission: s, key: fmt.Sprintf("in:%020d", in.seq)}}
	p.item.selectRequest(s)
	p.pos = QueueItem{Key: p.item.key, Scope: scope.Key(), Tier: a.Tier, Eligible: eligible, Queued: in.snap.Now, Seq: in.seq}
	placed, ok := in.view.Admit(p.pos)
	in.cursors = in.view.Cursors()
	if !ok {
		return refused(refuse(ReasonQueueOverflow, "queue has no position for the submission"), a.Tier)
	}
	p.pos.Partition = placed.Partition
	if placed.Displaced {
		victim := in.byKey[placed.Victim.Key]
		in.drop(victim)
		in.lose(EventEnded, ReasonQueueOverflow, victim.pos.Tier, victim.item.Submission.Evidence.Severity())
		victim.item.report(in.displaced, ArrivalResult{Err: refuse(ReasonQueueOverflow, "held submission displaced")})
	}
	in.items = append(in.items, p)
	in.byKey[p.item.key] = p
	in.byEvidence[heldKeyOf(s)] = p
	in.stats.Accepted++
	in.signalPressure(p.pos.Partition)
	return nil
}

// A zero lifetime follows policy at drain time. Keep that choice and
// the longest explicit request apart until the owner reads the policy.
type blockLifetimes struct {
	configured bool
	longest    time.Duration
}

// PreviewSelection keeps the finding and lifetime of a labeled request
// even when another submission supplies the block's policy.
type PreviewSelection struct {
	Finding  string
	Lifetime time.Duration
}

func (it *IngressItem) selectRequest(s Submission) {
	i := s.previewIndex()
	it.Selected++
	it.selections[i]++
	if !s.Preview && s.Kind.Block() {
		it.lifetimes.configured = it.lifetimes.configured || s.PreviewTTL == 0
		it.lifetimes.longest = max(it.lifetimes.longest, s.PreviewTTL)
	}
	if i == 0 || s.Kind != KindBlockIP {
		return
	}
	for _, prev := range it.previews[i] {
		if prev.Finding == s.Evidence.FindingID() {
			return
		}
	}
	if len(it.previews[i]) >= 1+MaxReportLinks {
		it.lost[i]++
		return
	}
	it.previews[i] = append(it.previews[i], PreviewSelection{s.Evidence.FindingID(), s.PreviewTTL})
}

// SelectLifetime resolves executable duplicates on the owner's frozen
// copy. A tie keeps the first choice, including a configured lifetime.
func (it *IngressItem) SelectLifetime(expiry func(Candidate) time.Duration) {
	s := &it.Submission
	if it.ReportsOnly || s.Preview || it.lifetimes.longest == 0 {
		return
	}
	longest := it.lifetimes.longest
	if it.lifetimes.configured {
		c := Candidate{Key: CandidateKey{Kind: s.Kind, Target: s.Target}, Entry: s.entry(), Check: s.Evidence.Check(), FindingID: s.Evidence.FindingID()}
		if d := expiry(c); d > longest || d == longest && s.PreviewTTL == 0 {
			longest = 0
		}
	}
	s.PreviewTTL = longest
}

// signalPressure wakes the owner once half of a partition's transfer space
// holds work no drain has taken. The send never blocks a producer: one
// pending wake covers every submission before the owner reads it.
func (in *Ingress) signalPressure(partition Partition) {
	waiting := 0
	for _, p := range in.items {
		if !p.taken && p.pos.Partition == partition {
			waiting++
		}
	}
	if waiting < IngressPositions/2 {
		return
	}
	select {
	case in.pressure <- struct{}{}:
	default:
	}
}

// Pressure delivers a wake when held work should be drained before the
// owner's drain timer.
func (in *Ingress) Pressure() <-chan struct{} { return in.pressure }

// Inventory is the inventory of the published snapshot, nil while admission
// is closed. Producers resolve claims against it, as Submit scopes them.
func (in *Ingress) Inventory() *Inventory {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.snap == nil {
		return nil
	}
	return in.snap.Inventory
}

// Refuse counts a response whose evidence could not be minted, as Submit
// counts one it refuses before assessing it.
func (in *Ingress) Refuse(err error, sev Severity) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.seq++
	reason, ok := ReasonOf(err)
	if !ok {
		reason = ReasonInvalid
	}
	in.lose(EventRefused, reason, Tier{}, sev)
}

// Close refuses every later submission and keeps admission closed whatever
// is published later. Held work can still be drained, so a stop persists a
// bounded set even while a producer keeps submitting.
func (in *Ingress) Close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.closed = true
	in.setSnapshot(nil)
}

func (p *pending) addReport(finding string) {
	for _, have := range p.item.Reports {
		if have == finding {
			return
		}
	}
	if len(p.item.Reports) < MaxReportLinks {
		p.item.Reports = append(p.item.Reports, finding)
	} else if p.item.Dropped != ^uint32(0) {
		p.item.Dropped++
	}
}

func (in *Ingress) drop(p *pending) {
	delete(in.byKey, p.item.key)
	delete(in.byEvidence, heldKeyOf(p.item.Submission))
	for i, have := range in.items {
		if have == p {
			in.items = append(in.items[:i], in.items[i+1:]...)
			break
		}
	}
}

// Clock reads the monotonic clock the ingress measures elapsed time on. The
// owner stamps a snapshot's ReadAt with it.
func (in *Ingress) Clock() time.Time {
	return in.mono()
}

// Publish cannot overwrite newer local decisions or a newer durable snapshot.
// A new generation uses a new Ingress; retained work never crosses generations.
func (in *Ingress) Publish(snap *QueueSnapshot) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.publish(snap)
}

func (in *Ingress) publish(snap *QueueSnapshot) {
	if snap == nil || in.closed {
		in.setSnapshot(nil)
		return
	}
	if in.initialized && (snap.Generation != in.generation || snap.Revision < in.revision) {
		return
	}
	if !in.initialized {
		// A checkpoint that cannot be decoded applies nothing, not even
		// the generation: admission stays closed until a usable snapshot.
		if cp := snap.Checkpoint; cp != nil {
			counts, err := UnmarshalQueueCounters(cp.Counters)
			if err != nil {
				return
			}
			in.cursors = cp.Cursors
			// Generations retain lifetime counters and the last cursor, but start
			// a new sequence. A same-generation restart resumes the checkpoint.
			// Refusals before this first snapshot are additional local decisions.
			if cp.Generation == snap.Generation {
				in.seq += cp.Sequence
			}
			for k, n := range counts.counts {
				before := in.stats.Counters.Count(k)
				if in.stats.Counters.counts == nil {
					in.stats.Counters.counts = map[CountKey]uint64{}
				}
				in.stats.Counters.counts[k] = n + min(before, ^uint64(0)-n)
			}
		}
		in.generation = snap.Generation
		in.initialized = true
	}
	// Every item must hold one position of the view: an item the view
	// would reject still raises the partition limit in rebuild.
	counts := [partitionEnd]int{}
	keys := make(map[string]bool, len(snap.Items))
	for _, it := range snap.Items {
		if !it.Partition.Valid() || it.Key == "" || it.Scope == "" || keys[it.Key] {
			in.setSnapshot(nil)
			return
		}
		keys[it.Key] = true
		counts[it.Partition]++
		if counts[it.Partition] > it.Partition.DurableCapacity() {
			in.setSnapshot(nil)
			return
		}
	}
	own := *snap
	own.Items = append([]QueueItem(nil), snap.Items...)
	in.setSnapshot(&own)
	in.revision, in.published = snap.Revision, snap.ReadAt
	if in.published.IsZero() {
		in.published = in.mono()
	}
	in.rebuild()
}

// Durable victims remain present and fixed. The view's capacity is the
// durable occupancy plus its transfer allocation, so pressure can replace
// only held work from an over-share scope or a strictly lower own tier.
func (in *Ingress) rebuild() {
	if in.snap == nil {
		return
	}
	v := NewQueueView(in.cursors)
	for p := PartitionGeneral; p < partitionEnd; p++ {
		v.limits[p] = IngressPositions
	}
	for _, it := range in.snap.Items {
		it.Fixed = true
		_ = v.Add(it)
		v.limits[it.Partition]++
	}
	for _, p := range in.items {
		owner := p.item.Submission.Evidence.Owner()
		if in.snap.Inventory == nil || !in.snap.Inventory.Current(owner) {
			p.pos.Scope = (Scope{Owner: HostOwner(), Effect: p.item.Submission.Kind.Effect()}).Key()
			p.pos.Eligible = false
		}
		// Retain the transfer allocation through handoff, even when an
		// inventory publication retires the owner of a taken item.
		pos := p.pos
		pos.Fixed = p.taken || p.item.primaryReported
		_ = v.Add(pos)
	}
	in.view = v
}

// Take freezes an owned copy of each unacknowledged report tail. Taken work
// retains transfer capacity until commit and acknowledgement both finish.
func (in *Ingress) Take(n int) []IngressItem {
	in.mu.Lock()
	defer in.mu.Unlock()
	var out []IngressItem
	for _, p := range in.items {
		if len(out) >= n {
			break
		}
		if p.taken {
			continue
		}
		p.taken = true
		it := p.item
		// If execution arrived after the preview was taken, the ledger
		// still needs the upgraded request even with identical evidence.
		it.ReportsOnly = it.primaryReported && p.ackPreview == it.Submission.Preview && p.ackLifetimes == it.lifetimes
		for i, n := range p.ackPreviews {
			it.previews[i] = slices.Clone(it.previews[i][n:])
		}
		it.Reports = append([]string(nil), p.item.Reports[p.ackReports:]...)
		it.Dropped = p.item.Dropped - p.ackDropped
		out = append(out, it)
	}
	in.rebuild()
	return out
}

func (in *Ingress) Release(items []IngressItem) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, it := range items {
		if p := in.byKey[it.key]; p != nil {
			p.taken = false
		}
	}
	in.rebuild()
}

// Complete acknowledges only the taken tail. Later reports and any
// upgrade from preview to execution remain held for the next drain.
// revision is the last committed group revision, including checkpoints.
func (in *Ingress) Complete(items []IngressItem, revision int, snap *QueueSnapshot) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, it := range items {
		if p := in.byKey[it.key]; p != nil && p.taken {
			p.ackReports += len(it.Reports)
			p.ackDropped += it.Dropped
			p.item.primaryReported = true
			p.item.Selected -= it.Selected
			for i, n := range it.selections {
				p.item.selections[i] -= n
				p.ackPreviews[i] += len(it.previews[i])
				p.item.lost[i] -= it.lost[i]
			}
			p.ackPreview = it.Submission.Preview
			p.ackLifetimes = it.lifetimes
			p.item.decision = it.decision
			if p.ackReports < len(p.item.Reports) || p.ackDropped < p.item.Dropped || p.item.Selected != 0 {
				p.taken = false
			} else {
				in.drop(p)
			}
		}
	}
	// A stale or other-generation snapshot must not leave the previous
	// occupancy usable after acknowledgement, even if its read succeeded.
	in.revision = max(in.revision, revision)
	in.setSnapshot(nil)
	in.publish(snap)
	in.rebuild()
}

// Checkpoint copies the current cursor and fixed-dimensional counts. A
// failed transaction never acknowledges it; later submissions keep advancing.
func (in *Ingress) Checkpoint() IngressCheckpoint {
	in.mu.Lock()
	defer in.mu.Unlock()
	counts, _ := in.stats.Counters.MarshalBinary()
	return IngressCheckpoint{Generation: in.generation, Sequence: in.seq, Cursors: in.cursors, Counters: counts}
}

// HoldsLocal reports whether a held request to block target, taken or
// not, came from anything but central intelligence. Such a request may
// claim the address's central block, so the owner keeps that block.
func (in *Ingress) HoldsLocal(target Target) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, p := range in.items {
		s := p.item.Submission
		if s.Kind == KindBlockIP && s.entry() != EntryCentral && s.Target == target {
			return true
		}
	}
	return false
}

func (in *Ingress) Len() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.items)
}

func (in *Ingress) Stats() IngressStats {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := in.stats
	out.Counters = QueueCounters{counts: make(map[CountKey]uint64, len(in.stats.Counters.counts))}
	for k, n := range in.stats.Counters.counts {
		out.Counters.counts[k] = n
	}
	return out
}

// DrainReport counts durable decisions made by one drain.
type DrainReport struct{ Queued, Coalesced, Refused, Failed int }

// DrainedArrival counts selections with the same preview label and ledger decision.
type DrainedArrival struct {
	Submission   Submission
	Preview      string
	Previews     []PreviewSelection
	LostPreviews uint64
	Result       ArrivalResult
	Selected     uint64
}

func (it IngressItem) report(observer func(DrainedArrival), result ArrivalResult) {
	if observer == nil {
		return
	}
	// Only the effective request creates or claims a candidate. Other selections
	// merged into it keep their own labels on the coalesced count.
	created, claimed := result.Created, result.Claimed
	primary := it.Submission.previewIndex()
	for i, n := range it.selections {
		if n != 0 {
			result.Created = created && i == primary
			result.Claimed = nil
			if i == primary {
				result.Claimed = claimed
			}
			observer(DrainedArrival{Submission: it.Submission, Preview: previewShapes[i].name,
				Previews: it.previews[i], LostPreviews: it.lost[i], Result: result, Selected: n})
		}
	}
}

// ObserveArrivals hands fn each committed or isolated submission with the ledger's
// decision on it, as every later drain commits them. Set it before the
// first drain; fn runs on the draining goroutine.
func (in *Ingress) ObserveArrivals(fn func(DrainedArrival)) { in.arrived = fn }

// ObserveDisplacements hands fn each held submission lost to queue pressure.
// Set it before the first submission. fn runs under the ingress mutex on the
// submitting goroutine and must not call the ingress or ledger.
func (in *Ingress) ObserveDisplacements(fn func(DrainedArrival)) { in.displaced = fn }

// Drain checkpoints ingress decisions even with no held items. Transient
// errors release work; only damaged arrivals are isolated and counted lost.
// When that damage is the only failure, admission stays open and the error
// is ErrArrivalsIsolated with the damage. A later failure retains both
// causes without ErrArrivalsIsolated. One owner serializes Drain with every
// other mutating ledger operation.
func (in *Ingress) Drain(l Ledger, limit int, request func(Submission) (CandidateRequest, error)) (DrainReport, error) {
	items := in.Take(min(limit, MaxArrivalGroup))
	return in.DrainTaken(l, items, request)
}

// DrainTaken persists the group frozen by Take. The owner can record a
// fresh clock reading after freezing it, so observations submitted during
// that reading stay held for a later group rather than looking future-dated.
// Errors release the group just as Drain does.
func (in *Ingress) DrainTaken(l Ledger, items []IngressItem, request func(Submission) (CandidateRequest, error)) (DrainReport, error) {
	var report DrainReport
	arrivals := make([]Arrival, 0, len(items))
	for _, it := range items {
		var req CandidateRequest
		if !it.ReportsOnly {
			var err error
			req, err = request(it.Submission)
			if err != nil {
				in.Release(items)
				return report, err
			}
			req.Preview = req.Preview || it.Submission.Preview
			req.LeaseNow = it.LeaseNow
		}
		arrivals = append(arrivals, Arrival{
			Request: req, Evidence: it.Submission.Evidence, Reports: it.Reports, Dropped: it.Dropped,
			ReportsOnly: it.ReportsOnly, PrimaryReported: it.primaryReported,
		})
	}
	checkpoint := in.Checkpoint()
	results, revision, err := l.EnqueueGroup(arrivals, &checkpoint)
	if err != nil && !errors.Is(err, ErrCorruptRecord) {
		in.Release(items)
		return report, err
	}
	done := items
	var first, damage error
	if err != nil {
		// Damage an empty group also meets is shared, not an arrival's:
		// every item goes back and none is counted lost.
		if _, revision, err = l.EnqueueGroup(nil, &checkpoint); err != nil {
			in.Release(items)
			return report, err
		}
		done = nil
		results = nil
	isolating:
		for i, a := range arrivals {
			one, committed, oneErr := l.EnqueueGroup([]Arrival{a}, &checkpoint)
			switch {
			case errors.Is(oneErr, ErrCorruptRecord):
				lost := in.discard(items[i])
				report.Failed++
				lost.report(in.arrived, ArrivalResult{Err: oneErr})
				if damage == nil {
					damage = oneErr
				}
			case oneErr != nil:
				in.Release(items[i:])
				first = oneErr
				break isolating
			default:
				revision = committed
				done = append(done, items[i])
				results = append(results, one...)
			}
		}
		// Discard decisions belong to a separate checkpoint after the failed
		// candidate transactions. A failure leaves them pending for the next drain.
		checkpoint = in.Checkpoint()
		if _, committed, checkpointErr := l.EnqueueGroup(nil, &checkpoint); checkpointErr != nil {
			if first == nil {
				first = checkpointErr
			}
		} else {
			revision = committed
		}
	}
	// Results follow the committed items in order.
	for i, r := range results {
		switch {
		case r.Err != nil:
			report.Refused++
		case r.Created:
			report.Queued++
		default:
			report.Coalesced++
		}
		// A reports-only write returns no candidate. Its selections share
		// the original decision, without repeating creation or a claim.
		if done[i].ReportsOnly && r.Err == nil {
			r = done[i].decision
		}
		done[i].decision = ArrivalResult{Candidate: r.Candidate, Err: r.Err}
		done[i].report(in.arrived, r)
	}
	snap, err := l.QueueSnapshot()
	if err != nil {
		snap = nil
		if first == nil {
			first = err
		}
	}
	// A readable snapshot does not mean an isolating drain succeeded.
	// Reopening here would reset the stop on every failed retry before the
	// owner can close admission again.
	if first != nil {
		snap = nil
	}
	in.Complete(done, revision, snap)
	if damage != nil {
		if first == nil {
			// Everything else committed: one damaged record is not proof the
			// ledger failed, so admission stays open.
			first = fmt.Errorf("%w: %w", ErrArrivalsIsolated, damage)
		} else {
			// Recovery from the later failure cannot recover discarded work;
			// retain the damage so the owner can keep its operator signal.
			first = fmt.Errorf("%w; isolated arrival damage: %w", first, damage)
		}
	}
	return report, first
}

func (in *Ingress) discard(it IngressItem) IngressItem {
	in.mu.Lock()
	defer in.mu.Unlock()
	var lost IngressItem
	if p := in.byKey[it.key]; p != nil {
		lost = p.item
		in.seq++
		in.lose(EventEnded, ReasonInvalid, p.pos.Tier, p.item.Submission.Evidence.Severity())
		in.drop(p)
	}
	in.rebuild()
	return lost
}

// Validate rejects a stale generation, regressed decision sequence or counters.
// Identical checkpoints are idempotent when damage isolation splits a group.
func (c IngressCheckpoint) Validate(previous *IngressCheckpoint, generation uint64) error {
	if c.Generation == 0 || c.Generation != generation || !validCursor(c.Cursors.General) || !validCursor(c.Cursors.Reserved) {
		return ErrTransitionConflict
	}
	counts, err := UnmarshalQueueCounters(c.Counters)
	if err != nil {
		return err
	}
	if previous == nil {
		return nil
	}
	if previous.Generation == c.Generation {
		if c.Sequence < previous.Sequence {
			return ErrTransitionConflict
		}
		if c.Sequence == previous.Sequence && (c.Cursors != previous.Cursors || !bytes.Equal(c.Counters, previous.Counters)) {
			return ErrTransitionConflict
		}
	}
	old, err := UnmarshalQueueCounters(previous.Counters)
	if err != nil {
		return err
	}
	for k, n := range old.counts {
		if counts.Count(k) < n {
			return ErrTransitionConflict
		}
	}
	return nil
}
