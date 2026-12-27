package learn

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/store"
)

// Engine limits. BenchmarkPublishTurn took 2.5 to 3.4 ms of ledger work for
// a report joining a single-anchor ledger; native calls measured about 2 ms
// per report. Larger ledgers need separate measurements.
const (
	EngineTick         = 10 * time.Second
	RepairBatch        = 10
	AuditOverdueAfter  = 24 * time.Hour
	RequestErrorPasses = 3
)

// Operator actions.
const (
	ActionSpam   = "spam"
	ActionForget = "forget"
)

// Per-cluster and overall operator results. A skipped part reads
// "skipped:<reason>".
const (
	ResultCommitted = "committed"
	ResultDuplicate = "duplicate"
	ResultPending   = "pending"
	// ResultDeferred: nothing was reserved or changed, so nothing finishes
	// the request in the background; a new run is needed.
	ResultDeferred = "deferred"
	// ResultFailed: the request failed before anything was reserved. It
	// changed nothing; a run with the same ID or a new one is safe.
	ResultFailed    = "failed"
	ResultForgotten = "forgotten"
	ResultNoMatch   = "no-match"
	ResultPartial   = "partial"
	ResultSkipped   = "skipped"
)

// Engine errors.
var (
	ErrLearningOff    = errors.New("learning is not active")
	ErrRequestReused  = errors.New("request ID was used with a different action or file")
	ErrNoDigest       = errors.New("the file has no usable text to learn from")
	ErrUnknownAnchor  = fmt.Errorf("%w: storage returned an anchor the ledger does not know", ErrStateMismatch)
	errEngineStopped  = errors.New("the learning engine has stopped")
	errCallerStopped  = errors.New("the learning caller stopped waiting")
	errDeferSeed      = errors.New("the digest's earlier cluster is still being removed")
	errTargetNotReady = errors.New("a joined cluster has an unfinished publication")
)

// Candidate is a report: the reporting tenant's UID and a bounded message
// snapshot. Ref is opaque to the engine.
type Candidate struct {
	UID      int
	Snapshot []byte
	Ref      string
}

// Outcome is what became of a candidate. Pending clusters were reserved and
// keep publishing in the background; Deferred means nothing was reserved
// and the candidate should come back later.
type Outcome struct {
	Ref        string
	Committed  []uint64
	Duplicates []uint64
	Pending    []uint64
	Skips      []Skip
	Deferred   bool
	Err        error
}

// OperatorRequest is one file of csm antispam learn.
type OperatorRequest struct {
	Action      string
	RequestID   string
	Snapshot    []byte
	SnapshotSHA string
}

// OperatorResult is the per-cluster outcome of one operator request.
type OperatorResult struct {
	RequestID string
	Clusters  []ClusterOutcome
	// Digests are the file's full text digests, for the audit record.
	Digests []Digest
	Outcome string
	ExitOK  bool
}

// EngineConfig is what the engine needs from the daemon.
type EngineConfig struct {
	Client         nativeClient
	Ledger         *Ledger
	Bodies         *Bodies
	HashGeneration string
	Prefix         string
	// Now reads the wall clock; nil means time.Now.
	Now func() time.Time
	// TickEvery spaces background turns; zero means EngineTick.
	TickEvery time.Duration
	// OnReportCommit observes a durable Spam folder contribution, including
	// one completed by a background retry. It must not block the owner.
	OnReportCommit func()
	// OnStateMismatch observes the moment learning freezes because its
	// ledger and storage disagree, with the evidence. It must not block the
	// owner.
	OnStateMismatch func(detail string)
	// OnUnstableAnchor observes a cluster retired because rspamd no longer
	// hashes its stored message to its anchor. It must not block the owner.
	OnUnstableAnchor func(detail string)
}

// A learningTurn follows one intent. Keep the latest committed outcome
// local to the turn so returning it needs no further ledger access.
type learningTurn struct {
	*Engine
	recorded OperatorResult
}

type request struct {
	fn   func()
	done chan struct{}
}

// Engine is the one owner of the learning ledger and of every native
// mutation: one goroutine serializes assignment, reservation,
// publication, audits, retirement and operator requests.
type Engine struct {
	cfg      EngineConfig
	pub      *Publisher
	requests chan request
	done     chan struct{}

	mu        sync.Mutex
	gate      antispam.LearningGate
	gateEpoch uint64
	// openedAt is when the gate last opened. Audits run only while it is
	// open, so the overdue clock starts here.
	openedAt time.Time
	// paused: the daemon holds native work for a reconcile pass. Unlike a
	// closed gate it owes no audit rotation; the next SetGate lifts it.
	paused    bool
	runCtx    context.Context
	cancel    context.CancelFunc
	published []antispam.Problem
	// Audit progress for Stats and Problems.
	oldest, statAudit time.Time
	statRepaired      uint64

	// Owned by the engine goroutine.
	seenEpoch    uint64
	started      bool
	recovered    bool
	settled      bool
	bindErr      error
	frozen       bool
	stateErr     error
	bodyErr      bool
	requestFails int
	capacity     map[int]bool
}

// NewEngine returns an engine; Run starts it.
func NewEngine(cfg EngineConfig) *Engine {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.TickEvery <= 0 {
		cfg.TickEvery = EngineTick
	}
	p := NewPublisher(cfg.Client, cfg.Ledger, cfg.Bodies)
	p.now = cfg.Now
	p.onUnstable = cfg.OnUnstableAnchor
	return &Engine{cfg: cfg, pub: p, requests: make(chan request), done: make(chan struct{}), capacity: map[int]bool{}}
}

// Run serves requests and background turns until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	defer close(e.done)
	e.mu.Lock()
	e.runCtx = ctx
	e.mu.Unlock()
	e.start()
	tick := time.NewTicker(e.cfg.TickEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-e.requests:
			r.fn()
			close(r.done)
		case <-tick.C:
			if turn, end, ok := e.turnCtx(ctx); ok {
				e.background(turn)
				end()
			}
			e.refresh()
		}
	}
}

// SetGate applies the reconcile pass's gate and lifts a pause. Closing it
// cancels native calls and waits for their turn to finish within their own
// deadlines; reopening a closed gate owes a full audit rotation before
// fresh matching, as after a restart.
func (e *Engine) SetGate(g antispam.LearningGate) {
	e.mu.Lock()
	wasOpen := e.gate.Install && e.gate.Publish
	if wasOpen && (!g.Install || !g.Publish) {
		e.gateEpoch++
	}
	if !wasOpen && g.Install && g.Publish {
		e.openedAt = e.cfg.Now()
	}
	e.gate, e.paused = g, false
	e.stopLocked(!g.Install || !g.Publish)
}

// Pause holds native work while the daemon reconciles rspamd, draining
// calls in flight like a closed gate. A pause loses no verified target, so
// it owes no audit rotation.
func (e *Engine) Pause() {
	e.mu.Lock()
	e.paused = true
	e.stopLocked(true)
}

// stopLocked cancels native work when stop is set, unlocks e.mu, and waits
// for the owner to finish its current turn.
func (e *Engine) stopLocked(stop bool) {
	if stop && e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	running := e.runCtx != nil
	e.mu.Unlock()
	if stop && running {
		// A barrier on the existing owner queue waits for the journal and
		// problem snapshot as well as the canceled call. A stopped owner
		// has already drained its work.
		_ = e.do(context.Background(), func() {})
	}
}

// Publishing reports whether the reconcile gate allows native work and
// no reconciliation pause is holding it.
func (e *Engine) Publishing() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.gate.Install && e.gate.Publish && !e.paused
}

// turnCtx starts native work if the gate allows it.
func (e *Engine) turnCtx(caller context.Context) (context.Context, func(), bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.gate.Install || !e.gate.Publish || e.paused || caller.Err() != nil {
		return nil, nil, false
	}
	parent := e.runCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancelCause := context.WithCancelCause(parent)
	cancel := func() { cancelCause(nil) }
	stop := context.AfterFunc(caller, func() { cancelCause(errCallerStopped) })
	e.cancel = cancel
	return ctx, func() { stop(); cancel() }, true
}

// Problems returns the learner's current problems, one per reason, in a
// fixed order.
func (e *Engine) Problems() []antispam.Problem {
	e.mu.Lock()
	defer e.mu.Unlock()
	ps := slices.Clone(e.published)
	if !e.gate.Install || !e.gate.Publish {
		return ps
	}
	// A persisted rotation can predate the current period of learning.
	since := e.openedAt
	if e.oldest.After(since) {
		since = e.oldest
	}
	if e.cfg.Now().Sub(since) > AuditOverdueAfter {
		ps = append(ps, antispam.Problem{Code: antispam.CodeLearning, Severity: antispam.Warning, Key: antispam.ReasonAuditOverdue,
			Detail: "the anchor audit has not completed a rotation within " + AuditOverdueAfter.String()})
	}
	return ps
}

// do runs fn on the owner. It returns an error only when fn did not run, so
// a caller that gave up meanwhile still reads what fn did.
func (e *Engine) do(ctx context.Context, fn func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r := request{fn: fn, done: make(chan struct{})}
	select {
	case e.requests <- r:
	case <-ctx.Done():
		return ctx.Err()
	case <-e.done:
		return errEngineStopped
	}
	// Once handed off, the owner still borrows the snapshot and result.
	// Cancellation stops native work, but cannot release those objects early.
	<-r.done
	return nil
}

// start binds the ledger without touching retained bodies while suspended.
func (e *Engine) start() {
	if e.started && e.bindErr == nil {
		return
	}
	if !e.started {
		e.started = true
	}
	e.bindErr = e.cfg.Ledger.Bind(e.cfg.HashGeneration, e.cfg.Prefix)
	if e.bindErr != nil && !errors.Is(e.bindErr, ErrStateMismatch) {
		e.bindErr = fmt.Errorf("%w: %w", ErrStateIO, e.bindErr)
	}
	e.refresh()
}

// prepare recovers and retires before admitting work, including between ticks.
func (e *Engine) prepare(ctx context.Context) error {
	if err := e.prepareState(ctx); err != nil {
		return err
	}
	if err := e.recover(ctx); err != nil {
		return err
	}
	return e.pub.cleanup(ctx)
}

// Durable retirement must precede publication even when retained bodies
// cannot be cleaned up. Otherwise expired anchors keep scoring mail.
func (e *Engine) prepareState(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	epoch := e.gateEpoch
	e.mu.Unlock()
	if e.seenEpoch != epoch {
		e.seenEpoch = epoch
		e.pub.audit.init = false
		e.pub.owe("")
	}
	e.start()
	if e.bindErr != nil {
		return e.bindErr
	}
	if e.frozen {
		return ErrStateMismatch
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := e.pub.retireDue(e.cfg.Now())
	return err
}

func (e *Engine) recover(ctx context.Context) error {
	if !e.recovered {
		if err := e.recoverBodies(ctx); err != nil {
			return err
		}
		e.recovered = true
	}
	return nil
}

// settle records requests that ended with no outcome and no reservation as
// failed: nothing else finishes them. The owner runs one request at a time,
// so between turns such a record is a failure, a crash or a lost write.
func (e *Engine) settle() error {
	if e.settled {
		return nil
	}
	if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
		var ended []OpRecord
		if err := tx.tx.ForEach(store.LearnOpsBucket, func(_, data []byte) error {
			var o OpRecord
			if err := json.Unmarshal(data, &o); err != nil {
				return errors.New("learning ledger request record is unreadable")
			}
			if !o.Done && (o.Outcome == nil || o.Outcome.Outcome == "") {
				ended = append(ended, o)
			}
			return nil
		}); err != nil {
			return err
		}
		for _, o := range ended {
			if _, reserved, err := tx.Intent(o.RequestID); err != nil {
				return err
			} else if reserved {
				continue
			}
			if o.Outcome == nil {
				o.Outcome = &OpOutcome{}
			}
			o.Outcome.Outcome = ResultFailed
			if err := tx.PutOp(o); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	e.settled = true
	return nil
}

// note turns an error into the problem state it reveals.
func (e *Engine) note(err error) {
	if errors.Is(err, ErrStateIO) {
		e.stateErr = err
	}
	if errors.Is(err, ErrStateMismatch) {
		e.freeze(err.Error())
	}
	if errors.Is(err, ErrBodyInvalid) {
		e.bodyErr = true
	}
	if errors.Is(err, ErrReadFailed) && !errors.Is(err, context.Canceled) {
		e.requestFails++
	}
}

// freeze holds admissions and reports why, once per engine.
func (e *Engine) freeze(detail string) {
	if e.frozen {
		return
	}
	e.frozen = true
	if e.cfg.OnStateMismatch != nil {
		e.cfg.OnStateMismatch(detail)
	}
}

// mismatchDetail names the digests the ledger could not resolve and the
// lookup that found them, by 16-digit prefix.
func mismatchDetail(unknown []Digest, insp Inspection) string {
	var b strings.Builder
	b.WriteString("lookup named digests the ledger cannot resolve:")
	for _, d := range unknown {
		b.WriteString(" " + shortDigest(d))
	}
	b.WriteString("; lookup:")
	for _, r := range insp.Results {
		fmt.Fprintf(&b, " queried=%s found=%t stored=%s prob=%.2f;", shortDigest(r.Queried), r.Found, shortDigest(r.Stored), r.Prob)
	}
	return b.String()
}

func shortDigest(d Digest) string {
	if len(d) > 16 {
		return string(d[:16])
	}
	return string(d)
}

// recoverBodies removes staged and committed bodies that no cluster or
// open intent references.
func (e *Engine) recoverBodies(ctx context.Context) error {
	refs := map[string]bool{}
	err := e.cfg.Ledger.View(func(v LedgerView) error {
		if err := v.tx.ForEach(store.LearnClustersBucket, func(_, data []byte) error {
			var c Cluster
			if err := json.Unmarshal(data, &c); err != nil {
				return errors.New("learning ledger cluster is unreadable")
			}
			refs[BodyName(c.ID)] = true
			return nil
		}); err != nil {
			return err
		}
		return v.tx.ForEach(store.LearnIntentsBucket, func(_, data []byte) error {
			var i Intent
			if err := json.Unmarshal(data, &i); err != nil {
				return errors.New("learning ledger intent is unreadable")
			}
			if i.Seed != nil {
				refs[i.Seed.Staged] = true
			}
			return nil
		})
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	orphans, err := e.cfg.Bodies.Orphans(func(name string) bool { return refs[name] })
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	for _, name := range orphans {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.cfg.Bodies.RemoveOrphan(name); err != nil {
			return fmt.Errorf("%w: %w", ErrStateIO, err)
		}
	}
	return nil
}

// background runs retirement before reconstruction, one audit turn, one
// repair turn and the open intents.
func (e *Engine) background(ctx context.Context) {
	if err := e.prepareState(ctx); err != nil {
		e.note(err)
		return
	}
	// Cleanup failures hold admissions, but must not hold native deletion.
	errs := []error{e.recover(ctx), e.settle()}
	now := e.cfg.Now()
	prog, err := e.pub.AuditTurn(ctx, AuditBatch, now)
	errs = append(errs, err)
	e.mu.Lock()
	e.statRepaired = e.pub.audit.reconstructed
	if err == nil {
		e.oldest = prog.OldestUnchecked
		if prog.RotationDone {
			e.statAudit = now
		}
	}
	e.mu.Unlock()
	_, err = e.pub.RepairTurn(ctx, RepairBatch)
	errs = append(errs, err, e.resume(ctx))
	err = errors.Join(errs...)
	e.note(err)
	if err == nil {
		e.bodyErr = false
		e.stateErr = nil
		e.requestFails = 0
	}
}

// resume publishes and commits open intents.
func (e *Engine) resume(ctx context.Context) error {
	var ids []string
	if err := e.cfg.Ledger.View(func(v LedgerView) error {
		return v.tx.ForEach(store.LearnIntentsBucket, func(k, _ []byte) error {
			ids = append(ids, string(k))
			return nil
		})
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	var errs []error
	for _, id := range ids {
		intent, ok, err := e.loadIntent(id)
		if ok {
			turn := learningTurn{Engine: e}
			_, _, err = turn.publish(ctx, intent)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// probeMessage is plain text long enough to hash to one digest. It is
// inspected, never learned.
const probeMessage = "From: csm@localhost\r\nSubject: csm learning probe\r\n\r\n" +
	"This fixed message lets the security monitor confirm that rspamd can inspect a plain text message and query its fuzzy storage. " +
	"It is never learned and never stored. The words below only make the text long enough to be hashed: " +
	"alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu.\r\n"

// ProbeStorage inspects probeMessage. It returns nil only when storage
// answered the probe's one digest, which shows the controller, the plugin
// and fuzzy storage serve an ordinary body.
func (e *Engine) ProbeStorage(ctx context.Context) error {
	var err error
	if doErr := e.do(ctx, func() { err = e.probe(ctx) }); doErr != nil {
		return doErr
	}
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (e *Engine) probe(caller context.Context) error {
	ctx, end, ok := e.turnCtx(caller)
	if !ok {
		if err := caller.Err(); err != nil {
			return err
		}
		return errors.New("learning is not publishing")
	}
	defer end()
	insp, err := e.cfg.Client.Inspect(ctx, []byte(probeMessage))
	if err != nil {
		return err
	}
	if insp.Distinct != 1 {
		return fmt.Errorf("probe inspection queried %d digests, want 1", insp.Distinct)
	}
	return nil
}

// SubmitReport admits one report. A closed gate or frozen ledger defers it
// without reading the snapshot. A canceled caller gets its context error
// if interrupted before reservation. Reserved clusters keep publishing.
func (e *Engine) SubmitReport(ctx context.Context, c Candidate) (Outcome, error) {
	out := Outcome{Ref: c.Ref, Deferred: true}
	if !e.Publishing() {
		return out, nil
	}
	err := e.do(ctx, func() { out = e.report(ctx, c) })
	if err == nil && out.Deferred && (out.Err == nil || errors.Is(out.Err, context.Canceled)) {
		err = ctx.Err()
	}
	if err != nil {
		return Outcome{Ref: c.Ref, Deferred: true}, err
	}
	return out, nil
}

func (e *Engine) report(caller context.Context, c Candidate) Outcome {
	out := Outcome{Ref: c.Ref, Deferred: true}
	defer e.refresh()
	ctx, end, ok := e.turnCtx(caller)
	if !ok {
		return out
	}
	defer end()
	if err := e.prepare(ctx); err != nil {
		e.note(err)
		out.Err = err
		return out
	}
	turn := learningTurn{Engine: e}
	res, err := turn.admit(ctx, Source{UID: c.UID, BodyLen: int64(len(c.Snapshot))}, c.Snapshot, "")
	e.note(err)
	if err == nil {
		e.requestFails = 0
	}
	return Outcome{Ref: c.Ref, Committed: res.committed, Duplicates: res.duplicates, Pending: res.pending, Skips: res.skips, Deferred: res.deferred, Err: err}
}

type admitResult struct {
	committed, duplicates, pending []uint64
	skips                          []Skip
	digests                        []Digest
	deferred                       bool
}

func digestsOf(insp Inspection) []Digest {
	ds := make([]Digest, 0, len(insp.Results))
	for _, r := range insp.Results {
		ds = append(ds, r.Queried)
	}
	return ds
}

// admit inspects, assigns, reserves and publishes one snapshot.
func (e *learningTurn) admit(ctx context.Context, src Source, snapshot []byte, intentID string) (admitResult, error) {
	if len(snapshot) > MaxBody {
		return admitResult{skips: []Skip{{Reason: SkipNoDigest}}}, errors.New("message is larger than the learning limit")
	}
	if snapshot = textOnlyMessage(snapshot); snapshot == nil {
		return admitResult{skips: []Skip{{Reason: SkipNoDigest}}}, nil
	}
	src.BodyLen = int64(len(snapshot))
	if err := ctx.Err(); err != nil {
		return admitResult{deferred: true}, err
	}
	insp, err := e.cfg.Client.Inspect(ctx, snapshot)
	if err != nil {
		return admitResult{deferred: true}, fmt.Errorf("%w: %w", ErrReadFailed, err)
	}
	digests := digestsOf(insp)
	if err = ctx.Err(); err != nil {
		return admitResult{deferred: true, digests: digests}, err
	}
	if src.Operator {
		if recordErr := e.recordOperatorDigests(intentID, digests); recordErr != nil {
			return admitResult{deferred: true, digests: digests}, recordErr
		}
	}
	gaps, err := e.gaps()
	if err != nil {
		return admitResult{deferred: true, digests: digests}, err
	}
	var a Admission
	if viewErr := e.cfg.Ledger.View(func(v LedgerView) error {
		var assignErr error
		a, assignErr = Assign(insp, src, v, gaps)
		return assignErr
	}); viewErr != nil {
		err = fmt.Errorf("%w: %w", ErrStateIO, viewErr)
		return admitResult{deferred: true, digests: digests}, err
	}
	if allNewParts(a, insp) {
		pa, part, partErr := e.seedFromPart(ctx, src, snapshot, insp, gaps)
		if partErr != nil {
			return admitResult{deferred: true, digests: digests}, partErr
		}
		if part != nil {
			a, snapshot = pa, part
		}
	}
	res := admitResult{skips: a.Skips, duplicates: a.Duplicates, digests: digests}
	switch {
	case len(a.Mismatch) > 0:
		e.freeze(mismatchDetail(a.Mismatch, insp))
		return admitResult{deferred: true, digests: digests}, nil
	case len(a.DeleteZero) > 0:
		return admitResult{deferred: true, digests: digests}, e.scheduleZero(a.DeleteZero)
	case a.Defer:
		return admitResult{deferred: true, digests: digests}, nil
	}
	key := src.UID
	if src.Operator {
		key = -1
	}
	full := slices.ContainsFunc(a.Skips, func(s Skip) bool {
		return s.Reason == SkipAccountCapacity || s.Reason == SkipOperatorCapacity
	})
	if full {
		e.capacity[key] = true
	} else if len(a.Joins) > 0 || a.Seed != nil {
		delete(e.capacity, key)
	}
	if len(a.Joins) == 0 && a.Seed == nil {
		return res, nil
	}
	intent, err := e.reserve(ctx, src, a, snapshot, intentID, digests)
	if errors.Is(err, errDeferSeed) || errors.Is(err, errTargetNotReady) {
		return admitResult{deferred: true, digests: digests}, nil
	}
	if err != nil {
		return admitResult{deferred: true, digests: digests}, err
	}
	e.stateErr = nil
	res.committed, res.pending, err = e.publish(ctx, intent)
	return res, err
}

// allNewParts reports an admission that refused every digest of a report
// with several parts because none of them is learned yet.
func allNewParts(a Admission, insp Inspection) bool {
	if insp.Distinct < 2 || len(a.Skips) != insp.Distinct {
		return false
	}
	for _, s := range a.Skips {
		if s.Reason != SkipMultipartSeed {
			return false
		}
	}
	return true
}

// seedFromPart retries a report whose parts are all new with one text part
// at a time, the largest first. A single-part message qualifies when its own
// inspection is exactly one still-new digest of the report, so publishing it
// adds only that digest. It returns the admission and the body to store, or
// a nil body when no part qualifies.
func (e *Engine) seedFromPart(ctx context.Context, src Source, snapshot []byte, insp Inspection, gaps map[uint64]bool) (Admission, []byte, error) {
	report := map[Digest]bool{}
	for _, r := range insp.Results {
		report[r.Queried] = true
	}
	for part := range textPartMessages(snapshot, insp.Distinct) {
		pi, err := e.cfg.Client.Inspect(ctx, part)
		if errors.Is(err, ErrMessageRejected) {
			continue
		}
		if err != nil {
			return Admission{}, nil, fmt.Errorf("%w: %w", ErrReadFailed, err)
		}
		if pi.Distinct != 1 || pi.Results[0].Found || !report[pi.Results[0].Queried] {
			continue
		}
		src.BodyLen = int64(len(part))
		var a Admission
		if err := e.cfg.Ledger.View(func(v LedgerView) error {
			var assignErr error
			a, assignErr = Assign(pi, src, v, gaps)
			return assignErr
		}); err != nil {
			return Admission{}, nil, fmt.Errorf("%w: %w", ErrStateIO, err)
		}
		for _, r := range insp.Results {
			if r.Queried != pi.Results[0].Queried {
				a.Skips = append(a.Skips, Skip{Digest: r.Queried, Reason: SkipMultipartSeed})
			}
		}
		return a, part, nil
	}
	return Admission{}, nil, nil
}

// gaps lists clusters whose positive anchor has a publication in progress;
// key 0 stands for every fresh match while the startup or rebuild rotation
// is owed.
func (e *Engine) gaps() (map[uint64]bool, error) {
	gaps := map[uint64]bool{}
	if !e.pub.FreshMatchingAllowed() {
		gaps[0] = true
	}
	err := e.scanTargets(func(t Target) {
		if t.T > 0 && t.Phase != PhaseIdle {
			gaps[t.ClusterID] = true
		}
	})
	if err != nil {
		return nil, err
	}
	// An idle target may still have an uncommitted contribution. Do not
	// count that UID or mark again before its reservation is resolved.
	err = e.cfg.Ledger.View(func(v LedgerView) error {
		return v.tx.ForEach(store.LearnIntentsBucket, func(_, data []byte) error {
			var i Intent
			if decodeErr := json.Unmarshal(data, &i); decodeErr != nil {
				return errors.New("learning ledger intent is unreadable")
			}
			for _, c := range i.Clusters {
				if !c.Done {
					gaps[c.ClusterID] = true
				}
			}
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	return gaps, nil
}

func (e *Engine) scanTargets(fn func(Target)) error {
	err := e.cfg.Ledger.View(func(v LedgerView) error {
		return v.tx.ForEach(store.LearnTargetsBucket, func(_, data []byte) error {
			var t Target
			if err := json.Unmarshal(data, &t); err != nil {
				return errors.New("learning ledger target is unreadable")
			}
			fn(t)
			return nil
		})
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	return nil
}

// scheduleZero queues deletion of zero-target digests that reappeared.
func (e *Engine) scheduleZero(ds []Digest) error {
	for _, d := range ds {
		t, err := e.pub.target(d)
		if err != nil {
			return err
		}
		if t.Phase == PhaseIdle {
			if err := e.pub.setPhase(t, PhaseRead, nil); err != nil && !errors.Is(err, errTargetMoved) {
				return err
			}
		}
	}
	return nil
}

func newIntentID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// reserve durably records an admission before any native send: for a seed,
// the body is staged, committed under its cluster ID and synced first.
func (e *learningTurn) reserve(ctx context.Context, src Source, a Admission, snapshot []byte, id string, digests []Digest) (reserved Intent, retErr error) {
	bodyStaged := false
	defer func() {
		if retErr != nil && bodyStaged {
			// Recovery retries only on an active turn, never after disable.
			e.recovered = false
		}
	}()
	if err := ctx.Err(); err != nil {
		return Intent{}, err
	}
	if id == "" {
		id = newIntentID()
	}
	now := e.cfg.Now().UTC()
	kind := IntentReport
	if src.Operator {
		kind = IntentOperator
	}
	intent := Intent{ID: id, Kind: kind, UID: src.UID, MarkID: src.MarkID, Admitted: now}
	var charge Usage
	var seed *Seed
	var seedID uint64
	if a.Seed != nil {
		if err := e.cfg.Ledger.View(func(v LedgerView) error {
			t, ok, err := v.Target(a.Seed.Anchor)
			if err == nil && ok && (t.T > 0 || t.Phase != PhaseIdle) {
				return errDeferSeed
			}
			return err
		}); err != nil {
			if errors.Is(err, errDeferSeed) {
				return Intent{}, err
			}
			return Intent{}, fmt.Errorf("%w: %w", ErrStateIO, err)
		}
		if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
			var err error
			seedID, err = tx.NextClusterID()
			return err
		}); err != nil {
			return Intent{}, fmt.Errorf("%w: %w", ErrStateIO, err)
		}
		if err := ctx.Err(); err != nil {
			return Intent{}, err
		}
		bodyStaged = true
		staged, err := e.cfg.Bodies.Stage(snapshot)
		if err != nil {
			return Intent{}, fmt.Errorf("%w: %w", ErrStateIO, err)
		}
		if err := ctx.Err(); err != nil {
			return Intent{}, err
		}
		if err := e.cfg.Bodies.Commit(staged, seedID); err != nil {
			return Intent{}, fmt.Errorf("%w: %w", ErrStateIO, err)
		}
		s := *a.Seed
		s.Staged, s.BodyLen, s.BodySHA = BodyName(seedID), staged.Len, staged.SHA
		seed = &s
		intent.Seed = seed
		intent.Clusters = append(intent.Clusters, IntentCluster{ClusterID: seedID, Anchor: s.Anchor, Aliases: []Digest{s.Anchor}, NewT: s.T})
		charge = Usage{BodyBytes: staged.Len, Aliases: 1}
	}
	if err := ctx.Err(); err != nil {
		return Intent{}, err
	}
	var result OperatorResult
	err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
		if prior, ok, err := tx.Intent(id); err != nil || ok {
			intent = prior
			return err
		}
		for _, j := range a.Joins {
			c, ok, err := tx.Cluster(j.ClusterID)
			if err != nil {
				return err
			}
			if !ok {
				return ErrStateMismatch
			}
			t, ok, err := tx.Target(c.Anchor)
			if err != nil {
				return err
			}
			if !ok || t.Phase != PhaseIdle {
				return errTargetNotReady
			}
			prior := t
			t.T, t.Revision, t.Phase, t.Updated = j.NewT, t.Revision+1, PhaseRead, now
			if err := tx.PutTarget(t); err != nil {
				return err
			}
			intent.Clusters = append(intent.Clusters, IntentCluster{ClusterID: j.ClusterID, Anchor: c.Anchor, Revision: t.Revision, Aliases: j.Aliases, NewT: j.NewT, Prior: &prior})
			charge.Aliases += len(j.Aliases)
		}
		if seed != nil {
			t, ok, err := tx.Target(seed.Anchor)
			if err != nil {
				return err
			}
			rev := uint64(1)
			if ok {
				prior := t
				intent.Clusters[0].Prior = &prior
				rev = t.Revision + 1
				// The live target replaces the zero-target guard and its charge.
				if t.GuardCharge != nil {
					if err := tx.credit(*t.GuardCharge); err != nil {
						return err
					}
				}
			}
			if err := tx.PutCluster(Cluster{ID: seedID, Anchor: seed.Anchor, BodyLen: seed.BodyLen, BodySHA: seed.BodySHA, Revision: 1, Created: now, Operator: src.Operator}); err != nil {
				return err
			}
			if err := tx.PutTarget(Target{Digest: seed.Anchor, ClusterID: seedID, T: seed.T, Revision: rev, Phase: PhaseRead, Updated: now}); err != nil {
				return err
			}
			intent.Clusters[0].Revision = rev
		}
		if src.Operator {
			out := admissionOutcomes(admitResult{duplicates: a.Duplicates, skips: a.Skips})
			for _, c := range intent.Clusters {
				out = append(out, ClusterOutcome{ClusterID: c.ClusterID, Result: ResultPending})
			}
			var err error
			if result, err = recordOutcome(tx, id, out, digests); err != nil {
				return err
			}
		}
		_, err := tx.Reserve(intent, src.UID, src.Operator, charge)
		return err
	})
	switch {
	case err == nil:
		e.recorded = result
		return intent, nil
	case errors.Is(err, errTargetNotReady):
		return Intent{}, err
	case errors.Is(err, ErrStateMismatch):
		return Intent{}, err
	}
	// Nothing references the seed body; the next active turn removes it.
	return Intent{}, fmt.Errorf("%w: %w", ErrStateIO, err)
}

// A canceled native call can also carry a failed ledger lookup. That
// failure still needs reporting even if the caller stopped waiting.
func callerInterrupted(ctx context.Context, err error) bool {
	return errors.Is(err, context.Canceled) && context.Cause(ctx) == errCallerStopped &&
		!errors.Is(err, ErrStateIO) && !errors.Is(err, ErrStateMismatch)
}

func (e *Engine) loadIntent(id string) (Intent, bool, error) {
	var intent Intent
	var ok bool
	if err := e.cfg.Ledger.View(func(v LedgerView) error {
		var err error
		intent, ok, err = v.Intent(id)
		return err
	}); err != nil {
		return Intent{}, false, fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	return intent, ok, nil
}

// publish uses the reserved intent directly so a failed read cannot lose
// the list of pending clusters.
func (e *learningTurn) publish(ctx context.Context, intent Intent) (committed, pending []uint64, err error) {
	if intent.Kind == IntentForget {
		return nil, nil, e.finishForget(ctx, intent)
	}
	var errs []error
	for k, ic := range intent.Clusters {
		if ic.Done {
			continue
		}
		target, err := e.pub.target(ic.Anchor)
		if err != nil {
			errs = append(errs, err)
			pending = append(pending, ic.ClusterID)
			continue
		}
		// Superseded contributions are terminal even if their replacement
		// target is still awaiting publication.
		res := TurnResult{Done: target.Revision != ic.Revision || target.ClusterID != ic.ClusterID}
		if !res.Done {
			res, err = e.pub.Turn(ctx, ic.Anchor)
			// The reservation already owns this cluster. Losing the caller
			// leaves it pending, just like an interrupted verification.
			if callerInterrupted(ctx, err) {
				err = nil
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
		if !res.Done {
			pending = append(pending, ic.ClusterID)
			continue
		}
		done, err := e.commit(intent.ID, k)
		if err != nil {
			errs = append(errs, err)
			pending = append(pending, ic.ClusterID)
		} else if done {
			committed = append(committed, ic.ClusterID)
		}
	}
	return committed, pending, errors.Join(errs...)
}

// commit records one verified contribution: votes or mark, aliases, last
// report time and charge. A cluster whose target moved on (forget,
// retirement) ends the contribution without a vote and returns its charge.
func (e *learningTurn) commit(id string, k int) (bool, error) {
	committed := false
	report := false
	var recorded OperatorResult
	err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
		intent, ok, err := tx.Intent(id)
		if err != nil || !ok || k >= len(intent.Clusters) || intent.Clusters[k].Done {
			return err
		}
		ic := &intent.Clusters[k]
		report = intent.Kind == IntentReport
		ch := Charge{UID: intent.UID, Operator: intent.Kind == IntentOperator, Usage: Usage{Aliases: len(ic.Aliases)}}
		if intent.Seed != nil && k == 0 {
			ch.Usage.BodyBytes = intent.Seed.BodyLen
		}
		t, tok, err := tx.Target(ic.Anchor)
		if err != nil {
			return err
		}
		c, cok, err := tx.Cluster(ic.ClusterID)
		if err != nil {
			return err
		}
		ic.Done = true
		if !tok || !cok || c.Retired || t.ClusterID != ic.ClusterID || t.Revision != ic.Revision || t.T != ic.NewT || t.Phase != PhaseIdle {
			if err = tx.credit(ch); err != nil {
				return err
			}
		} else {
			if ch.Operator {
				c.Marks = append(c.Marks, intent.MarkID)
			} else {
				c.UIDs = append(c.UIDs, intent.UID)
			}
			for _, a := range ic.Aliases {
				if !slices.Contains(c.Aliases, a) {
					c.Aliases = append(c.Aliases, a)
				}
				if err = tx.PutAlias(a, c.ID); err != nil {
					return err
				}
			}
			if intent.Admitted.After(c.LastReport) {
				c.LastReport = intent.Admitted
			}
			c.Charges = append(c.Charges, ch)
			c.Revision++
			if err = tx.PutCluster(c); err != nil {
				return err
			}
			committed = true
		}
		if intent.Kind == IntentOperator {
			result := ResultSkipped + ":superseded"
			if committed {
				result = ResultCommitted
			}
			if recorded, err = recordOutcome(tx, id, []ClusterOutcome{{ClusterID: ic.ClusterID, Result: result}}, nil); err != nil {
				return err
			}
		}
		if !slices.ContainsFunc(intent.Clusters, func(ic IntentCluster) bool { return !ic.Done }) {
			return tx.DeleteIntent(id)
		}
		return tx.PutIntent(intent)
	})
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	e.recorded = recorded
	if committed && report && e.cfg.OnReportCommit != nil {
		e.cfg.OnReportCommit()
	}
	return committed, nil
}

// Operator runs one operator request through the owner. A canceled caller
// gets its context error only when the request was interrupted; a recorded
// result is returned as such.
func (e *Engine) Operator(ctx context.Context, r OperatorRequest) (OperatorResult, error) {
	res := OperatorResult{RequestID: r.RequestID}
	if !e.Publishing() {
		return res, ErrLearningOff
	}
	if err := validateRequest(r); err != nil {
		return res, err
	}
	var opErr error
	if err := e.do(ctx, func() { res, opErr = e.operator(ctx, r) }); err != nil {
		return res, err
	}
	if res.Outcome == "" && errors.Is(opErr, context.Canceled) && ctx.Err() != nil {
		return res, ctx.Err()
	}
	return res, opErr
}

// Keep the inspected digests before native writes. A pending intent can
// outlive a failed outcome commit and resume without another inspection.
func (e *Engine) recordOperatorDigests(id string, digests []Digest) error {
	if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
		o, _, err := tx.Op(id)
		if err != nil {
			return err
		}
		if o.Outcome == nil {
			o.Outcome = &OpOutcome{}
		}
		o.Outcome.Digests = digests
		return tx.PutOp(o)
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	return nil
}

func validateRequest(r OperatorRequest) error {
	if r.Action != ActionSpam && r.Action != ActionForget {
		return errors.New("unknown learning action")
	}
	if len(r.RequestID) != 32 || !lowerHex(r.RequestID) {
		return errors.New("request ID is not 32 lowercase hex digits")
	}
	if len(r.Snapshot) > MaxBody {
		return errors.New("message is larger than the learning limit")
	}
	sum := sha256.Sum256(r.Snapshot)
	if hex.EncodeToString(sum[:]) != r.SnapshotSHA {
		return errors.New("the file changed in transit")
	}
	return nil
}

func lowerHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func (o OpRecord) result() OperatorResult {
	return OperatorResult{RequestID: o.RequestID, Clusters: o.Outcome.Clusters, Digests: o.Outcome.Digests, Outcome: o.Outcome.Outcome, ExitOK: o.Outcome.ExitOK}
}

func (e *Engine) operator(caller context.Context, r OperatorRequest) (OperatorResult, error) {
	res := OperatorResult{RequestID: r.RequestID}
	defer e.refresh()
	ctx, end, ok := e.turnCtx(caller)
	if !ok {
		if err := caller.Err(); err != nil {
			return res, err
		}
		return res, ErrLearningOff
	}
	defer end()
	e.start()
	if e.bindErr != nil {
		return res, e.bindErr
	}
	// Returning a terminal result needs no write or backend availability.
	turn := learningTurn{Engine: e}
	var prior OpRecord
	var found bool
	if err := e.cfg.Ledger.View(func(v LedgerView) error {
		var err error
		prior, found, err = v.Op(r.RequestID)
		return err
	}); err != nil {
		err = fmt.Errorf("%w: %w", ErrStateIO, err)
		e.note(err)
		return res, err
	}
	if found {
		if prior.Action != r.Action || prior.SnapshotSHA != r.SnapshotSHA {
			return res, ErrRequestReused
		}
		if prior.Outcome != nil {
			if prior.Done {
				return prior.result(), nil
			}
			// A failed retry cannot undo a reservation or its inspection.
			if prior.Outcome.Outcome == ResultPending {
				res = prior.result()
				turn.recorded = res
			} else {
				res.Digests = prior.Outcome.Digests
			}
		}
	}
	if err := e.prepare(ctx); err != nil {
		e.note(err)
		if turn.recorded.Outcome == ResultPending && callerInterrupted(ctx, err) {
			return turn.recorded, nil
		}
		return res, err
	}
	// A retry replaces a deferred or failed attempt. Keep the inspected
	// digests but make an interruption during this attempt visible to settle.
	if !found || prior.Outcome != nil && (prior.Outcome.Outcome == ResultDeferred || prior.Outcome.Outcome == ResultFailed) {
		if !found {
			prior = OpRecord{RequestID: r.RequestID, Action: r.Action, SnapshotSHA: r.SnapshotSHA}
		} else {
			prior.Outcome.Outcome = ""
		}
		if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
			return tx.PutOp(prior)
		}); err != nil {
			err = fmt.Errorf("%w: %w", ErrStateIO, err)
			e.note(err)
			return res, err
		}
	}
	var update []ClusterOutcome
	var digests []Digest
	var err error
	if r.Action == ActionSpam {
		update, digests, err = turn.operatorSpam(ctx, r)
	} else {
		update, digests, err = turn.forget(ctx, r)
	}
	if turn.recorded.Outcome != "" {
		res = turn.recorded
	} else if len(digests) > 0 {
		res.Digests = digests
	}
	if err != nil {
		e.note(err)
		e.settled = false
		e.note(e.settle())
		return res, err
	}
	if r.Action == ActionSpam {
		e.requestFails = 0
	}
	if res.Outcome != "" {
		return res, nil
	}
	var result OperatorResult
	if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
		var err error
		result, err = recordOutcome(tx, r.RequestID, update, digests)
		return err
	}); err != nil {
		err = fmt.Errorf("%w: %w", ErrStateIO, err)
		e.note(err)
		e.settled = false
		e.note(e.settle())
		return res, err
	}
	return result, nil
}

// recordOutcome is committed with the reservation or contribution it
// describes. A crash cannot leave a completed mark eligible for admission.
// digests, when given, replace the recorded file digests.
func recordOutcome(tx LedgerTx, id string, update []ClusterOutcome, digests []Digest) (OperatorResult, error) {
	o, ok, err := tx.Op(id)
	if err != nil {
		return OperatorResult{}, err
	}
	if !ok {
		return OperatorResult{}, ErrStateMismatch
	}
	var prior []ClusterOutcome
	var priorDigests []Digest
	if o.Outcome != nil {
		prior, priorDigests = o.Outcome.Clusters, o.Outcome.Digests
	}
	if len(digests) == 0 {
		digests = priorDigests
	}
	if !o.Done {
		cs := mergeOutcomes(prior, update)
		outcome, exitOK := summarize(o.Action, cs)
		o.Outcome = &OpOutcome{Clusters: cs, Digests: digests, Outcome: outcome, ExitOK: exitOK}
		o.Done = outcome != ResultPending && outcome != ResultDeferred
		if err := tx.PutOp(o); err != nil {
			return OperatorResult{}, err
		}
	}
	return o.result(), nil
}

// mergeOutcomes applies a retry's per-cluster results over the recorded
// ones; parts without a cluster stay as first recorded.
func mergeOutcomes(prior, update []ClusterOutcome) []ClusterOutcome {
	out := slices.Clone(prior)
	for _, u := range update {
		i := slices.IndexFunc(out, func(c ClusterOutcome) bool { return u.ClusterID != 0 && c.ClusterID == u.ClusterID })
		switch {
		case i >= 0:
			out[i] = u
		case u.ClusterID != 0 || len(prior) == 0:
			out = append(out, u)
		}
	}
	slices.SortStableFunc(out, func(a, b ClusterOutcome) int {
		// Clusters first, in ID order; skipped parts after them.
		switch {
		case a.ClusterID == 0 && b.ClusterID != 0:
			return 1
		case a.ClusterID != 0 && b.ClusterID == 0:
			return -1
		}
		return cmp.Compare(a.ClusterID, b.ClusterID)
	})
	return out
}

// summarize derives the overall outcome: zero exit only for fully committed
// or all-duplicate spam and completely forgotten files.
func summarize(action string, cs []ClusterOutcome) (string, bool) {
	count := map[string]int{}
	for _, c := range cs {
		r := c.Result
		if strings.HasPrefix(r, ResultSkipped+":") {
			r = ResultSkipped
		}
		count[r]++
	}
	done := count[ResultCommitted] + count[ResultDuplicate] + count[ResultForgotten] + count[ResultNoMatch]
	switch {
	case len(cs) == 0:
		return ResultDeferred, false
	case count[ResultPending] > 0:
		return ResultPending, false
	case count[ResultSkipped] > 0 && done > 0:
		return ResultPartial, false
	case count[ResultSkipped] > 0:
		return ResultSkipped, false
	case action == ActionForget && count[ResultNoMatch] == len(cs):
		return ResultNoMatch, true
	case action == ActionForget:
		return ResultForgotten, true
	case count[ResultCommitted] > 0:
		return ResultCommitted, true
	}
	return ResultDuplicate, true
}

// operatorSpam admits the file with one operator mark per resolved cluster,
// or resumes the request's pending intent.
func (e *learningTurn) operatorSpam(ctx context.Context, r OperatorRequest) ([]ClusterOutcome, []Digest, error) {
	intent, resumed, loadErr := e.loadIntent(r.RequestID)
	if loadErr != nil {
		return nil, nil, loadErr
	}
	if resumed {
		_, _, err := e.publish(ctx, intent)
		return nil, nil, err
	}
	a, err := e.admit(ctx, Source{Operator: true, MarkID: r.RequestID, BodyLen: int64(len(r.Snapshot))}, r.Snapshot, r.RequestID)
	if err != nil || e.recorded.Outcome != "" {
		return nil, a.digests, err
	}
	return admissionOutcomes(a), a.digests, nil
}

func admissionOutcomes(a admitResult) []ClusterOutcome {
	var out []ClusterOutcome
	add := func(ids []uint64, result string) {
		for _, id := range ids {
			out = append(out, ClusterOutcome{ClusterID: id, Result: result})
		}
	}
	add(a.committed, ResultCommitted)
	add(a.duplicates, ResultDuplicate)
	add(a.pending, ResultPending)
	for _, s := range a.skips {
		if s.Reason == SkipDuplicate {
			continue // The cluster already reports this as a successful duplicate.
		}
		out = append(out, ClusterOutcome{Result: ResultSkipped + ":" + s.Reason})
	}
	return out
}

// forget resolves accepted aliases first, then live anchors matched at or
// above the join boundary, supersedes each resolved cluster with T=0 and
// waits for verified absence and body removal.
func (e *learningTurn) forget(ctx context.Context, r OperatorRequest) ([]ClusterOutcome, []Digest, error) {
	var out []ClusterOutcome
	var digests []Digest
	intent, resumed, loadErr := e.loadIntent(r.RequestID)
	if loadErr != nil {
		return nil, nil, loadErr
	}
	if !resumed {
		if err := ctx.Err(); err != nil {
			return nil, digests, err
		}
		// Learning inspects the text-only form; forget must match it.
		var insp Inspection
		if body := textOnlyMessage(r.Snapshot); body != nil {
			var err error
			if insp, err = e.cfg.Client.Inspect(ctx, body); err != nil {
				return nil, digests, fmt.Errorf("%w: %w", ErrReadFailed, err)
			}
		}
		digests = digestsOf(insp)
		if recordErr := e.recordOperatorDigests(r.RequestID, digests); recordErr != nil {
			return nil, digests, recordErr
		}
		if insp.Distinct == 0 {
			return nil, digests, ErrNoDigest
		}
		ids, skipped, err := e.resolveForget(insp)
		if errors.Is(err, errTargetNotReady) {
			return nil, digests, nil
		}
		if err != nil {
			return nil, digests, err
		}
		if err := ctx.Err(); err != nil {
			return nil, digests, err
		}
		out = skipped
		if len(ids) == 0 {
			e.requestFails = 0
			return out, digests, nil
		}
		intent = Intent{ID: r.RequestID, Kind: IntentForget}
		var result OperatorResult
		if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
			now := e.cfg.Now().UTC()
			for _, id := range ids {
				c, ok, err := tx.Cluster(id.cluster)
				if err != nil {
					return err
				}
				if !ok {
					c = Cluster{ID: id.cluster, Anchor: id.anchor}
				}
				if serr := supersede(tx, c, now); serr != nil {
					return serr
				}
				if !ok {
					// Nothing to clean up: only the zero target remains.
					if derr := tx.DeleteCluster(id.cluster); derr != nil {
						return derr
					}
				}
				t, _, err := tx.Target(c.Anchor)
				if err != nil {
					return err
				}
				intent.Clusters = append(intent.Clusters, IntentCluster{ClusterID: id.cluster, Anchor: c.Anchor, Revision: t.Revision})
			}
			pending := slices.Clone(skipped)
			for _, c := range intent.Clusters {
				pending = append(pending, ClusterOutcome{ClusterID: c.ClusterID, Result: ResultPending})
			}
			var err error
			if result, err = recordOutcome(tx, intent.ID, pending, digests); err != nil {
				return err
			}
			return tx.PutIntent(intent)
		}); err != nil {
			return nil, digests, fmt.Errorf("%w: %w", ErrStateIO, err)
		}
		e.recorded = result
	}
	err := e.finishForget(ctx, intent)
	// The durable pending outcome survives native and cleanup failures.
	// They are also exposed through Problems until a later turn succeeds.
	e.note(err)
	if err == nil {
		e.requestFails = 0
	}
	return nil, digests, nil
}

func (e *learningTurn) finishForget(ctx context.Context, intent Intent) error {
	var errs []error
	allDone := true
	for k, ic := range intent.Clusters {
		if !ic.Done {
			t, err := e.pub.target(ic.Anchor)
			switch {
			case err != nil:
				errs = append(errs, err)
			case t.T != 0 || t.ClusterID != ic.ClusterID:
				errs = append(errs, ErrStateMismatch)
			default:
				tr, err := e.pub.Turn(ctx, ic.Anchor)
				if err != nil {
					errs = append(errs, err)
				}
				intent.Clusters[k].Done = tr.Done
			}
		}
		allDone = allDone && intent.Clusters[k].Done
	}
	if ctx.Err() != nil {
		return errors.Join(append(errs, ctx.Err())...)
	}
	if err := e.pub.cleanup(ctx); err != nil {
		return errors.Join(append(errs, err)...)
	}
	var out []ClusterOutcome
	for _, ic := range intent.Clusters {
		result := ResultPending
		if ic.Done {
			result = ResultForgotten
		}
		out = append(out, ClusterOutcome{ClusterID: ic.ClusterID, Result: result})
	}
	var result OperatorResult
	if err := e.cfg.Ledger.Update(func(tx LedgerTx) error {
		var err error
		if result, err = recordOutcome(tx, intent.ID, out, nil); err != nil {
			return err
		}
		if allDone {
			return tx.DeleteIntent(intent.ID)
		}
		return tx.PutIntent(intent)
	}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("%w: %w", ErrStateIO, err))...)
	}
	e.recorded = result
	return errors.Join(errs...)
}

type forgetTarget struct {
	cluster uint64
	anchor  Digest
}

// resolveForget maps every part before anything changes: aliases first,
// then live anchors at or above the boundary. Unknown
// anchors abort; low-probability hits are skipped parts; misses are
// no-match parts.
func (e *Engine) resolveForget(insp Inspection) ([]forgetTarget, []ClusterOutcome, error) {
	var out []forgetTarget
	var skipped []ClusterOutcome
	fresh := false
	waiting := false
	err := e.cfg.Ledger.View(func(v LedgerView) error {
		for _, r := range insp.Results {
			id, ok, err := v.Alias(r.Queried)
			if err != nil {
				return err
			}
			var anchor Digest
			fresh = fresh || !ok
			switch {
			case ok:
				c, cok, err := v.Cluster(id)
				if err != nil {
					return err
				}
				if !cok {
					return ErrUnknownAnchor
				}
				anchor = c.Anchor
			case r.Found:
				t, tok, err := v.Target(r.Stored)
				if err != nil {
					return err
				}
				if !tok {
					return ErrUnknownAnchor
				}
				if t.T == 0 {
					waiting = true
					continue
				}
				c, found, err := v.Cluster(t.ClusterID)
				if err != nil {
					return err
				}
				if !found || c.Retired || c.Anchor != t.Digest {
					return ErrUnknownAnchor
				}
				if r.Prob < JoinBoundary {
					skipped = append(skipped, ClusterOutcome{Result: ResultSkipped + ":" + SkipBelowJoin})
					continue
				}
				id, anchor = t.ClusterID, r.Stored
			default:
				skipped = append(skipped, ClusterOutcome{Result: ResultNoMatch})
				continue
			}
			if !slices.ContainsFunc(out, func(f forgetTarget) bool { return f.cluster == id }) {
				out = append(out, forgetTarget{cluster: id, anchor: anchor})
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrUnknownAnchor) {
		err = fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	if err != nil {
		return nil, nil, err
	}
	if waiting {
		return nil, nil, errTargetNotReady
	}
	if fresh {
		gaps, err := e.gaps()
		if err != nil {
			return nil, nil, err
		}
		if len(gaps) > 0 {
			return nil, nil, errTargetNotReady
		}
	}
	return out, skipped, nil
}

// refresh publishes the learner's problems.
func (e *Engine) refresh() {
	var ps []antispam.Problem
	add := func(reason, detail string) {
		ps = append(ps, antispam.Problem{Code: antispam.CodeLearning, Severity: antispam.Warning, Key: reason, Detail: detail})
	}
	uncertain := 0
	scanErr := e.scanTargets(func(t Target) {
		if t.Phase == PhaseAddSent || t.Phase == PhaseDeleteSent {
			uncertain++
		}
	})
	if errors.Is(e.bindErr, ErrStateMismatch) || e.frozen {
		add(antispam.ReasonStateMismatch, "learning state does not match its storage; new reports are held and nothing is adopted or deleted")
	}
	if e.stateErr != nil || scanErr != nil || e.bindErr != nil && !errors.Is(e.bindErr, ErrStateMismatch) {
		add(antispam.ReasonStateIO, "learning state could not be written; no unjournaled change is sent and installed scores stay")
	}
	if uncertain > 0 {
		add(antispam.ReasonMutationUncertain, strconv.Itoa(uncertain)+" anchor writes have an unknown outcome and are being reconciled")
	}
	if e.bodyErr {
		add(antispam.ReasonAnchorBodyInvalid, "a stored anchor body is missing or changed; that cluster's publication is held")
	}
	if n := e.pub.RepeatedDrift(); n > 0 {
		add(antispam.ReasonAnchorDrift, strconv.Itoa(n)+" anchors drifted from their target more than once")
	}
	if e.requestFails >= RequestErrorPasses {
		add(antispam.ReasonRequestErrors, "learning requests to rspamd failed repeatedly")
	}
	if e.pub.RebuildNeeded() {
		add(antispam.ReasonBackendRebuilding, "anchors are missing from storage; they are being rebuilt and new clusters wait")
	}
	if len(e.capacity) > 0 {
		add(antispam.ReasonAccountCapacity, strconv.Itoa(len(e.capacity))+" reporters reached their learning allowance; their new reports are skipped")
	}
	e.mu.Lock()
	e.published = ps
	e.mu.Unlock()
}
