package admissionowner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/store"
)

// Default periods of the owner's timers. A tick credits elapsed time and
// retires history in bounded batches, so it runs often even when nothing is
// queued; the status read walks the whole ledger, so it runs less often.
const (
	defaultTickEvery      = 10 * time.Second
	defaultInventoryEvery = 5 * time.Minute
	defaultStatusEvery    = 30 * time.Second
	defaultDeliverEvery   = time.Second
	defaultNoticeEvery    = 5 * time.Second
	defaultDrainEvery     = time.Second
	// defaultScheduleEvery bounds the owner to one batch start a second.
	defaultScheduleEvery = time.Second
	// turnEvery spaces an executable owner's selection, check and forecast
	// turns, including those that dispatch nothing.
	turnEvery = time.Second
)

// maxDrainGroups bounds the groups one drain persists, so a busy ingress
// cannot keep the owner from its other timers. Shutdown repeats this
// bounded turn until all held work is persisted.
const maxDrainGroups = 4

// drainGroup is the arrivals one drain group persists; tests shrink it.
var drainGroup = admission.MaxArrivalGroup

// drainGroupOf persists one frozen group of in's held work into l; tests make it
// fail.
var drainGroupOf = func(in *admission.Ingress, l *store.AdmissionLedger, items []admission.IngressItem) (admission.DrainReport, error) {
	return in.DrainTaken(l, items, arrivalRequest)
}

// scheduleLedger picks queued work; tests make it fail. monoNow reads the
// monotonic clock the owner's wake time is set on; tests move it.
var (
	scheduleLedger = (*store.AdmissionLedger).Schedule
	monoNow        = time.Now
	// executeLedger records a batch as running; tests make it refuse.
	executeLedger = (*store.AdmissionLedger).ExecuteBatch
	reserveLedger = (*store.AdmissionLedger).Reserve
	// longGrantsLedger reads which picks take the long lifetime and
	// reserveLongLedger reserves one; tests make the reservation refuse.
	longGrantsLedger  = (*store.AdmissionLedger).LongGrants
	reserveLongLedger = (*store.AdmissionLedger).ReserveLong
	finishLedger      = (*store.AdmissionLedger).FinishOnLease
	// finishEvictionLedger finishes a member that claimed a victim, with
	// what the batch did to it.
	finishEvictionLedger = (*store.AdmissionLedger).FinishEviction
	terminateLedger      = (*store.AdmissionLedger).Terminate
	// finishExistingLedger and terminateExistingLedger end a pick linked to
	// the block that already enforces it; tests make them fail.
	finishExistingLedger    = (*store.AdmissionLedger).FinishExisting
	terminateExistingLedger = (*store.AdmissionLedger).TerminateExisting
	// retireLedger retires an unknown attempt; tests make it fail.
	retireLedger = (*store.AdmissionLedger).RetireUnproven
	// drainLedger retires an unknown attempt that outlasts the lease.
	drainLedger = (*store.AdmissionLedger).RetireDrained
	// unresolvedIntents lists a retirement pass's intents; tests count it.
	unresolvedIntents = (*store.AdmissionLedger).UnresolvedIntents
	// previewLedger selects work for a dry-run forecast and endDryRunLedger
	// ends a forecast pick; tests make them fail.
	previewLedger   = (*store.AdmissionLedger).SchedulePreview
	endDryRunLedger = (*store.AdmissionLedger).EndDryRun
	// observeLedger previews a pick and names the block whose slot it
	// took; tests choose that block.
	observeLedger = (*store.AdmissionLedger).ObserveVictim
	// freshLedger says whether a forecast pick's episode may rotate an
	// equal-tier block; tests answer it.
	freshLedger = (*store.AdmissionLedger).Fresh
	// verifiedEndLedger reads a pick's episode cap; tests make it fail.
	verifiedEndLedger = (*store.AdmissionLedger).VerifiedEnd
)

// previewLimits lets a schedule serve whatever the ledger's budgets allow,
// one batch of members at a time; tests shrink the batch.
var previewLimits = admission.ScheduleLimits{General: admission.MaxCeiling, Reserved: admission.MaxCeiling, Members: admission.MaxBatchMembers}

// Options are what the owner needs from the daemon.
type Options struct {
	DB        *store.DB
	StatePath string
	// Ceiling is the configured hourly ceiling and its source, read at
	// start and at every reload. An executable owner reads its policy's.
	Ceiling func() (uint32, string)
	// Clock reads the host clocks (ReadClock).
	Clock func() (admission.ClockReading, error)
	// ClockSynchronized reports whether the host's clock is synchronised;
	// nil when nothing can tell. A new boot's clock far ahead of the saved
	// one waits for it (TrustedReading).
	ClockSynchronized func() bool
	// ClockTrusted, when set, runs once the first good reading is saved,
	// before anything is admitted on it: the firewall held its own clock
	// for the same wait.
	ClockTrusted func()
	// Inventory is one complete read of the hosting inventory.
	Inventory func() (admission.InventoryObservation, error)
	// LegacySpend reads the legacy hourly counter (checks.LegacyBlockSpend).
	LegacySpend func(statePath string, now time.Time) (admission.LegacySpend, error)
	// LegacyHandover reads legacy blocking's state for the live start
	// (checks.LegacyHandover).
	LegacyHandover func(statePath string, now time.Time) (admission.LegacyHandover, error)
	// ObserveBlock counts what became of a live block, with the engine's
	// outcome or its error (checks.ObserveAdmissionBlock). Nil counts nothing.
	ObserveBlock func(entry admission.Entry, outcome firewall.BlockOutcome, err error)
	// WriteAudit writes audit rows to the action log in one durable write
	// (actionlog.WriteDurableBatch).
	WriteAudit func([]actionlog.Record) error
	// Applied receives the applied block_ip rows of each delivered batch
	// after their action log write and before their acknowledgement, so the
	// consumers of a verified block see each one at least once. A
	// failed call acknowledges nothing and the rows come again with
	// the same identity: consumers must be idempotent by action and
	// transition. Nil hands them to no one.
	Applied func([]admission.AuditRow) error
	// Claimed receives the verified central-only blocks a
	// local arrival made local, on the owner goroutine, so it keeps its
	// order with Applied. The ledger has already counted the claim; the
	// consumer records it best effort. Nil hands them to no one.
	Claimed func([]admission.BlockClaim)
	// QueuedCentralBlocks identifies delivered blocks still awaiting the tracker.
	QueuedCentralBlocks func(map[string]firewall.BlockedEntry, map[string]bool)
	// Deliver sends notices through the daemon's independent health path,
	// as protection_queue_degraded is sent: history and direct dispatch,
	// never the finding channel, suppressions or the routine rate limit.
	// A preview is recorded in history only: legacy blocking enforces, so
	// the gap it describes is not an outage.
	Deliver func(findings []alert.Finding, preview bool) error
	// DeliverSummary records a dry-run summary in history only. It must
	// return promptly when ctx is cancelled, and an error must mean the
	// record was not committed. The owner cancels it during shutdown.
	DeliverSummary func(ctx context.Context, finding alert.Finding) error
	// Expiry is how long the response a candidate asks for would last
	// under the current configuration. A preview records the expiry a
	// live attempt would have. An executable owner reads its policy's.
	Expiry func(admission.Candidate) time.Duration
	// BlockExpiry is auto_response.block_expiry, which bounds every
	// response's lifetime; nil or not positive bounds nothing. An
	// executable owner reads its policy's.
	BlockExpiry func() time.Duration
	// Caps are the firewall's containment capabilities block targets fit.
	Caps func() admission.Caps
	// Blocks returns the firewall engine that runs block_ip picks, or nil
	// while none runs. Without a provider every pick is a preview. With
	// one, the policy decides whether block picks forecast or execute.
	// The provider must be safe to call concurrently and return promptly:
	// response funnels also read it.
	Blocks func() BlockEngine
	// EngineStarting reports whether the firewall's first start is still
	// running. While it is, a missing engine leaves block work queued
	// without a deferral, so a restart raises no outage notice; after it, a
	// missing engine withholds the work. Nil means the start has ended.
	EngineStarting func() bool
	// Policy reads the published execution policy. An owner with
	// Blocks binds to it at every turn and reload, and does not start
	// without a valid one; a comparison-only owner never reads it.
	Policy func() ExecutionPolicy
	// Standing finds customer standing at a block's target, in every mode;
	// nil withholds nothing. It runs under the ledger's lock and must not
	// call the ledger.
	Standing admission.StandingLookup
	// Collateral names what a range block would cut off with the attack,
	// in every mode, after Standing; nil withholds nothing. It runs under
	// the ledger's lock, must not call the ledger and must do no I/O.
	Collateral admission.CollateralLookup
	// C2Listed reports whether an address is on the C2 blocklist, whose
	// blocks never count toward a netblock; nil lists none. It runs under
	// the ledger's lock, must not call the ledger and must do no I/O.
	C2Listed func(netip.Addr) bool
	// Withheld receives the blocks a turn would have executed and withheld
	// for customer standing, in one call on the owner goroutine after
	// their endings commit. It must return promptly and must not call back
	// into the owner: a method that waits for the owner goroutine would
	// deadlock. Previews and forecasts hand over none. Nil disables delivery.
	Withheld func([]Withhold)
	// Timer periods; zero selects the defaults.
	TickEvery, InventoryEvery, StatusEvery, DeliverEvery, NoticeEvery, DrainEvery, ScheduleEvery time.Duration
}

// Withhold is a block withheld for customer standing: its target, the
// account with standing at or inside it, and the check, entry and
// finding that asked for it.
type Withhold struct {
	Target         admission.Target
	Account, Check string
	Entry          admission.Entry
	FindingID      string
}

var errStopped = errors.New("the admission owner has stopped")

type request struct {
	fn  func() error
	err chan error
}

// Owner is the daemon's one handle on the admission ledger. One goroutine
// makes every call that changes the ledger, so sequences such as a tick
// followed by a new limit never interleave with another change.
// It serves its queue as observe previews unless an engine runs its block
// picks (Options.Blocks).
type Owner struct {
	opts     Options
	stopping atomic.Bool
	// scope publishes which blocks the owner runs, for the response
	// funnels; refreshPolicy stores it at the end of every turn's reading.
	scope     atomic.Pointer[blockScope]
	reg       *admission.Registry
	producers map[admission.ProducerID]*admission.Producer
	ingress   *admission.Ingress
	requests  chan request
	quit      chan bool
	done      chan struct{}
	stopOnce  sync.Once
	current   atomic.Pointer[health.AdmissionStatus]
	audit     *queuehealth.Sampled
	notices   *sender
	// verdictQueue samples the verdict jobs of an executing owner.
	verdictQueue *queuehealth.Sampled
	compare      comparison

	// Owned by the owner goroutine.
	ledger        *store.AdmissionLedger
	started       bool
	reloadPending bool
	startErr      error
	snapshotErr   error
	tickErr       error
	scheduleErr   error
	// settled is set by the first turn that completes in this process.
	settled  bool
	degraded bool
	// degradedSince, on the monotonic clock, is the first of the degraded
	// readings in a row.
	degradedSince time.Time
	lastTick      time.Time
	// clockSaved is set once this process saved a good reading: only a first
	// one can jump ahead across a boot. clockBehind is how far the last
	// reading was behind the saved mark.
	clockSaved  bool
	clockBehind time.Duration
	// now is the admission time of the last reading.
	now time.Time
	// scheduleDue asks the next schedule turn to run; wakeAt, on the
	// monotonic clock, is when the ledger said queued work changes next;
	// scheduleWait spaces the turns while they keep failing.
	scheduleDue  bool
	wakeAt       time.Time
	scheduleWait retryBackoff
	limit        uint32
	source       string
	imported     *health.AdmissionImport
	inventoryAt  time.Time
	inventoryErr error
	auditAcked   uint64
	auditErr     error
	// auditWritten holds the pending rows this process wrote whose
	// acknowledgement has not landed yet.
	auditWritten map[auditKey]bool
	// drained is the ingress decision sequence the last drain persisted.
	drained uint64
	// drainFailed holds admission closed until a drain succeeds. drainErr
	// retains its cause independently of later snapshot or reload errors.
	drainFailed bool
	drainErr    error
	// damageErr is the latest drain cause that discarded damaged arrivals,
	// even if another failure stopped that drain. A damaged record stays
	// damaged, so the cause is kept for the owner's life.
	damageErr error
	// isolated holds the candidates whose last batch the kernel rejected,
	// with their absolute expiry: each runs alone.
	isolated map[admission.CandidateID]time.Time
	// finishes retains known outcomes until their writes commit. A turn
	// retries these before selecting more work, bounding this to one batch.
	finishes []pendingFinish
	// execHold is why automatic execution is held, or nil. probeAt is
	// when the next probe may run, on the monotonic clock, after probeWait.
	execHold  error
	probeAt   time.Time
	probeWait time.Duration
	// applyHold keeps an apply fault that snapshot repair cannot prove fixed.
	applyHold  error
	probeCheck bool
	// set is the temporary set the turn's schedule budgets block work by,
	// and setErr why the turn could not read it (readSet).
	set    *firewall.BlockAdmission
	setErr error
	// policy is the installed execution policy and seenEpoch the newest
	// epoch read, valid or not. policyErr holds execution while set.
	policy    ExecutionPolicy
	seenEpoch uint64
	policyErr error
	verdicts  verdicts
	// liveSpans are the admission times this process executed in, for the
	// mode of its notices (noteMode); modeNoted is set once the first is
	// known. Spans change only with installed policies, so they stay few.
	liveSpans []liveSpan
	modeNoted bool
	// shadow is the forecast session while a dry-run policy is installed,
	// and forecastReset why the next session starts.
	// forecastErr is why forecasting last failed, cleared once a session
	// starts or a forecast turn succeeds; forecastErrAt is when, kept until
	// the next session starts.
	shadow        *shadow
	forecastReset resetReason
	forecastErr   forecastError
	forecastErrAt time.Time
	out           dryRunOutput
	summary       summaryState
	summaryCtx    context.Context
	summaryCancel context.CancelFunc
	summaryResult chan summaryResult
	// policyHeld is the firewall work a refused policy holds. It waits for
	// a valid policy as pending work waits for its answer.
	policyHeld map[admission.CandidateID]bool
	// engineHeld is the work the engine last found held by a block that
	// does not answer it. A new wait in the ledger takes its place.
	engineHeld map[admission.CandidateID]bool
	// queuedLease keeps when each waiting request was made on the lease
	// clock, as first converted, so a later clock step cannot move it.
	queuedLease map[admission.CandidateID]requestTime
	// Only a selection reports customer standing or collateral through the
	// refusal callback. Keep those committed endings until the ledger
	// unlocks.
	scheduledWithholds []scheduledWithhold
	// mergedPreviews holds each accepted address preview until its candidate
	// is decided. Only the owner goroutine uses it.
	mergedPreviews map[admission.CandidateID][]mergedPreview
	// An ended response can still receive previews of the same evidence.
	observedPreviews map[admission.CandidateID][]admission.ActionID
	// withheld collects the turn's alerts from scheduling and reservation.
	withheld []Withhold
	// nextBatch is when the next block batch may start and nextTurn when an
	// executable owner's next selection may, on the monotonic clock;
	// arrived is set by a drain that queued work.
	nextBatch time.Time
	nextTurn  time.Time
	arrived   bool
	// retireDue is the next admission expiry; retireNext is the next
	// monotonic retry. They must not be converted into each other when
	// admission time stalls or an engine call takes time.
	retireDue  time.Time
	retireNext time.Time
	retireAt   time.Time
	retireWait time.Duration
	// evicted names the victims whose eviction the ledger recorded and
	// whose rows the engine has yet to retire. evictedWait spaces passes
	// that clear none of them.
	evicted     []firewall.BlockAction
	evictedErr  error
	evictedWait retryBackoff
	// lifted names the central blocks the ledger lifted whose rows the
	// engine has yet to remove; liftedWait spaces passes that clear none.
	lifted     []firewall.BlockAction
	liftedErr  error
	liftedWait retryBackoff
	// replaced names the address blocks verified ranges replaced whose
	// rows the engine has yet to remove; replacedWait spaces passes that
	// clear none. replacedReadErr is the last damaged record that hid a
	// range's members; their rows stay until they expire.
	replaced        []firewall.BlockAction
	replacedErr     error
	replacedWait    retryBackoff
	replacedReadErr error
	// exemptErr is the last held check's fault lifting ranges an exempt
	// list came to cover (liftExempt).
	exemptErr error
	// heldAt is the monotonic time of the next held check (observeHeld).
	heldAt time.Time
	// replacements counts this process's previews that took the slot of a
	// lower-priority automatic block; replacementsHour keeps the last hour
	// of them on the monotonic clock. rotations and rotationsHour count
	// those that took an equal-priority block's slot.
	replacements     uint64
	replacementsHour minuteTotals
	rotations        uint64
	rotationsHour    minuteTotals
	// retireHeld names unknown blocks found present during an early check.
	retireHeld map[admission.ActionID]bool
	// Per-action monotonic waits keep held entries from monopolizing a batch.
	retireRetry map[admission.ActionID]time.Time
	// retireDelay is each action's current wait while the ledger refuses
	// its retirement; retireFaults names the actions whose fault was
	// already reported.
	retireDelay  map[admission.ActionID]time.Duration
	retireFaults map[admission.ActionID]bool
	// An unreadable intent list has no readable action to key a fault by.
	retireReadFault bool
	// An engine check fault has no single attempt to key a fault by.
	retireCheckFault bool
	// retireErr is the last retirement fault reported while one stands.
	// Retirement never fails a turn.
	retireErr error
	// Resume after the last checked action even if its retry is already due.
	retireAfter admission.ActionID
}

// Start opens the ledger and runs the startup sequence before it returns,
// so no admission precedes it, then keeps the ledger on its timers. A
// failed start is retried at every tick; the status names the failure.
func Start(opts Options) *Owner {
	if opts.TickEvery <= 0 {
		opts.TickEvery = defaultTickEvery
	}
	if opts.InventoryEvery <= 0 {
		opts.InventoryEvery = defaultInventoryEvery
	}
	if opts.StatusEvery <= 0 {
		opts.StatusEvery = defaultStatusEvery
	}
	if opts.DeliverEvery <= 0 {
		opts.DeliverEvery = defaultDeliverEvery
	}
	if opts.NoticeEvery <= 0 {
		opts.NoticeEvery = defaultNoticeEvery
	}
	if opts.DrainEvery <= 0 {
		opts.DrainEvery = defaultDrainEvery
	}
	if opts.ScheduleEvery <= 0 {
		opts.ScheduleEvery = defaultScheduleEvery
	}
	o := &Owner{
		opts: opts, requests: make(chan request), quit: make(chan bool), done: make(chan struct{}),
		audit:         queuehealth.NewSampled(int(admission.MaxAuditSlots), "rows", deliveryLag),
		forecastReset: resetStartup,
		summaryResult: make(chan summaryResult, 1),
	}
	o.summaryCtx, o.summaryCancel = context.WithCancel(context.Background())
	if opts.Blocks != nil {
		o.verdictQueue = queuehealth.NewSampled(verdictPending, "jobs", deliveryLag)
	}
	o.reg, o.producers, o.startErr = buildRegistry()
	if o.startErr == nil {
		o.ingress, o.startErr = admission.NewIngress(o.reg)
	}
	if o.startErr == nil {
		o.ingress.ObserveArrivals(o.countArrival)
		o.ingress.ObserveDisplacements(func(a admission.DrainedArrival) {
			o.countArrivalAt(a, deliveryNow())
		})
	}
	if o.startErr == nil {
		o.startErr = o.start()
	}
	o.refreshStatus()
	o.notices = &sender{o: o, queue: queuehealth.NewSampled(admission.FixedNotices+int(admission.NoticeBytes/admission.NoticeSlotBytes), "notices", deliveryLag), done: make(chan struct{})}
	go o.run()
	go o.notices.run()
	return o
}

func (o *Owner) run() {
	defer close(o.done)
	tick := time.NewTicker(o.opts.TickEvery)
	defer tick.Stop()
	inventory := time.NewTicker(o.opts.InventoryEvery)
	defer inventory.Stop()
	status := time.NewTicker(o.opts.StatusEvery)
	defer status.Stop()
	deliver := time.NewTicker(o.opts.DeliverEvery)
	defer deliver.Stop()
	drain := time.NewTicker(o.opts.DrainEvery)
	defer drain.Stop()
	schedule := time.NewTicker(o.opts.ScheduleEvery)
	defer schedule.Stop()
	for {
		select {
		case clean := <-o.quit:
			o.stopVerdicts()
			if clean {
				o.shutdown()
			}
			if o.ingress != nil {
				o.ingress.Publish(nil)
			}
			o.refreshStatus()
			return
		case r := <-o.requests:
			if o.stopping.Load() {
				r.err <- errStopped
			} else {
				r.err <- r.fn()
			}
		case <-tick.C:
			if o.started {
				_ = o.tick()
			} else if o.reg != nil {
				o.startErr = o.start()
				o.refreshStatus()
			}
			if !o.started {
				o.writeComparison(false)
			}
		case <-inventory.C:
			if o.started {
				o.refreshInventory()
			}
		case <-status.C:
			o.refreshStatus()
		case <-deliver.C:
			if o.started {
				_ = o.deliverAudit()
			}
		case <-drain.C:
			if o.started {
				o.drainTick()
			}
		case <-o.pressure():
			// A wake queued before a failed drain can outlive admission.
			// The drain timer retries failures, and shutdown drains a closed ingress.
			if o.started && o.ingress.Health().Admitting {
				o.drainTick()
			}
		case <-schedule.C:
			if o.started {
				o.schedule()
				o.maintainExamples()
			}
		case r := <-o.stageResults():
			o.receiveVerdict(r)
		case <-o.stageRetired():
			o.verdictsRetired()
		}
	}
}

// pressure delivers the ingress's early drain wake, or blocks forever
// without an ingress.
func (o *Owner) pressure() <-chan struct{} {
	if o.ingress == nil {
		return nil
	}
	return o.ingress.Pressure()
}

// do runs fn on the owner goroutine and returns its error.
func (o *Owner) do(fn func() error) error {
	if o.stopping.Load() {
		return errStopped
	}
	r := request{fn: fn, err: make(chan error, 1)}
	select {
	case o.requests <- r:
		return <-r.err
	case <-o.done:
		return errStopped
	}
}

// openLedger opens the ledger and buildRegistry builds its registry; tests
// count the handles and register their own producer.
var (
	openLedger       = store.OpenAdmissionLedger
	buildRegistry    = Registry
	settleLedger     = (*store.AdmissionLedger).Settle
	readLiftedBlocks = (*store.AdmissionLedger).LiftedBlocks
)

// start runs the startup sequence. A retry
// keeps the handle it opened: one database has one ledger handle.
func (o *Owner) start() error {
	// An executable owner never starts on settings it cannot bind to.
	if o.executable() {
		if err := o.refreshPolicy(); err != nil {
			return err
		}
	}
	if o.opts.DB == nil {
		return errors.New("the state database is not open")
	}
	if o.ledger == nil {
		l, err := openLedger(o.opts.DB, o.reg)
		if err != nil {
			return fmt.Errorf("opening the admission ledger: %w", err)
		}
		o.ledger = l
		l.ObserveRefusals(o.countLaterRefusal)
		l.SetStanding(o.opts.Standing)
		l.SetCollateral(o.opts.Collateral)
		l.SetC2Listed(o.opts.C2Listed)
	}
	o.syncIngressPolicy()
	// An existing ledger records elapsed time under its saved limit before
	// a new limit applies.
	reading, err := o.readTick()
	if err != nil {
		return err
	}
	if err = o.applyCeiling(reading.Wall); err != nil {
		return err
	}
	// What a previous process left reserved or running ends before this
	// handle reserves anything: nothing is dispatched again.
	if _, _, err = settleLedger(o.ledger); err != nil {
		return fmt.Errorf("settling outstanding attempts: %w", err)
	}
	if err = o.startLive(); err != nil {
		return err
	}
	// Opted-out work must end silently before startup revalidation can
	// report its expired evidence or changed ownership as a response gap.
	if err = o.refuseDisabled(); err != nil {
		return err
	}
	if o.executable() {
		if err = o.ledger.PreviewLegacyRanges(o.policy.ExecutableEntries); err != nil {
			return fmt.Errorf("restoring queued range previews: %w", err)
		}
	}
	if err = o.endEarlierIncidents(); err != nil {
		return err
	}
	// Ingress binds to the first published generation. Complete the lift
	// read before opening it, so a failed start can retry on this owner.
	lifted, err := readLiftedBlocks(o.ledger)
	if err != nil {
		return fmt.Errorf("reading lifted central blocks: %w", err)
	}
	replaced, err := o.ledger.ReplacedBlocks("")
	if err != nil {
		return fmt.Errorf("reading replaced blocks: %w", err)
	}
	o.refreshInventory()
	generation, err := o.ledger.BeginIngress()
	if err != nil {
		return fmt.Errorf("beginning an ingress generation: %w", err)
	}
	// Each run's summaries name it, so a comparison never mixes runs.
	o.compare.setEpoch(generation.Generation)
	if err = o.ledger.Revalidate(); err != nil {
		return fmt.Errorf("revalidating the queue: %w", err)
	}
	if err = o.publish(); err != nil {
		return err
	}
	o.lifted = make([]firewall.BlockAction, len(lifted))
	for i, h := range lifted {
		o.lifted[i] = liftedRow(h)
	}
	o.replaced = make([]firewall.BlockAction, len(replaced))
	for i, h := range replaced {
		o.replaced[i] = blockAction(h.Action, h.Target)
	}
	o.started, o.scheduleDue = true, true
	return nil
}

// applyCeiling sets the configured limit. A new ledger takes its first
// limit together with the legacy hour's spend; an unreadable legacy
// counter starts it without credit. Once a limit is set, a retried start
// only applies the limit again.
func (o *Owner) applyCeiling(now time.Time) error {
	limit, source := o.ceilingConfig()
	c, err := o.ledger.Ceiling()
	if err != nil {
		return fmt.Errorf("reading the ceiling: %w", err)
	}
	if c.Limit != 0 {
		if err = o.ledger.SetCeiling(limit); err != nil {
			return fmt.Errorf("setting the ceiling: %w", err)
		}
		retained, restoreErr := o.ledger.ImportedLegacySpend()
		if restoreErr != nil {
			return fmt.Errorf("reading imported legacy spend: %w", restoreErr)
		}
		// A startup retry must keep a committed handover's read error.
		if retained.Units > 0 && (o.imported == nil || o.imported.Error == "") {
			o.imported = &health.AdmissionImport{Units: retained.Units, At: retained.At}
		}
		o.limit, o.source = limit, source
		return nil
	}
	spend, readErr := o.opts.LegacySpend(o.opts.StatePath, now)
	imported := &health.AdmissionImport{Units: min(spend.Units, admission.MaxCeiling), At: spend.At}
	if readErr != nil {
		spend = admission.LegacySpend{Unknown: true}
		imported = &health.AdmissionImport{Error: readErr.Error()}
	}
	if err = o.ledger.ImportLegacySpend(limit, spend); err != nil {
		return fmt.Errorf("importing the legacy hourly count: %w", err)
	}
	o.limit, o.source, o.imported = limit, source, imported
	return nil
}

// startLiveLedger runs the ledger's live start; tests make it fail.
var startLiveLedger = (*store.AdmissionLedger).StartLive

// startLive runs the live start once per ledger, as soon as the
// installed policy executes. Every drain and turn reads the clock through
// tick first, so nothing is placed or served under that policy before it:
// legacy blocking's hour is carried over, its pending queue stays legacy's,
// and earlier previews stop answering episodes and sending notices. A
// legacy state it cannot read is not an empty one: the ledger keeps no saved
// credit, and status names the error.
func (o *Owner) startLive() error {
	if !o.executing() || o.ledger.LiveStarted() {
		return nil
	}
	h, readErr := o.opts.LegacyHandover(o.opts.StatePath, o.lastTick)
	if readErr != nil {
		h = admission.LegacyHandover{Spend: admission.LegacySpend{Unknown: true}}
	}
	if err := startLiveLedger(o.ledger, h); err != nil {
		return fmt.Errorf("starting live execution: %w", err)
	}
	if readErr != nil {
		o.imported = &health.AdmissionImport{Error: readErr.Error()}
	}
	return nil
}

// readClock reads the host clocks. Until one good reading is saved, a reading
// must be one TrustedReading accepts.
func (o *Owner) readClock() (admission.ClockReading, error) {
	if o.clockSaved {
		return o.opts.Clock()
	}
	saved, err := store.ReadAdmissionClock(o.opts.DB)
	if err != nil {
		return admission.ClockReading{}, err
	}
	return TrustedReading(saved, o.opts.Clock, o.opts.ClockSynchronized)
}

// clockHeld is the hold that keeps the owner from starting or ticking, nil
// when nothing does.
func (o *Owner) clockHeld() *ClockHeld {
	var held *ClockHeld
	if !errors.As(o.startErr, &held) {
		errors.As(o.tickErr, &held)
	}
	return held
}

// readTick records one clock reading.
func (o *Owner) readTick() (admission.ClockReading, error) {
	reading, err := o.readClock()
	var t admission.ClockTick
	if err == nil {
		// A wall-only source needs a separate monotonic sample.
		if reading.ReadAt.IsZero() {
			reading.ReadAt = o.ingress.Clock()
		}
		t, err = o.ledger.Tick(reading)
	}
	if err != nil {
		o.tickErr = err
		return reading, fmt.Errorf("reading the admission clock: %w", err)
	}
	o.tickErr, o.degraded, o.lastTick, o.now = nil, t.Degraded, reading.Wall, t.Now
	o.clockBehind = max(t.Now.Sub(reading.Wall), 0)
	if !o.clockSaved && !t.Degraded {
		o.clockSaved = true
		if o.opts.ClockTrusted != nil {
			o.opts.ClockTrusted()
		}
	}
	if !t.Degraded {
		o.degradedSince = time.Time{}
	} else if o.degradedSince.IsZero() {
		o.degradedSince = monoNow()
	}
	o.noteMode()
	// A forecast meters the committed clock as the ledger's ceiling does.
	// One that cannot starts over at its next turn.
	if o.shadow != nil && o.shadow.advance(t) != nil {
		o.dropForecast()
	}
	o.compare.begin(o.now)
	return reading, nil
}

// tick records a reading. A refused reading or live start stops admission:
// the ingress cannot use the unfinished tick's snapshot. The next
// good tick publishes a fresh snapshot.
func (o *Owner) tick() error {
	defer o.writeComparison(false)
	admitting := o.ingress.Health().Admitting
	defer func() {
		if !admitting || !o.ingress.Health().Admitting {
			o.refreshStatus()
		}
	}()
	if _, err := o.readTick(); err != nil {
		o.ingress.Publish(nil)
		return err
	}
	// A live policy installed since the last reading starts live before
	// any later drain or turn; a tick that cannot start it fails, which
	// closes admission.
	if err := o.startLive(); err != nil {
		o.tickErr = err
		o.ingress.Publish(nil)
		return err
	}
	// A ceiling changed by any config path, not only a reload, applies
	// after this reading at the saved limit.
	if limit, source := o.ceilingConfig(); limit != o.limit || source != o.source {
		o.reloadPending = true
	}
	if o.reloadPending {
		if err := o.reloadCeiling(); err != nil {
			o.snapshotErr = err
			o.ingress.Publish(nil)
			return err
		}
	}
	return o.publish()
}

var readSnapshot = (*store.AdmissionLedger).QueueSnapshot

// publish hands the ingress the durable queue; a failed read closes it.
func (o *Owner) publish() error {
	if o.drainFailed {
		// Only a successful drain reopens admission: a snapshot now would
		// admit work the ledger cannot persist, and every retry would be
		// announced as a new stop.
		o.ingress.Publish(nil)
		return nil
	}
	snap, err := readSnapshot(o.ledger)
	o.snapshotErr = err
	if err != nil {
		o.ingress.Publish(nil)
		return fmt.Errorf("reading the queue snapshot: %w", err)
	}
	o.pruneQueueState(snap)
	o.ingress.Publish(snap)
	return nil
}

// refreshInventory folds one complete inventory read into the ledger. A
// failed read keeps the committed inventory.
func (o *Owner) refreshInventory() {
	obs, err := o.opts.Inventory()
	if err == nil {
		err = o.ledger.RefreshInventory(obs)
	}
	o.inventoryErr = err
	if err == nil {
		o.inventoryAt = time.Now()
		if o.started && o.tickErr == nil && !o.reloadPending {
			admitting := o.ingress.Health().Admitting
			_ = o.publish()
			if admitting != o.ingress.Health().Admitting {
				o.refreshStatus()
			}
		}
	}
}

// Reload records a reading under the saved limit, then applies the
// configured one and revalidates the queue against it.
// A failed reload is retried on ticks before admission can resume. An
// executable owner first installs the published policy: Reload returns
// once it is installed, or with the ErrPolicy that holds execution.
func (o *Owner) Reload() error {
	return o.do(func() error {
		if !o.started {
			return fmt.Errorf("the admission owner has not started: %w", o.startErr)
		}
		defer o.refreshStatus()
		var policyErr error
		if o.executable() {
			policyErr = o.refreshPolicy()
		}
		o.reloadPending = true
		return errors.Join(policyErr, o.tick())
	})
}

func (o *Owner) reloadCeiling() error {
	defer o.settlePreviews()
	limit, source := o.ceilingConfig()
	if err := o.ledger.SetCeiling(limit); err != nil {
		return fmt.Errorf("setting the ceiling: %w", err)
	}
	o.limit, o.source = limit, source
	// A forecast takes the new limit without new credit.
	if o.shadow != nil && o.shadow.setLimit(limit) != nil {
		o.dropForecast()
	}
	if err := o.refuseDisabled(); err != nil {
		return err
	}
	if err := o.ledger.Revalidate(); err != nil {
		return err
	}
	o.reloadPending = false
	o.scheduleDue = true
	return nil
}

// Stop commits a final checkpoint, closes the ingress generation and stops
// the owner, after any notice delivery in flight. A failure leaves the
// generation open, so the next start counts it as interrupted.
func (o *Owner) Stop() { o.halt(true) }

// halt stops the owner goroutine, after the clean shutdown when clean is
// set; without it the ledger is left as a crash leaves it.
func (o *Owner) halt(clean bool) {
	o.stopOnce.Do(func() {
		// Close acceptance before returning new blocks to legacy, even
		// while an owner turn is still running. Later snapshots stay closed.
		if o.ingress != nil {
			o.ingress.Close()
		}
		o.stopping.Store(true)
		o.summaryCancel()
		o.quit <- clean
		<-o.done
		<-o.notices.done
		// Both writers have stopped. Settle any delivery whose receipt
		// could no longer reach the owner, before the final flush.
		select {
		case result := <-o.summaryResult:
			o.summaryDelivered(result.summary, result.err)
		default:
		}
		if clean {
			o.finishSummary()
			o.refreshStatus()
		}
	})
}

func (o *Owner) shutdown() {
	defer o.deliverWithheld()
	defer o.writeComparison(true)
	if !o.started {
		return
	}
	// An outcome still unwritten stays running for the next start to
	// settle; the held arrivals are drained regardless.
	if err := o.finishPending(); err != nil {
		o.scheduleErr = err
	}
	held := o.ingress.Len() != 0
	for {
		if o.drainHeld() != nil {
			return
		}
		if o.ingress.Len() == 0 {
			break
		}
	}
	// Producers are stopped before Stop. This empty drain commits their
	// final decisions after every held group and before the clean close.
	if held {
		if o.drainHeld() != nil {
			return
		}
	}
	if err := o.ledger.EndIngress(); err != nil {
		o.snapshotErr = fmt.Errorf("closing the ingress: %w", err)
	}
}

// writeComparison writes the decision counts of each ended hour, or of the
// hour in progress at a stop, to the action log. Rows a failed write could
// not record are retried at the next tick.
func (o *Owner) writeComparison(final bool) {
	now := o.now
	// Refusals still happen during a ledger or clock outage. Their hourly
	// summaries use wall time without moving the admission clock backward.
	if !o.started || o.tickErr != nil {
		if wall := deliveryNow(); wall.After(now) {
			now = wall
		}
	}
	rows, through := o.compare.take(now, final)
	if len(rows) == 0 {
		return
	}
	if err := o.opts.WriteAudit(rows); err == nil {
		o.compare.written(through)
	} else if final {
		o.compare.discardUnwritten()
	}
}

// drain persists what detectors handed the ingress since the last drain,
// after a fresh clock reading, so the ledger judges the arrivals at the
// current time. With no new ingress decision and no failed drain to
// retry it reads and writes nothing.
func (o *Owner) drain() error {
	seq := o.ingress.Checkpoint().Sequence
	if seq == o.drained && o.ingress.Len() == 0 && !o.drainFailed {
		return nil
	}
	if err := o.drainHeld(); err != nil {
		return err
	}
	o.drained = seq
	return nil
}

// drainTick handles both the timer and pressure wakes. With an engine,
// the first ready batch starts immediately and later batches are spaced.
// Without one, previews keep the schedule timer.
func (o *Owner) drainTick() {
	o.arrived = false
	_ = o.drain()
	if o.arrived && o.opts.Blocks != nil {
		o.schedule()
	}
}

// drainHeld persists what the ingress holds, at most maxDrainGroups groups.
// Every group, even an empty one, checkpoints the ingress decisions. A
// failed drain closes admission and names its cause until a drain
// succeeds.
func (o *Owner) drainHeld() (err error) {
	admitting := o.ingress.Health().Admitting
	defer func() {
		if err != nil {
			o.drainFailed = true
			o.drainErr = fmt.Errorf("draining the ingress: %w", err)
			o.ingress.Publish(nil)
		}
		if err != nil || o.snapshotErr != nil || admitting != o.ingress.Health().Admitting {
			o.refreshStatus()
		}
	}()
	for range maxDrainGroups {
		// Freeze the group before the clock read: Submit can otherwise
		// hand us evidence newer than the reading used by the ledger.
		items := o.ingress.Take(min(drainGroup, admission.MaxArrivalGroup))
		if err := o.tick(); err != nil {
			o.ingress.Release(items)
			return err
		}
		// A claim can derive a range between turns, after engine availability changed.
		o.syncIngressPolicy()
		var leaseNow time.Time
		for i := range items {
			items[i].SelectLifetime(o.expiry)
			s := items[i].Submission
			if s.Preview && s.Kind == admission.KindBlockIP && !items[i].ReportsOnly && o.mayExecute() {
				if leaseNow.IsZero() {
					if engine := o.opts.Blocks(); engine != nil {
						leaseNow = engine.LeaseNow()
					}
				}
				items[i].LeaseNow = leaseNow
			}
		}
		report, err := drainGroupOf(o.ingress, o.ledger, items)
		o.settlePreviews()
		if report.Failed != 0 {
			// Discarded work stays lost even if a later failure in this drain
			// recovers, so its damage signal outlives the drain hold.
			o.damageErr = fmt.Errorf("draining the ingress: %w", err)
			o.refreshStatus()
		}
		if err != nil && !errors.Is(err, admission.ErrArrivalsIsolated) {
			return err
		}
		if report.Queued+report.Coalesced > 0 {
			o.scheduleDue, o.arrived = true, true
		}
		// The group's own snapshot reopened admission.
		o.drainFailed = false
		o.drainErr, o.snapshotErr = nil, nil
		if o.ingress.Len() == 0 {
			return nil
		}
	}
	return nil
}

// schedule runs a turn when work was drained or the ledger's wake time has
// come, and keeps the cause of a failed turn for status until one
// succeeds. A turn that keeps failing is backed off from the default
// schedule period to a minute, as a held probe is: the turn
// also picks up policy changes and runs the probes.
func (o *Owner) schedule() {
	// Stop may have closed ingress while the preceding drain was writing.
	// Its queued blocks belong to the next start.
	if o.stopping.Load() {
		return
	}
	o.expireVerdicts()
	probeDue := o.mayExecute() && o.execHold != nil && o.heldProbeDue()
	// A policy change can resume held work or probes without an arrival,
	// reload or ledger deadline, including after an idle dry run.
	policyDue := o.executable() && o.opts.Policy().Epoch > o.seenEpoch
	retirementDue := o.mayRetire() && !o.retireDue.IsZero() && !o.now.Before(o.retireDue) && !monoNow().Before(o.retireAt)
	if !o.scheduleDue && !retirementDue && (o.wakeAt.IsZero() || monoNow().Before(o.wakeAt)) && !probeDue && !policyDue {
		return
	}
	if !o.scheduleWait.due(monoNow()) {
		return
	}
	o.scheduleDue, o.wakeAt = false, time.Time{}
	// An executable owner selects, checks and forecasts once a second.
	// A missing-engine preview must not delay the returning engine; the
	// batch gate still bounds batch starts. Retirement keeps its own waits.
	engineReturned := probeDue && errors.Is(o.execHold, errNoEngine)
	selecting := engineReturned || !o.executable() || !monoNow().Before(o.nextTurn)
	err := o.runTurn(selecting)
	if err != nil {
		o.scheduleDue = true
		o.scheduleWait.fail(monoNow(), defaultScheduleEvery, maxProbeWait)
	} else {
		o.scheduleWait = retryBackoff{}
	}
	if (err == nil) != (o.scheduleErr == nil) {
		o.scheduleErr = err
		o.refreshStatus()
	}
	o.scheduleErr = err
}

// turn serves the queue's picks after a fresh reading. With an engine
// (Options.Blocks) the policy installed when the turn starts decides how:
// a dry-run policy forecasts its picks (forecast); otherwise block_ip picks
// run as one batch (execute). Every other pick is an observe preview. The
// ledger's wake time, converted by the admission clock's elapsed time,
// sets the next turn; a forecast wakes whatever the live budgets.
func (o *Owner) turn() error { return o.runTurn(true) }

// runTurn is a turn that selects work only when selecting is set; otherwise
// the queue stays due for a later turn.
func (o *Owner) runTurn(selecting bool) error {
	defer o.deliverWithheld()
	defer o.settlePreviews()
	// The next selection's deadline runs from the turn's start, so the
	// turn's own durable writes cannot push it past the schedule ticker.
	turnStart := monoNow()
	// Recording an outcome needs only the saved ledger clock. A failed
	// current reading must not abandon work that already ran.
	if err := o.finishPending(); err != nil {
		return err
	}
	if o.executable() {
		// A refused policy holds execution; the turn goes on without it.
		_ = o.refreshPolicy()
	}
	// Anchor before the reading: a slow clock or durable tick must not add
	// its latency to an unknown attempt's expiry wake.
	retireSample := monoNow()
	if err := o.tick(); err != nil {
		return err
	}
	// Retirement first: it can release the holds pending_recovery waits on.
	// Its faults are reported apart and never fail the turn.
	o.reportRetirement(o.retire())
	_ = o.retireEvicted()
	liftWake, replaceWake := o.retireLifted(), o.retireReplaced()
	if o.executable() {
		o.sweepVerdicts()
	}
	nextWake := (*store.AdmissionLedger).NextWake
	if o.forecasting() || o.previewsOnly() {
		nextWake = (*store.AdmissionLedger).PreviewWake
	}
	switch {
	case o.batchGated():
		// Nothing else wakes the owner at the batch deadline; a held probe
		// wakes the schedule itself, and held work keeps the ledger's wake.
		if monoNow().Before(o.nextBatch) {
			o.scheduleDue = true
		}
		if err := o.deferBatchGate(selecting); err != nil {
			return err
		}
	case !selecting:
		o.scheduleDue = true
	default:
		// Only a selection under the newly installed policy spends the
		// turn. A live batch gate must not delay a new dry-run policy.
		if o.executable() {
			o.nextTurn = turnStart.Add(turnEvery)
		}
		if o.forecasting() {
			if err := o.forecast(); err != nil {
				return err
			}
		} else if err := o.serve(); err != nil {
			return err
		}
	}
	_ = o.observeHeld()
	if err := o.publish(); err != nil {
		return err
	}
	wake, ok, err := nextWake(o.ledger, o.answers())
	if err != nil {
		return fmt.Errorf("reading the next wake time: %w", err)
	}
	if ok {
		if d := wake.Sub(o.now); d > 0 {
			o.wakeAt = monoNow().Add(d)
		} else {
			o.scheduleDue = true
		}
	}
	if o.mayRetire() {
		for _, at := range [...]time.Time{o.retirementWake(retireSample), liftWake, replaceWake, o.heldAt} {
			if !at.IsZero() && (o.wakeAt.IsZero() || at.Before(o.wakeAt)) {
				o.wakeAt = at
			}
		}
	}
	if !o.settled {
		// Publish recovery with settlement so doctor cannot observe the
		// previous turn's error after the startup grace has ended.
		o.scheduleErr = nil
		o.settled = true
		o.refreshStatus()
	}
	return nil
}

// batchGated keeps a turn that cannot start a batch from spending fair
// turns or postponing the next selection: one before the next batch may
// start, or while execution is held and its turn is not due. Forecasts
// and observe previews do not dispatch batches and retain their own
// cadence.
func (o *Owner) batchGated() bool {
	return o.mayExecute() && (monoNow().Before(o.nextBatch) || o.execHold != nil && !o.heldTurnDue())
}

// heldTurnDue reports whether a held turn may select: when its probe is
// due, or, for a missing engine, which has no probe, once its wait has
// passed, so work that needs no engine is still previewed. That wait
// never wakes an idle owner by itself.
func (o *Owner) heldTurnDue() bool {
	return o.heldProbeDue() || errors.Is(o.execHold, errNoEngine) && !monoNow().Before(o.probeAt)
}

// heldProbeDue reports whether held execution may probe now: at its retry
// deadline, or as soon as a missing engine has been published, without
// waiting for the old deadline.
func (o *Owner) heldProbeDue() bool {
	if errors.Is(o.execHold, errNoEngine) {
		return o.opts.Blocks() != nil
	}
	return !monoNow().Before(o.probeAt)
}

// engineStarting reports whether a missing engine is still starting: the
// wait for it is not yet an outage.
func (o *Owner) engineStarting() bool {
	return errors.Is(o.execHold, errNoEngine) && o.opts.EngineStarting != nil && o.opts.EngineStarting()
}

// deferBatchGate reports an execution outage without selecting work or
// running a probe that cannot be followed by a batch yet. Pending verdicts
// and allows need no execution; their state stays with the verdict stage.
func (o *Owner) deferBatchGate(selecting bool) error {
	// Opt-outs are terminal even on maintenance turns, before an outage
	// can report them as waiting for execution.
	if err := o.refuseDisabled(); err != nil {
		return err
	}
	// Maintenance turns keep the last scheduling snapshot.
	if selecting {
		if err := o.readSet(); err != nil {
			return fmt.Errorf("reading gated set: %w", err)
		}
	}
	if o.opts.Blocks() == nil {
		o.ready(nil, false)
	}
	if !o.degraded && (o.execHold == nil || o.engineStarting()) {
		return nil
	}
	// Deferrals bypass selection, so they need its eligibility check:
	// stale evidence and changed ownership must keep their own endings.
	if err := o.ledger.Revalidate(); err != nil {
		return fmt.Errorf("revalidating gated work: %w", err)
	}
	snap, err := o.ledger.QueueSnapshot()
	if err != nil {
		return fmt.Errorf("reading gated work: %w", err)
	}
	answers := o.answers()
	for _, item := range snap.Items {
		id := admission.CandidateID(item.Key)
		c, err := o.ledger.Candidate(id)
		if err != nil {
			return fmt.Errorf("reading gated candidate %s: %w", id, err)
		}
		// A deferral already names why the work waits; relabelling it costs a
		// write the next served turn undoes. Legacy applies a preview, so no
		// engine gates it.
		if c.State != admission.StateQueued || !executesKind(c.Key.Kind) || c.Preview || c.Reason != 0 ||
			o.now.Before(c.NotBefore) || answers[id] == admission.AnswerPending || answers[id] == admission.AnswerAllow {
			continue
		}
		if err := o.endPick(execPick{pick: admission.Pick{ID: id}, c: c}, admission.ReasonEngineUnavailable); err != nil {
			return err
		}
	}
	return nil
}

// serve follows the scheduler's order, batching adjacent addresses and
// checking ranges individually. A batch that dispatches nothing leaves
// room for the next picks in this turn.
func (o *Owner) serve() error {
	if err := o.refuseDisabled(); err != nil {
		return err
	}
	if err := o.readSet(); err != nil {
		return fmt.Errorf("reading queued work: %w", err)
	}
	answers := o.answers()
	var picks []admission.Pick
	var err error
	if o.previewsOnly() {
		picks, err = previewLedger(o.ledger, answers)
	} else {
		limits := previewLimits
		limits.Held = o.engineHeld
		picks, err = scheduleLedger(o.ledger, limits, answers)
	}
	o.collectScheduleWithholds(answers)
	if err != nil {
		return fmt.Errorf("scheduling the queue: %w", err)
	}
	var batches [][]execPick
	for _, p := range picks {
		c, readErr := o.ledger.Candidate(p.ID)
		if readErr != nil {
			return fmt.Errorf("reading pick %s: %w", p.ID, readErr)
		}
		pick := execPick{pick: p, c: c}
		switch {
		// A preview-stamped block is legacy's to apply: it is previewed,
		// never held, whatever the policy says now.
		case !o.executable() || c.Key.Kind == admission.KindChallenge || c.Preview:
			err = o.preview(pick)
		case o.policyErr != nil:
			err = o.holdForPolicy(pick)
		case executesKind(c.Key.Kind) && o.executing():
			last := len(batches) - 1
			if c.Key.Kind == admission.KindBlockIP && last >= 0 && batches[last][0].c.Key.Kind == admission.KindBlockIP {
				batches[last] = append(batches[last], pick)
			} else {
				batches = append(batches, []execPick{pick})
			}
		default:
			err = o.preview(pick)
		}
		if err != nil {
			return err
		}
	}
	before := o.nextBatch
	for _, batch := range batches {
		if err := o.execute(batch); err != nil {
			return err
		}
		if !o.nextBatch.Equal(before) || o.execHold != nil || o.degraded {
			break
		}
	}
	if len(batches) == 0 && o.executing() && o.policyErr == nil && o.execHold != nil {
		if o.ready(o.opts.Blocks(), false) && o.execHold != nil {
			o.hold(o.execHold, o.applyHold != nil)
		}
	}
	return nil
}

// previewsOnly reports whether every pick of a turn ends as an uncharged
// preview: an owner without an engine on a ledger that has started live.
// Its selection is then no admission, so the live budgets do not bound it.
func (o *Owner) previewsOnly() bool {
	return !o.executable() && o.ledger.LiveStarted()
}

// holdForPolicy defers p while a refused policy holds execution, as an
// unavailable engine defers it: nothing is previewed, reserved or charged.
// Until a valid policy is installed the schedule passes p over, so it is
// not selected again at every turn.
func (o *Owner) holdForPolicy(p execPick) error {
	if err := o.endPick(p, admission.ReasonEngineUnavailable); err != nil {
		return err
	}
	if o.policyHeld == nil {
		o.policyHeld = map[admission.CandidateID]bool{}
	}
	o.policyHeld[p.pick.ID] = true
	return nil
}

// preview is an observe preview of p: reserved and charged as live work
// would be and ended in the same transaction without running. A
// terminal refusal ends only that pick, so an invalid selected lifetime
// cannot starve the queue; any other failure is returned. Once the ledger
// has started live a preview spends nothing.
func (o *Owner) preview(p execPick) error {
	c := p.c
	if o.ledger.LiveStarted() {
		return o.previewLive(p)
	}
	expires, err := o.cappedExpiry(c, o.now)
	if err != nil {
		return fmt.Errorf("reading the episode of pick %s: %w", p.pick.ID, err)
	}
	_, _, _, victim, err := observeLedger(o.ledger, p.pick.ID, p.pick.Lane, expires)
	if err != nil {
		if reason, refused := admission.ReasonOf(err); refused {
			switch reason.Disposition() {
			case admission.DispositionRefused, admission.DispositionWithheld, admission.DispositionDropped:
				return o.endCounted(p, reason, admission.CauseOf(err))
			}
		}
		return fmt.Errorf("previewing pick %s: %w", p.pick.ID, err)
	}
	switch {
	case victim == (admission.EvictionVictim{}):
	case victim.Tier == p.pick.Tier:
		saturating(&o.rotations)
		o.rotationsHour.add(monoNow())
	default:
		saturating(&o.replacements)
		o.replacementsHour.add(monoNow())
	}
	o.compare.addAt(compareKey{entry: c.Entry, check: c.Check, kind: c.Key.Kind, decision: decisionObserve}, o.now)
	return nil
}

// previewLive previews p on a ledger that has started live. Live work owns
// the ceiling, the set, the history and the episodes there, so the pick
// ends as a dry run ends one: nothing is reserved or charged, and its
// episode stays open to the next observation. A refusal the ending meets
// defers or ends p as a reservation would. A stamped preview records a
// step so the comparison can match the block that legacy applied, also
// when it is withheld for customer standing.
func (o *Owner) previewLive(p execPick) error {
	c := p.c
	ended, changed, err := endDryRunLedger(o.ledger, p.pick.ID)
	if reason, refused := admission.ReasonOf(err); refused {
		return o.endCounted(p, reason, admission.CauseOf(err))
	}
	switch {
	case errors.Is(err, admission.ErrNotReady):
		return nil
	case err != nil:
		return fmt.Errorf("previewing pick %s: %w", p.pick.ID, err)
	case changed:
		k := compareKey{entry: c.Entry, check: c.Check, kind: c.Key.Kind, decision: decisionObserve}
		if c.Preview {
			step := o.previewStep(p, ended, o.now)
			k.preview = step.Preview
			o.compare.addStep(step)
		}
		o.compare.addLedgerDecisionAt(k, o.now)
	}
	return nil
}

// previewStep describes the stamped pick, ended at at, using its original
// lifetime even after a reload or restart under a different policy.
func (o *Owner) previewStep(p execPick, ended admission.Candidate, at time.Time) actionlog.Record {
	c := p.c
	// The cap only names the expiry in the log. A failed read must not
	// prevent reporting the committed ending.
	expires, err := o.cappedExpiry(c, at)
	if err != nil {
		expires = o.expiryOf(c, at)
	}
	return stepRecord(c, admission.PreviewActionID(p.pick.ID), p.pick.Lane, ended.Transitions, at, expires)
}

// stepRecord is the observe step of preview c.
func stepRecord(c admission.Candidate, action admission.ActionID, lane admission.Lane, version uint32, at, expires time.Time) actionlog.Record {
	return actionlog.Record{
		Timestamp: at, Op: "respond.block_ip", Action: c.Key.Kind.String(), Actor: actionlog.Daemon,
		FindingID: c.FindingID, ActionID: string(action), ActionVersion: uint64(version),
		Target: c.Key.Target.Key(), Reason: lane.String() + " lane, expires " + expires.UTC().Format(time.RFC3339),
		Result: decisionObserve, Preview: admission.StampedPreviewFlip(c.Entry, c.PreviewTTL),
	}
}

// expiryOf is the absolute expiry of a pick's next attempt: a retry keeps
// its first attempt's; a first attempt keeps its entry's lifetime, or the
// configured response's, from now, at most the long lifetime or the block
// expiry when that is longer. A nonpositive lease never comes from a valid
// live policy and keeps its earlier meaning: nothing is cut. The preview
// stamp keeps execution to lifetimes within the lease the funnel read, or
// to a shape whose flip moved to execution: only those, previews, forecasts
// and unstamped picks from before the upgrade see a longer lifetime. A
// reload that lowers the lease does not cut a pick already stamped
// executable; it stays bounded by the earlier lease, and an unknown outcome
// drains once the current lease has passed.
func (o *Owner) expiryOf(c admission.Candidate, now time.Time) time.Time {
	if c.Attempts > 0 {
		return c.ExpiresAt
	}
	duration := c.PreviewTTL
	if duration == 0 {
		duration = o.expiry(c)
	}
	if lease := o.lease(); lease > 0 {
		duration = min(duration, max(admission.LongLifetime, lease))
	}
	return now.Add(duration)
}

// cappedExpiry is expiryOf for a pick, capped for a same-episode
// re-admission of a block at its episode's original verified end:
// a block that returns after the first one left early lasts no
// longer than the first would have. The time left is admission time, so on
// the lease clock now the cap ends the lead later, as the first block's
// expiry did. A retry keeps its first attempt's expiry. A lost or
// replaced episode cannot grant an older queued return a new lease.
func (o *Owner) cappedExpiry(c admission.Candidate, now time.Time) (time.Time, error) {
	expires, _, err := o.capExpiry(c, now, o.expiryOf(c, now))
	return expires, err
}

// capExpiry also reports whether the ledger already fixed the episode's
// end, even when the requested lifetime is shorter.
func (o *Owner) capExpiry(c admission.Candidate, now, expires time.Time) (time.Time, bool, error) {
	if c.Attempts > 0 || c.Key.Kind != admission.KindBlockIP || c.Key.Generation < 2 {
		return expires, false, nil
	}
	end, current, err := verifiedEndLedger(o.ledger, c)
	if err != nil || !current {
		return now, false, err
	}
	if end.IsZero() {
		return expires, false, nil
	}
	if capped := now.Add(max(end.Sub(o.now), 0)); capped.Before(expires) {
		return capped, true, nil
	}
	return expires, true, nil
}

// countArrival counts the ledger's decision on one drained arrival.
func (o *Owner) countArrival(a admission.DrainedArrival) {
	o.countArrivalAt(a, o.now)
	o.trackPreview(a)
	if a.Result.Claimed != nil {
		// The drain counts the address as refused (already blocked),
		// even when its claim queued a new range in the same transaction.
		if o.mayExecute() && o.policy.Netblock.Enabled {
			o.scheduleDue, o.arrived = true, true
		}
		if o.opts.Claimed != nil {
			o.opts.Claimed([]admission.BlockClaim{*a.Result.Claimed})
		}
	}
}

func (o *Owner) countArrivalAt(a admission.DrainedArrival, at time.Time) {
	k := compareKey{entry: entryOf(a.Submission.Evidence, a.Submission.Via), check: a.Submission.Evidence.Check(), kind: a.Submission.Kind}
	k.preview = o.livePreview(a.Preview)
	switch {
	case a.Result.Err != nil:
		k.decision, k.reason, k.cause = decisionRefused, reasonOf(a.Result.Err), admission.CauseOf(a.Result.Err)
		o.compare.addCountAt(k, a.Selected, at)
	case a.Result.Created:
		k.decision = decisionQueued
		o.compare.addAt(k, at)
		k.decision = decisionCoalesced
		o.compare.addCountAt(k, a.Selected-1, at)
	default:
		k.decision = decisionCoalesced
		o.compare.addCountAt(k, a.Selected, at)
	}
}

// arrivalRequest asks for the response a submission names. The ledger
// assigns its episode and generation when it persists the arrival;
// a caller never chooses them.
func arrivalRequest(s admission.Submission) (admission.CandidateRequest, error) {
	return admission.CandidateRequest{Kind: s.Kind, Target: s.Target, Primary: s.Evidence.ID(), Entry: s.Via, PreviewTTL: s.PreviewTTL, Preview: s.Preview}, nil
}

// Mint mints in with producer, the reader that stamped the observation. The
// caller builds in from a finding (checks.AdmissionEvidence); the inventory
// that claims resolve against is the owner's own.
// It counts nothing: a path may mint a root before it knows it will
// answer it. Mint takes no owner lock: funnels call it on their own
// goroutines.
func (o *Owner) Mint(producer admission.ProducerID, in admission.EvidenceInput) (admission.Evidence, error) {
	if o.ingress == nil {
		return admission.Evidence{}, o.startErr
	}
	p := o.producers[producer]
	if p == nil {
		return admission.Evidence{}, &admission.Error{Reason: admission.ReasonPolicy, Detail: "finding names no registered producer"}
	}
	// Claims resolve against the inventory the ingress judges scopes by.
	in.Inventory = o.ingress.Inventory()
	return p.Mint(in)
}

// blockScope is one policy reading of which blocks the owner runs: live
// when it may execute at all, entries whose blocks it runs, and the lease
// that bounds their lifetime, zero for no bound.
type blockScope struct {
	live    bool
	entries []admission.Entry
	lease   time.Duration
}

// ExecutesBlock is the funnel's one reading of the owner for a block of
// lifetime through entry; zero lifetime is the entry's own. live reports
// that a valid live policy is installed and an engine is present, and is
// false once shutdown begins. executes reports that the owner also runs
// this block, so legacy must leave it to admission. A live answer without
// executes means legacy applies the block while admission previews it.
// It says nothing about earlier requests: one accepted earlier stays the
// owner's through later holds, displacement or a lower lease.
func (o *Owner) ExecutesBlock(entry admission.Entry, lifetime time.Duration) (live, executes bool) {
	s := o.scope.Load()
	// A turn already in flight can publish its policy after Stop begins.
	if o.stopping.Load() || !o.scopeIsLive(s) {
		return false, false
	}
	return true, slices.Contains(s.entries, entry) && !previewsLifetime(entry, lifetime, s.lease)
}

func (o *Owner) scopeIsLive(s *blockScope) bool {
	return s != nil && s.live && o.opts.Blocks != nil && o.opts.Blocks() != nil
}

// exceedsLease reports that a block of lifetime outlasts lease, so a live
// owner previews it unless its flip moved to execution. Zero lifetime is the
// entry's own and a lease of zero or less is no bound.
func exceedsLease(lifetime, lease time.Duration) bool {
	return lifetime > 0 && lease > 0 && lifetime > lease
}

// previewsLifetime reports that a live owner previews a block of lifetime
// through entry: it outlasts lease and its flip has not moved to execution.
func previewsLifetime(entry admission.Entry, lifetime, lease time.Duration) bool {
	return exceedsLease(lifetime, lease) && !admission.Executes(entry, lifetime)
}

// PreviewFlip classifies the requested lifetime of a live block preview.
// The scan funnel forces mail sprays to preview at any positive lifetime.
func PreviewFlip(entry admission.Entry, lifetime, lease time.Duration) string {
	if entry != admission.EntryScan && !previewsLifetime(entry, lifetime, lease) {
		return ""
	}
	return admission.StampedPreviewFlip(entry, lifetime)
}

func (o *Owner) livePreview(flip string) string {
	// The funnel already stamped this preview while the engine was
	// present. An outage at drain time cannot undo that decision.
	if s := o.scope.Load(); flip != "" && s != nil && s.live {
		return flip
	}
	return ""
}

func (o *Owner) candidateFlip(c admission.Candidate) string {
	if !c.Preview {
		return ""
	}
	return o.livePreview(admission.StampedPreviewFlip(c.Entry, c.PreviewTTL))
}

// Refuse counts a response of kind through via that could not be answered
// because f could not be minted, as the ingress counts a response it
// refuses itself.
func (o *Owner) Refuse(kind admission.Kind, f alert.Finding, via admission.Entry, err error) {
	if o.ingress != nil {
		o.ingress.Refuse(err, checkpolicy.AdmissionSeverity(f.Severity))
	}
	if via == 0 {
		via = admission.EntryScan
	}
	o.compare.add(compareKey{entry: via, check: f.Check, kind: kind, decision: decisionRefused, reason: reasonOf(err), cause: admission.CauseOf(err)})
}

// countLaterRefusal adds a queued candidate that a later check refused to
// the hourly comparison, in the hour of the ledger time it ended at, once
// the ending commits. Work a schedule withheld for customer standing or as
// collateral is kept for the turn, which counts it with its preview step
// or customer alert; only the owner schedules, so those endings arrive on
// the owner goroutine. Any other refusal is counted at once with its
// reason and cause, on whichever goroutine ended it.
func (o *Owner) countLaterRefusal(c admission.Candidate, err error, at time.Time) {
	var w *admission.WithheldForCustomer
	var cw *admission.WithheldForCollateral
	switch {
	case errors.As(err, &w):
		o.scheduledWithholds = append(o.scheduledWithholds, scheduledWithhold{c: c, reason: admission.ReasonCustomerStanding, account: w.Account, at: at})
	case errors.As(err, &cw):
		o.scheduledWithholds = append(o.scheduledWithholds, scheduledWithhold{c: c, reason: admission.ReasonCollateral, at: at})
	default:
		k := refusalKey(c, err)
		k.preview = o.candidateFlip(c)
		o.compare.addLedgerDecisionAt(k, at)
	}
}

type scheduledWithhold struct {
	c       admission.Candidate
	reason  admission.Reason
	account string
	at      time.Time
}

// A schedule-time ending has no picked lane. Its preview step names the
// general lane, which every candidate may take.
func (o *Owner) collectScheduleWithholds(answers map[admission.CandidateID]admission.Answer) {
	if len(o.scheduledWithholds) == 0 {
		return
	}
	endings := o.scheduledWithholds
	o.scheduledWithholds = nil
	canAlert := o.opts.Withheld != nil && !o.degraded && o.mayExecute() && o.opts.Blocks() != nil
	for _, e := range endings {
		c := e.c
		k := compareKey{entry: c.Entry, check: c.Check, kind: c.Key.Kind, decision: decisionRefused, reason: e.reason}
		id, _ := c.ID() // The ledger committed this candidate under its ID.
		if c.Preview {
			k.preview = o.withheldStep(execPick{pick: admission.Pick{ID: id, Lane: admission.LaneGeneral}, c: c}, c, e.at, e.reason)
		} else if e.reason == admission.ReasonCustomerStanding && canAlert && !c.Preview && executesKind(c.Key.Kind) && answers[id] != admission.AnswerAllow {
			o.noteWithhold(c, e.account)
		}
		o.compare.addLedgerDecisionAt(k, e.at)
	}
}

func (o *Owner) noteWithhold(c admission.Candidate, account string) {
	o.withheld = append(o.withheld, Withhold{Target: c.Key.Target, Account: account, Check: c.Check, Entry: c.Entry, FindingID: c.FindingID})
}

func (o *Owner) deliverWithheld() {
	batch := o.withheld
	o.withheld = nil
	if len(batch) != 0 && o.opts.Withheld != nil {
		o.opts.Withheld(batch)
	}
}

// refusalKey is the hourly comparison key of candidate c refused with err.
func refusalKey(c admission.Candidate, err error) compareKey {
	return compareKey{entry: c.Entry, check: c.Check, kind: c.Key.Kind, decision: decisionRefused, reason: reasonOf(err), cause: admission.CauseOf(err)}
}

// reasonOf is err's admission reason; any other error is an invalid
// request.
func reasonOf(err error) admission.Reason {
	if r, ok := admission.ReasonOf(err); ok {
		return r
	}
	return admission.ReasonInvalid
}

// entryOf is the entry a response answers through: via, or its evidence's.
func entryOf(e admission.Evidence, via admission.Entry) admission.Entry {
	if via != 0 {
		return via
	}
	return e.Entry()
}

// Respond hands the ingress a response of kind to target with e as its
// root, through the derived entry via when it is set. The ingress refuses a
// target e does not attribute. It acknowledges memory acceptance
// only and never waits for the ledger.
func (o *Owner) Respond(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	return o.respond(kind, target, e, via, false, ttl...)
}

// RespondPreview hands the ingress an address or range block legacy
// applies itself. The owner only previews it, even while it executes
// blocks; any other kind is answered as Respond would.
func (o *Owner) RespondPreview(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	return o.respond(kind, target, e, via, true, ttl...)
}

func (o *Owner) respond(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, preview bool, ttl ...time.Duration) error {
	if o.ingress == nil {
		return o.startErr
	}
	entry := entryOf(e, via)
	preview = preview && executesKind(kind)
	var selected time.Duration
	if len(ttl) == 1 {
		selected = ttl[0]
	}
	refused := compareKey{entry: entry, check: e.Check(), kind: kind, decision: decisionRefused}
	if preview && kind == admission.KindBlockIP {
		refused.preview = o.livePreview(admission.StampedPreviewFlip(refused.entry, selected))
	}
	var t admission.Target
	if target != "" {
		parsed, err := admission.CanonicalTarget(target, admission.Caps{IPv6: true})
		if err != nil {
			o.ingress.Refuse(err, e.Severity())
			refused.reason = reasonOf(err)
			o.compare.add(refused)
			return err
		}
		t = parsed
	}
	var caps admission.Caps
	if o.opts.Caps != nil {
		caps = o.opts.Caps()
	}
	if kind != admission.KindChallenge && !caps.IPv6 && t.Prefix().Addr().Is6() {
		err := &admission.Error{Reason: admission.ReasonUnsupportedContainment, Detail: "firewall does not contain IPv6"}
		o.ingress.Refuse(err, e.Severity())
		refused.reason = admission.ReasonUnsupportedContainment
		o.compare.add(refused)
		return err
	}
	if len(ttl) > 1 {
		err := &admission.Error{Reason: admission.ReasonInvalid, Detail: "response names several lifetimes"}
		o.ingress.Refuse(err, e.Severity())
		refused.reason = admission.ReasonInvalid
		o.compare.add(refused)
		return err
	}
	err := o.ingress.Submit(admission.Submission{Kind: kind, Target: t, Evidence: e, Via: via, PreviewTTL: selected, Preview: preview})
	if err != nil {
		refused.reason, refused.cause = reasonOf(err), admission.CauseOf(err)
		o.compare.add(refused)
	}
	return err
}

// Status copies the last status the owner read.
func (o *Owner) Status() *health.AdmissionStatus { return o.current.Load().Clone() }

// status reads the status now, on the owner goroutine.
func (o *Owner) status() *health.AdmissionStatus {
	_ = o.do(func() error { o.refreshStatus(); return nil })
	return o.Status()
}

// refreshStatus reads the ledger and the ingress for status and doctor. The
// ledger's read takes no lock and needs no current clock.
func (o *Owner) refreshStatus() {
	s := &health.AdmissionStatus{CheckedAt: time.Now(), Owner: &health.AdmissionOwner{
		Executing:     o.executing(),
		Settled:       o.settled,
		ClockDegraded: o.degraded, LastTick: o.lastTick, CeilingSource: o.source,
		Import: o.imported, InventoryAt: o.inventoryAt,
	}}
	if o.degraded && !o.degradedSince.IsZero() {
		s.Owner.ClockDegradedSeconds = int64(monoNow().Sub(o.degradedSince) / time.Second)
	}
	s.Owner.ClockWaitSeconds = int64((o.clockBehind + time.Second - 1) / time.Second)
	if held := o.clockHeld(); held != nil {
		s.Owner.ClockHeld, s.Owner.ClockWaitSeconds = true, int64(held.Wait/time.Second)
	}
	switch {
	case o.startErr != nil:
		s.Owner.Error = o.startErr.Error()
	case o.drainErr != nil:
		s.Owner.Error = o.drainErr.Error()
	case o.snapshotErr != nil:
		s.Owner.Error = o.snapshotErr.Error()
	}
	if o.scheduleErr != nil {
		s.Owner.TurnError = o.scheduleErr.Error()
	}
	if err := errors.Join(o.retireErr, o.evictedErr, o.liftedErr, o.replacedErr, o.replacedReadErr, o.exemptErr); err != nil {
		s.Owner.RetirementError = err.Error()
	}
	if o.auditErr != nil {
		s.Owner.AuditError = o.auditErr.Error()
	}
	if o.tickErr != nil {
		s.Owner.TickError = o.tickErr.Error()
	}
	if o.inventoryErr != nil {
		s.Owner.InventoryError = o.inventoryErr.Error()
	}
	if o.damageErr != nil {
		s.Owner.DamageError = o.damageErr.Error()
	}
	if cause := o.heldCause(); cause != nil {
		s.Owner.ExecutionHeld, s.Owner.ExecutionHeldBy = cause.Error(), o.heldBy()
	}
	// A restart without the firewall can still finish queued previews.
	if o.executable() || o.compare.droppedRows() != 0 {
		s.Owner.DryRun = o.dryRunStatus()
	}
	if o.executable() {
		s.Owner.Verdict = o.verdictStatus()
		if o.policy.BlockPaths != nil {
			entries, flips, previewed := o.policy.BlockPaths()
			for _, e := range entries {
				s.Owner.BlockEntries = append(s.Owner.BlockEntries, e.String())
			}
			// A dry run writes no live preview steps for the gate to match.
			if o.executing() {
				s.Owner.PreviewFlips = slices.Clone(flips)
				for _, e := range previewed {
					s.Owner.PreviewEntries = append(s.Owner.PreviewEntries, e.String())
				}
			}
		}
	}
	s.Owner.PreviewReplacements, s.Owner.PreviewReplacementsLastHour = o.replacements, o.replacementsHour.total(monoNow())
	s.Owner.PreviewRotations, s.Owner.PreviewRotationsLastHour = o.rotations, o.rotationsHour.total(monoNow())
	if o.ledger != nil {
		ls := o.ledger.StatusWithRetirement(o.retirementTime)
		s.Ledger = &ls
		if ls.Unresolved.Unknown > 0 {
			s.Owner.RetirementHeldBy = o.retirementHeldBy()
		}
		if o.set != nil && ls.Effects.Error == "" {
			s.Owner.Set = setStatus(*o.set, ls.Effects)
		}
	}
	if o.setErr != nil {
		s.Owner.SetError = o.setErr.Error()
	}
	if o.ingress != nil {
		in := o.ingress.Health()
		s.Ingress = &in
	}
	o.current.Store(s)
}
