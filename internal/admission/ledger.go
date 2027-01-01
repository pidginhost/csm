package admission

import (
	"errors"
	"time"
)

// InventoryObservation is one complete read of server-owned hosting
// inventory: sorted unique accounts, canonical domains mapped to their
// owners, and the count of domains left host-scoped because several
// accounts list them. Incarnations maps accounts to server-owned tokens
// that identify account lifetimes. Recreation between observations without
// a token change, including cPanel's zero-dated system entries, keeps the
// generation, as does an account without a token. A partial read must never
// be passed.
type InventoryObservation struct {
	Accounts         []string
	Domains          map[string]string
	AmbiguousDomains int
	Incarnations     map[string]string
}

// CandidateRequest asks the ledger to queue a response. The engine supplies
// the kind, target, episode and generation; what describes the attack comes
// from published evidence, never from the caller. An ingress arrival leaves
// the episode and generation zero: the ledger assigns them.
type CandidateRequest struct {
	Kind       Kind
	Target     Target
	Episode    EpisodeID
	Generation uint32
	// Primary is the root the response answers. Its finding is the
	// candidate's original link; its check is the candidate's, and so is
	// its entry unless Entry names a derived one.
	Primary EvidenceID
	// Entry is the derived entry answering Primary again, bound to the
	// registry; zero takes Primary's own.
	Entry Entry
	// PreviewTTL is the lifetime selected for this request.
	// Zero uses the configured response lifetime at reservation.
	PreviewTTL time.Duration
	// Preview asks for a block the legacy writer still applies.
	Preview bool
	// LeaseNow dates a block request and can rule out an expired link
	// when the firewall clock leads admission time. It never advances
	// the episode clock.
	LeaseNow time.Time
	// Support lists further roots, such as independent corroboration.
	Support []EvidenceID
}

// ValidateLifetime checks the times before an arrival can displace work.
// A refused arrival commits alongside the other requests in its group.
func (r CandidateRequest) ValidateLifetime() error {
	if r.PreviewTTL < 0 {
		return refuse(ReasonInvalid, "response lifetime is negative")
	}
	if !r.LeaseNow.IsZero() {
		if _, ok := unixNano(r.LeaseNow); !ok {
			return refuse(ReasonInvalid, "block request time is out of range")
		}
	}
	return nil
}

// MaxArrivalGroup bounds the arrivals one ledger transaction persists, so
// a group commit stays short.
const MaxArrivalGroup = 64

// Arrival is one ingress submission ready for the ledger: the request the
// engine built for it, the evidence to publish first and the later
// findings that reported the same evidence while it waited.
type Arrival struct {
	Request     CandidateRequest
	Evidence    Evidence
	Reports     []string
	Dropped     uint32
	ReportsOnly bool
	// PrimaryReported means a previous drain already accounted for the
	// primary finding, even if the request still needs an execution upgrade.
	PrimaryReported bool
}

// ArrivalResult is the ledger's decision on one arrival.
type ArrivalResult struct {
	// Candidate is the request's candidate ID. With Err set it may name no
	// stored candidate.
	Candidate CandidateID
	// Created is true when the arrival queued a new candidate and false
	// when it coalesced into an existing one. A late preview can name
	// an already ended candidate.
	Created bool
	// Err is the arrival's refusal. It does not affect the rest of its
	// group.
	Err error
	// Claimed identifies the verified central-only block made local on a live
	// ledger. An existing-effect refusal can carry the claim.
	Claimed *BlockClaim
}

// BlockClaim identifies one claimed block even when its address is reused.
type BlockClaim struct {
	IP string
	EffectRef
}

var (
	// ErrCandidateTerminal refuses work on a candidate that has ended. A
	// new root set needs a new generation; the old row is never revived.
	ErrCandidateTerminal = errors.New("candidate has ended; queue a new generation")
	// ErrTransitionConflict refuses a change that contradicts the recorded
	// state or outcome.
	ErrTransitionConflict = errors.New("candidate transition conflicts with its recorded state")
	// ErrNotReady refuses to reserve a candidate before its retry time.
	ErrNotReady = errors.New("candidate is waiting for its retry time")
	// ErrLaneIneligible refuses a reserved-lane reservation whose candidate
	// no longer qualifies for that lane. It stays queued: the next schedule
	// assesses it again and serves it on a lane it qualifies for.
	ErrLaneIneligible = errors.New("candidate no longer qualifies for the picked lane")
	// ErrEvidenceUnpublished refuses a reference to evidence the ledger does
	// not hold. Its reason is ReasonInvalid.
	ErrEvidenceUnpublished error = &Error{Reason: ReasonInvalid, Detail: "evidence is not published"}
	// ErrEvidenceConflict refuses a different record under a published
	// evidence ID. Its reason is ReasonInvalid. A record that differs only
	// in its finding is a later report: link it with LinkReport instead.
	ErrEvidenceConflict error = &Error{Reason: ReasonInvalid, Detail: "evidence ID already holds a different record"}
	// ErrEvidenceOwnerChanged refuses a record that differs from the one
	// under its evidence ID only in its owner: the two mints of one
	// observation resolved its claims against different inventories.
	// Its reason is ReasonStaleIdentity.
	ErrEvidenceOwnerChanged error = &Error{Reason: ReasonStaleIdentity, Detail: "evidence ID holds the observation under another owner"}
)

// Ledger is the durable admission state. One engine owner
// serializes every mutating call; detector goroutines never call it.
// Each call is one transaction: an error leaves the ledger unchanged.
type Ledger interface {
	// Tick records a clock reading. Every other call uses the last
	// recorded Now, never raw wall time. A reopened ledger, or one whose
	// last reading was refused, admits and dispatches nothing until Tick
	// succeeds; recording an outcome needs only the stored time. The same
	// transaction credits the elapsed time to the ceiling and the history
	// allowances, releases the charges that have left the ceiling's window
	// and retires history at its target.
	Tick(ClockReading) (ClockTick, error)
	// SetCeiling records the effective hourly ceiling, 1 to MaxCeiling. The
	// engine sets it at startup and on every reload; nothing is charged
	// before the first. Credit is never topped up by a later call.
	SetCeiling(uint32) error
	// Ceiling is the committed ceiling state.
	Ceiling() (CeilingState, error)
	// Storage is the committed storage state.
	Storage() (StorageState, error)
	// PublishEvidence stores an immutable record after revalidating it.
	// An identical record again changes nothing and reports false; a
	// different record under the same ID is refused.
	PublishEvidence(Evidence) (bool, error)
	// LinkReport records a later finding that reported the same evidence,
	// in bounded metadata that never touches the evidence or its queue.
	LinkReport(EvidenceID, string) error
	// Reports returns the linked later findings and how many were not kept.
	Reports(EvidenceID) ([]string, uint32, error)
	// LoadEvidence loads a published record and revalidates it.
	LoadEvidence(EvidenceID) (Evidence, error)
	// RefreshInventory folds one complete observation into the persisted
	// generations. A failed call keeps the previous inventory.
	RefreshInventory(InventoryObservation) error
	// Inventory is the last committed inventory.
	Inventory() *Inventory
	// AmbiguousDomains is the count from the last committed observation.
	AmbiguousDomains() int
	// Enqueue queues a candidate, or coalesces the request into the existing
	// candidate with the same ID and reports false. A reserved or executing
	// candidate accepts no new roots.
	Enqueue(CandidateRequest) (Candidate, bool, error)
	Candidate(CandidateID) (Candidate, error)
	// Defer records a changed deferral reason on a queued candidate.
	Defer(CandidateID, Reason) (Candidate, error)
	// Terminate ends a queued candidate as refused, withheld or dropped.
	Terminate(CandidateID, Reason) (Candidate, error)
	// Schedule picks the next candidates to serve within the lane budgets,
	// each at most what the ceiling can charge and the history allowance
	// can take now, and records the scheduler's position. Picks stay queued until the engine reserves or
	// ends them. Every pick is revalidated first. Candidates with an
	// Answer are scheduled as it says.
	Schedule(ScheduleLimits, map[CandidateID]Answer) ([]Pick, error)
	// NextWake is when queued work next changes without a new report: a
	// retry wait ends, a queued deadline passes or ready work gains ceiling
	// or history budget. Pending work wakes only at its deadlines.
	NextWake(map[CandidateID]Answer) (time.Time, bool, error)
	// BeginIngress starts an ingress generation. A previous generation
	// still open was interrupted: its unpersisted items are lost.
	BeginIngress() (IngressState, error)
	// EndIngress closes the current generation cleanly, after the owner has
	// persisted everything the ingress held.
	EndIngress() error
	// EnqueueGroup publishes and queues up to MaxArrivalGroup arrivals in
	// one transaction, assigning each its offense episode and generation;
	// an arrival that names either is refused. A refused
	// arrival is counted and reported in its result; any other error
	// leaves the ledger unchanged. The revision is the committed
	// transaction's snapshot fence, or zero on failure.
	EnqueueGroup([]Arrival, *IngressCheckpoint) ([]ArrivalResult, int, error)
	// QueueSnapshot is the durable queue as the ingress needs it.
	QueueSnapshot() (*QueueSnapshot, error)
	// Revalidate checks every queued candidate against current policy,
	// inventory and the admission clock: one that no longer qualifies ends,
	// the rest keep their positions under a new assessment. The engine
	// calls it after a policy reload and once after the ledger opens.
	Revalidate() error
	// Reserve admits the next attempt on the lane a schedule picked and
	// reports true. A reserved lane is rechecked against the candidate's
	// current assessment, then the attempt is charged to the lane's
	// ceiling budget and its history to the lane's history allowance in
	// the same transaction; a refusal before the charges consumes nothing. The first reservation fixes the absolute expiry;
	// later ones must keep it. On a candidate already reserved or running
	// it returns that attempt and false: a readback grants and charges
	// nothing, and a zero lane or expiry matches the recorded one.
	Reserve(CandidateID, Lane, time.Time) (Candidate, AttemptRecord, bool, error)
	// ExecuteBatch marks the reserved attempts of one batch as running and
	// records each member's intent in the same transaction, before the
	// caller dispatches any host change, and reports true. When
	// every member already runs in this batch it returns their intents and
	// false: a readback is not permission to dispatch an effect again. Any
	// other member state refuses the whole batch.
	ExecuteBatch([]ActionID) ([]Intent, bool, error)
	// Execute runs one reserved attempt as a batch of its own.
	Execute(ActionID) (Candidate, AttemptRecord, bool, error)
	// Finish records an attempt outcome: applied, narrowed, failed or
	// unknown. A proven failure with attempts left requeues the candidate.
	Finish(ActionID, Disposition) (Candidate, AttemptRecord, error)
	// RetireUnproven retires the uncertainty of an unknown attempt whose
	// effect can no longer be live: its absolute expiry has passed on a
	// current, trusted clock, the engine found nothing of it remaining and
	// its outcome rows were delivered. The outcome stays unknown and
	// nothing is dispatched again. It reports false on an attempt already
	// retired.
	RetireUnproven(ActionID) (Candidate, AttemptRecord, bool, error)
	// Settle ends the attempts a previous process left outstanding and
	// reports how many failed and how many ended unknown. The owner calls
	// it once after opening, before it reserves anything; like Finish it
	// needs only the stored time.
	Settle() (int, int, error)
	Attempt(ActionID) (AttemptRecord, error)
}
