package admissionowner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/verdict"
)

// Asker asks the panel's verdict callback about one block. It must return
// once ctx ends.
type Asker func(ctx context.Context, ip, reason string) (verdict.Response, error)

// ExecutionPolicy is one coherent reading of the configuration automatic
// execution depends on. Reading the settings one getter at a time
// could combine two reloads. The publisher numbers each reading: Epoch
// grows with every change of these settings, including the callback's
// endpoint and authentication and the response lifetimes the closures
// capture, so a repeated reading is the same policy.
type ExecutionPolicy struct {
	Epoch uint64
	// Observe is mode: observe, which forbids an executable owner.
	Observe bool
	// DryRun is auto_response.dry_run resolved, true when omitted.
	DryRun         bool
	VerdictEnabled bool
	VerdictTimeout time.Duration
	CeilingLimit   uint32
	CeilingSource  string
	// Expiry is how long the response a candidate asks for lasts.
	Expiry func(admission.Candidate) time.Duration
	// BlockExpiry caps a new automatic response's lifetime.
	// Earlier attempts keep their recorded absolute expiry.
	BlockExpiry time.Duration
	// Long is the rule that gives a repeat offender's next block the long
	// lifetime.
	Long admission.LongPolicy
	// Netblock is the rule that blocks a source range once enough of its
	// addresses had verified blocks.
	Netblock admission.NetblockPolicy
	// AskVerdict asks the callback this policy configures, with the
	// client's own validation.
	AskVerdict Asker
	// Prepare can resolve queued addresses before Allows runs. Only the
	// owner calls these two hooks, in order, outside and inside the write
	// transaction respectively.
	Prepare func(queuedBlockIPs func() ([]string, error)) error
	// Allows reports whether the configuration still allows the response
	// a queued candidate asks for. roots loads the candidate's root
	// evidence; it returns nil if they cannot be read. The callback runs
	// under the ledger write transaction: consume roots synchronously,
	// never retain the loader or call back into the ledger.
	Allows func(c admission.Candidate, roots func() []admission.Evidence) bool
	// BlockPaths reads the executable entries, the preview flips and the
	// previewed range entries together for status. A nil callback lists
	// none.
	BlockPaths func() (entries []admission.Entry, flips []string, previewed []admission.Entry)
	// ExecutableEntries is the rollout list of entries whose automatic IP
	// blocks admission runs, whatever the configuration switches; the live
	// flip extends it. Allows still refuses a block whose switch is off,
	// so legacy never applies it. nil lists none.
	ExecutableEntries []admission.Entry
}

// ErrPolicy marks an execution policy the owner refused to install.
var ErrPolicy = errors.New("execution policy refused")

const (
	minVerdictTimeout = time.Second
	maxVerdictTimeout = 30 * time.Second
)

func (p ExecutionPolicy) validate() error {
	var problem string
	switch {
	case p.Epoch == 0:
		problem = "no policy is published"
	case p.Observe:
		problem = "mode: observe forbids automatic execution"
	case p.Expiry == nil || p.AskVerdict == nil || p.Allows == nil:
		problem = "the policy has no expiry, verdict asker or allowed responses"
	case p.CeilingLimit == 0 || p.CeilingLimit > admission.MaxCeiling:
		problem = "the hourly ceiling is out of range"
	case p.BlockExpiry <= 0:
		problem = "the block expiry is not positive"
	case p.VerdictTimeout < minVerdictTimeout || p.VerdictTimeout > maxVerdictTimeout:
		problem = "the verdict timeout is out of range"
	default:
		return nil
	}
	return fmt.Errorf("%w: %s", ErrPolicy, problem)
}

// same reports whether q repeats p's settings. The closures cannot be
// compared; the publisher's epoch covers what they capture.
func (p ExecutionPolicy) same(q ExecutionPolicy) bool {
	return p.Epoch == q.Epoch && p.Observe == q.Observe && p.DryRun == q.DryRun &&
		p.VerdictEnabled == q.VerdictEnabled && p.VerdictTimeout == q.VerdictTimeout &&
		p.CeilingLimit == q.CeilingLimit && p.CeilingSource == q.CeilingSource && p.BlockExpiry == q.BlockExpiry &&
		p.Long == q.Long && p.Netblock == q.Netblock && slices.Equal(p.ExecutableEntries, q.ExecutableEntries)
}

// executable reports whether the owner runs block picks (Options.Blocks).
func (o *Owner) executable() bool { return o.opts.Blocks != nil }

// executing reports whether block picks run live: an engine and a policy
// that is not a dry run. A later refused policy holds that execution
// without ending it (heldCause).
func (o *Owner) executing() bool {
	return o.executable() && !o.policy.DryRun
}

// mayExecute reports whether block picks, probes and repairs may run now:
// live execution under a valid installed policy.
func (o *Owner) mayExecute() bool { return o.executing() && o.policyErr == nil }

// mayRetire reports whether earlier real attempts retire now: an engine
// under a valid installed policy.
func (o *Owner) mayRetire() bool {
	return o.executable() && o.policyErr == nil
}

// retirementHeldBy names what keeps earlier unknown outcomes from
// retiring: "engine" for an owner without the firewall engine, "policy"
// while a refused execution policy holds it, and nothing when retirement
// runs.
func (o *Owner) retirementHeldBy() string {
	switch {
	case !o.executable():
		return "engine"
	case o.policyErr != nil:
		return "policy"
	}
	return ""
}

// asksVerdicts reports whether picks ask the installed policy's callback:
// only a forecast or live execution does.
func (o *Owner) asksVerdicts() bool {
	return o.policyErr == nil && o.policy.VerdictEnabled && (o.forecasting() || o.executing())
}

// refreshPolicy reads the published policy at a turn boundary and installs
// a newer one; the installed policy then serves the whole turn. An older
// epoch is ignored and the same one again changes nothing. Different
// settings under an installed epoch, or an invalid newer policy, hold
// execution until a valid newer epoch is installed.
func (o *Owner) refreshPolicy() error {
	before := o.policyErr
	var p ExecutionPolicy
	defer func() {
		// A refusal that stops a dry run is a forecast error too.
		if o.policyErr != nil && before == nil && (o.policy.DryRun || p.DryRun) {
			o.noteForecastError(forecastInvalidPolicy)
		}
		// The new policy is visible even if the next clock reading fails.
		// Discard the live set before publishing a dry-run policy.
		if o.forecasting() && o.ledger != nil {
			o.clearSet()
		}
		// Status shows the refusal while it holds execution.
		if o.policyErr != before && o.current.Load() != nil {
			o.publishExecutionHold()
		}
		if o.ledger != nil {
			// Only live execution lengthens blocks or counts them toward one.
			var long admission.LongPolicy
			if o.mayExecute() {
				long = o.policy.Long
			}
			o.ledger.SetLongPolicy(long)
		}
		scope := &blockScope{live: o.mayExecute(), lease: o.lease()}
		if scope.live {
			scope.entries = o.policy.ExecutableEntries
		}
		o.scope.Store(scope)
		o.syncIngressPolicy()
	}()
	if o.opts.Policy == nil {
		o.policyErr = fmt.Errorf("%w: no policy provider", ErrPolicy)
		return o.policyErr
	}
	p = o.opts.Policy()
	switch {
	case p.Epoch == 0:
		o.policyErr = p.validate()
		o.retireVerdicts()
		return o.policyErr
	case p.Epoch < o.seenEpoch:
		return o.policyErr
	case p.Epoch == o.seenEpoch:
		if o.policyErr == nil {
			o.policyErr = p.validate()
			if o.policyErr == nil && !o.policy.same(p) {
				o.policyErr = fmt.Errorf("%w: epoch %d was published again with other settings", ErrPolicy, p.Epoch)
			}
			if o.policyErr != nil {
				o.retireVerdicts()
			}
		}
		return o.policyErr
	}
	o.seenEpoch = p.Epoch
	// Every new epoch, a mode change included, invalidates callback work.
	o.retireVerdicts()
	if err := p.validate(); err != nil {
		o.policyErr = err
		return err
	}
	prev := o.policy
	if p.BlockExpiry < prev.BlockExpiry {
		// The earliest unchecked unknown can now be due sooner.
		o.noteRetirement(o.now)
	}
	p.ExecutableEntries = slices.Clone(p.ExecutableEntries)
	o.policy, o.policyErr, o.policyHeld = p, nil, nil
	o.noteMode()
	if !p.DryRun {
		// A live policy ends the forecast; a later dry run starts anew.
		// Its examples are purged at this boundary, as are those a dry run
		// before a restart left.
		o.endSession(resetModeChange)
		if prev.Epoch == 0 || prev.DryRun {
			o.requestPurge()
		}
	}
	o.startVerdicts()
	return nil
}

// syncIngressPolicy also runs when the ledger first opens. Ingress can
// claim a verified central block before the first scheduling turn.
func (o *Owner) syncIngressPolicy() {
	if o.ledger != nil {
		o.ledger.PreviewsAnswer(!o.forecasting())
		lifetime := o.opts.Expiry
		if o.executable() {
			lifetime = o.policy.Expiry
		}
		o.ledger.SetLifetime(lifetime)
		var netblock admission.NetblockPolicy
		if o.mayExecute() {
			netblock = o.policy.Netblock
			// Use the same routing as legacy, including while the engine starts.
			if netblock.Enabled {
				_, netblock.Execute = o.ExecutesBlock(admission.EntryNetblock, 0)
			}
		}
		o.ledger.SetNetblockPolicy(netblock)
	}
}

// ceilingConfig is the configured hourly ceiling and its source. An
// executable owner reads it from its installed policy.
func (o *Owner) ceilingConfig() (uint32, string) {
	if o.executable() {
		return o.policy.CeilingLimit, o.policy.CeilingSource
	}
	return o.opts.Ceiling()
}

// expiry is how long c's response lasts under the configuration.
func (o *Owner) expiry(c admission.Candidate) time.Duration {
	if o.executable() {
		return o.policy.Expiry(c)
	}
	return o.opts.Expiry(c)
}

// lease is the longest a response may last under the configuration:
// its block expiry, or no bound without one.
func (o *Owner) lease() time.Duration {
	if o.executable() {
		return o.policy.BlockExpiry
	}
	if o.opts.BlockExpiry == nil {
		return 0
	}
	return o.opts.BlockExpiry()
}

// refuseDisabled runs before selection: an opt-out must not wait for the
// capacity, retry timer or recovery hold that gates a new response.
func (o *Owner) refuseDisabled() error {
	if o.executable() && o.policyErr == nil {
		if prepare := o.policy.Prepare; prepare != nil {
			if err := prepare(o.ledger.QueuedBlockIPs); err != nil {
				return fmt.Errorf("reading queued block addresses: %w", err)
			}
		}
		if err := o.ledger.RefuseDisabled(o.policy.Allows); err != nil {
			return fmt.Errorf("refusing disabled responses: %w", err)
		}
	}
	return nil
}

// endEarlierIncidents ends, as disabled, the incident and spray blocks an
// earlier process queued. The correlator reads its selectors when the
// process starts, so that work may no longer be selected; the incident's
// next block still applies. Only an owner with an engine and a readable
// policy ends it, in dry run as well.
func (o *Owner) endEarlierIncidents() error {
	if o.executable() && o.policyErr == nil {
		if err := o.ledger.RefuseDisabled(func(c admission.Candidate, _ func() []admission.Evidence) bool {
			return c.Entry != admission.EntryIncident && c.Entry != admission.EntryIncidentSpray
		}); err != nil {
			return fmt.Errorf("ending incident blocks queued before start: %w", err)
		}
	}
	return nil
}

// heldCause is why automatic execution is held, or nil.
func (o *Owner) heldCause() error {
	if o.policyErr != nil {
		return o.policyErr
	}
	return o.execHold
}

// heldBy names what heldCause comes from, so doctor can say what to
// repair: the configuration or the firewall.
func (o *Owner) heldBy() string {
	switch {
	case o.policyErr != nil:
		return "policy"
	case o.execHold != nil:
		return "firewall"
	}
	return ""
}
