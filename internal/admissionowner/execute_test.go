package admissionowner

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

var _ BlockEngine = (*firewall.Engine)(nil)

// fakeBlocks is an engine whose answers the test scripts by address, or by
// prefix for a range.
type fakeBlocks struct {
	mu     sync.Mutex
	refuse map[string]firewall.BlockRefusal
	// refuseAt refuses the members of every check at these positions,
	// whichever addresses the schedule put there.
	refuseAt map[int]firewall.BlockRefusal
	existing map[string]firewall.ExistingBlock
	// held is when a proven block of the address ends: it answers a member
	// as the engine's check does.
	held    map[string]time.Time
	results map[string]firewall.BlockResult
	// afterApply runs, under the lock, once a batch has its results.
	afterApply func(*fakeBlocks)
	// lease is the engine's lease clock; executeOptions follows the host.
	lease    func() time.Time
	checkErr error
	applyErr error
	// reject is how many coming batches the kernel rejects whole.
	reject       int
	markErr      error
	marks        int
	marked       [][]string
	stateProbes  int
	shortResults bool
	shortChecks  bool
	checks       [][]firewall.BlockMember
	applies      [][]firewall.BlockMember
	// present names addresses whose element the kernel still holds when
	// the owner asks to retire; retireErr fails that call.
	present     map[string]bool
	retireErr   error
	retireShort bool
	retireStep  func([]firewall.BlockAction)
	retires     [][]firewall.BlockAction
	// removed names addresses an operator or a flush took out of the
	// kernel: the held check answers false for them. heldErr fails that
	// check and heldShort drops its last answer.
	removed   map[string]bool
	heldErr   error
	heldShort bool
	helds     [][]firewall.BlockAction
	// lifts records each lift and liftReasons its audit reason; liftErr
	// fails it, and liftHeld names addresses whose lift answers not yet
	// gone.
	lifts       [][]firewall.BlockAction
	liftReasons []string
	liftErr     error
	liftHeld    map[string]bool
	// temp and limit are the temporary occupancy an admission snapshot
	// reports, every timed element unclaimed, and imported the legacy
	// automatic blocks among them. admitted counts the admission-owned
	// rows in temp; snapshots records its calls that name
	// members or forecast addresses and shadows the forecast addresses each
	// call named, while setReads counts the reads of the set alone.
	// liveTemp and livePerm are the addresses the sets hold as a timed and
	// an untimed element.
	temp, limit, imported int
	// imports is the import list every snapshot reports.
	imports   []firewall.BlockImport
	snapshots [][]firewall.BlockMember
	shadows   [][]string
	setReads  int
	admitted  int
	// unproven makes every snapshot report an engine that cannot prove
	// admission outcomes.
	unproven           bool
	liveTemp, livePerm map[string]bool
}

// fakeExisting names a proven block unless a test names it otherwise.
var fakeExisting = firewall.ExistingBlock{ID: "eff_00112233445566778899aabbccddeeff", ExpiresAt: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}

func newFakeBlocks() *fakeBlocks {
	return &fakeBlocks{refuse: map[string]firewall.BlockRefusal{}, existing: map[string]firewall.ExistingBlock{}, results: map[string]firewall.BlockResult{}, present: map[string]bool{}, removed: map[string]bool{}}
}

func (f *fakeBlocks) refusal(m firewall.BlockMember) firewall.BlockRefusal {
	key := fakeKey(m.IP, m.Net)
	end, ok := f.held[key]
	switch {
	case !ok:
		return f.refuse[key]
	case m.CoveredBy(end):
		return firewall.BlockRefusedExisting
	}
	return firewall.BlockRefusedPending
}

func (f *fakeBlocks) CheckBlockBatchEffects(members []firewall.BlockMember) ([]firewall.BlockCheck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, append([]firewall.BlockMember(nil), members...))
	if f.checkErr != nil {
		return nil, f.checkErr
	}
	out := make([]firewall.BlockCheck, len(members))
	for i, m := range members {
		out[i].Refusal = f.refusal(m)
		if r, ok := f.refuseAt[i]; ok {
			out[i].Refusal = r
		}
		if out[i].Refusal == firewall.BlockRefusedExisting {
			out[i].Existing = fakeExisting
			if named, ok := f.existing[fakeKey(m.IP, m.Net)]; ok {
				out[i].Existing = named
			}
		}
	}
	if f.shortChecks {
		return out[:len(out)-1], nil
	}
	return out, nil
}

// BlockAdmissionSnapshot answers each member as a check would, without
// the capacity refusals a check makes as it gives members slots.
func (f *fakeBlocks) BlockAdmissionSnapshot(members []firewall.BlockMember, shadow []string) (firewall.BlockAdmission, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(members) == 0 && len(shadow) == 0 {
		f.setReads++
	} else {
		f.snapshots = append(f.snapshots, append([]firewall.BlockMember(nil), members...))
		f.shadows = append(f.shadows, append([]string(nil), shadow...))
	}
	if f.checkErr != nil {
		return firewall.BlockAdmission{}, f.checkErr
	}
	out := firewall.BlockAdmission{Answers: make([]firewall.BlockAnswer, len(members)), Temporary: f.temp, Unclaimed: f.temp - f.imported - f.admitted, Imported: f.imported, Admission: f.admitted, Limit: f.limit, Imports: f.imports, Unproven: f.unproven}
	for _, ip := range shadow {
		if f.liveTemp[ip] || f.livePerm[ip] {
			if out.ShadowHeld == nil {
				out.ShadowHeld = map[string]bool{}
			}
			out.ShadowHeld[ip] = true
		}
	}
	for i, m := range members {
		out.Answers[i] = firewall.BlockAnswer{Action: m.Action, IP: m.IP, Net: m.Net}
		switch refusal := f.refusal(m); refusal {
		case firewall.BlockRefusedFull, firewall.BlockRefusedDuplicate:
		case firewall.BlockRefusedExisting:
			out.Answers[i].Refusal, out.Answers[i].Existing = refusal, fakeExisting
			if named, ok := f.existing[fakeKey(m.IP, m.Net)]; ok {
				out.Answers[i].Existing = named
			}
		default:
			out.Answers[i].Refusal = refusal
		}
	}
	if f.shortChecks && len(out.Answers) > 0 {
		out.Answers = out.Answers[:len(out.Answers)-1]
	}
	return out, nil
}

func (f *fakeBlocks) ApplyBlockBatch(members []firewall.BlockMember) ([]firewall.BlockResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applies = append(f.applies, append([]firewall.BlockMember(nil), members...))
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	out := make([]firewall.BlockResult, len(members))
	if f.reject > 0 {
		f.reject--
		for i := range out {
			out[i] = firewall.BlockResult{Effect: firewall.BlockFailed, Err: errors.Join(firewall.ErrBlockBatchRejected, errors.New("invalid argument"))}
		}
		return out, nil
	}
	for i, m := range members {
		r, ok := f.results[fakeKey(m.IP, m.Net)]
		if !ok {
			r = firewall.BlockResult{Effect: firewall.BlockApplied}
		}
		out[i] = r
		if r.Effect == firewall.BlockFailed && r.Refusal == firewall.BlockRefusedExisting {
			f.refuse[fakeKey(m.IP, m.Net)] = firewall.BlockRefusedExisting
		}
	}
	if f.afterApply != nil {
		f.afterApply(f)
	}
	if f.shortResults {
		return out[:len(out)-1], nil
	}
	return out, nil
}

func (f *fakeBlocks) RetireBlockActions(actions []firewall.BlockAction) ([]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retires = append(f.retires, append([]firewall.BlockAction(nil), actions...))
	if f.retireStep != nil {
		f.retireStep(actions)
	}
	if f.retireErr != nil {
		return nil, f.retireErr
	}
	out := make([]bool, len(actions))
	for i, a := range actions {
		out[i] = !f.present[fakeKey(a.IP, a.Net)]
	}
	if f.retireShort {
		return out[:len(out)-1], nil
	}
	return out, nil
}

func (f *fakeBlocks) LiftBlockActions(actions []firewall.BlockAction, reason string) ([]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lifts = append(f.lifts, append([]firewall.BlockAction(nil), actions...))
	f.liftReasons = append(f.liftReasons, reason)
	if f.liftErr != nil {
		return nil, f.liftErr
	}
	out := make([]bool, len(actions))
	for i, a := range actions {
		out[i] = !f.liftHeld[fakeKey(a.IP, a.Net)]
	}
	return out, nil
}

func (f *fakeBlocks) HeldBlockActions(actions []firewall.BlockAction) ([]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.helds = append(f.helds, append([]firewall.BlockAction(nil), actions...))
	if f.heldErr != nil {
		return nil, f.heldErr
	}
	out := make([]bool, len(actions))
	for i, a := range actions {
		out[i] = !f.removed[fakeKey(a.IP, a.Net)]
	}
	if f.heldShort && len(out) > 0 {
		return out[:len(out)-1], nil
	}
	return out, nil
}

// fakeKey names a member or an action by its address, or by its prefix
// for a range.
func fakeKey(ip string, prefix netip.Prefix) string {
	if prefix.IsValid() {
		return prefix.String()
	}
	return ip
}

func (f *fakeBlocks) heldCalls() [][]firewall.BlockAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.helds
}

func (f *fakeBlocks) retireCalls() [][]firewall.BlockAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.retires
}

func (f *fakeBlocks) LeaseNow() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lease()
}

func (f *fakeBlocks) MarkBlockActionsUnverified(actions []string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marks++
	f.marked = append(f.marked, append([]string(nil), actions...))
	return 0, f.markErr
}

func (f *fakeBlocks) ProbeBlockState() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stateProbes++
	return f.checkErr
}

func (f *fakeBlocks) probes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.marks
}

func (f *fakeBlocks) set(fn func(*fakeBlocks)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeBlocks) calls() (checks, applies [][]firewall.BlockMember) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checks, f.applies
}

func executeOptions(f *ownerFixture, blocks *fakeBlocks) Options {
	opts := previewOptions(f)
	opts.Blocks = func() BlockEngine { return blocks }
	if blocks.lease == nil {
		blocks.lease = f.host.now
	}
	return opts
}

func candidate(t *testing.T, o *Owner, id admission.CandidateID) admission.Candidate {
	t.Helper()
	var c admission.Candidate
	if err := o.do(func() (err error) { c, err = o.ledger.Candidate(id); return err }); err != nil {
		t.Fatal(err)
	}
	return c
}

func attemptOf(t *testing.T, o *Owner, c admission.Candidate) admission.AttemptRecord {
	t.Helper()
	id, err := c.ID()
	if err != nil {
		t.Fatal(err)
	}
	next, err := admission.NewAttempt(id, c.Attempts)
	if err != nil {
		t.Fatal(err)
	}
	var a admission.AttemptRecord
	if err := o.do(func() (err error) { a, err = o.ledger.Attempt(next.ID); return err }); err != nil {
		t.Fatal(err)
	}
	return a
}

// With an engine, the turn runs its block picks as one batch: checked
// before anything is reserved, reserved and charged, recorded as running,
// applied and finished by effect. Each member names its attempt, its
// address, the check that asked for it and the expiry the configured
// response gives it.
func TestOwnerRunsBlockPicksAsOneBatch(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	first, now := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	second, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	checks, applies := blocks.calls()
	if len(checks) != 1 || len(applies) != 1 || len(applies[0]) != 2 {
		t.Fatalf("engine calls: %d checks, %d applies %v", len(checks), len(applies), applies)
	}
	for _, id := range []admission.CandidateID{first, second} {
		c := candidate(t, o, id)
		if c.State != admission.StateVerified || c.Disposition != admission.DispositionApplied || c.Attempts != 1 {
			t.Fatalf("candidate after the batch = %+v", c)
		}
		a := attemptOf(t, o, c)
		var member *firewall.BlockMember
		for i := range applies[0] {
			if applies[0][i].Action == string(a.Attempt.ID) {
				member = &applies[0][i]
			}
		}
		addr, _ := c.Key.Target.Addr()
		if member == nil || member.IP != addr.String() || member.Reason != "CSM auto-block: ssh_brute" || !member.ExpiresAt.Equal(now.Add(24*time.Hour)) {
			t.Fatalf("member for %s = %+v", addr, member)
		}
	}
	s := ledgerStatus(t, o)
	if outcomes(s, admission.DispositionApplied) != 2 || outcomes(s, admission.DispositionObserve) != 0 || s.Ceiling.General.Used != 2 {
		t.Fatalf("applied %d, observed %d, general charges %d", outcomes(s, admission.DispositionApplied), outcomes(s, admission.DispositionObserve), s.Ceiling.General.Used)
	}
}

// A member the engine refuses before reservation takes no charge: a full
// set defers it, an existing or invalid effect, an address that can never
// be blocked or a lifetime that has run out ends it. A refusal the owner
// does not know leaves it queued for a later turn.
func TestOwnerMapsEngineRefusals(t *testing.T) {
	for refusal, want := range map[firewall.BlockRefusal]struct {
		state  admission.State
		reason admission.Reason
	}{
		firewall.BlockRefusedFull:        {admission.StateQueued, admission.ReasonSetFull},
		firewall.BlockRefusedExisting:    {admission.StateRefused, admission.ReasonExistingEffect},
		firewall.BlockRefusedPending:     {admission.StateQueued, admission.ReasonPendingRecovery},
		firewall.BlockRefusedInvalid:     {admission.StateRefused, admission.ReasonInvalid},
		firewall.BlockRefusedExpired:     {admission.StateDropped, admission.ReasonStale},
		firewall.BlockRefusedUnsupported: {admission.StateWithheld, admission.ReasonUnsupportedContainment},
		firewall.BlockRefusedProtected:   {admission.StateRefused, admission.ReasonProtected},
		firewall.BlockRefusedAllowed:     {admission.StateRefused, admission.ReasonProtected},
		firewall.BlockRefusedDuplicate:   {admission.StateQueued, 0},
	} {
		t.Run(string(refusal), func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.refuse["192.0.2.10"] = refusal
			o := f.start(executeOptions(f, blocks))
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			if err := o.do(o.turn); err != nil {
				t.Fatal(err)
			}
			c := candidate(t, o, id)
			if c.State != want.state || c.Reason != want.reason || c.Attempts != 0 {
				t.Fatalf("candidate = state %s reason %s attempts %d, want %s %s 0", c.State, c.Reason, c.Attempts, want.state, want.reason)
			}
			wantLink := admission.EffectLink{}
			if refusal == firewall.BlockRefusedExisting {
				wantLink = admission.EffectLink{Effect: fakeExisting.ID, ExpiresAt: fakeExisting.ExpiresAt}
			}
			if c.Link != wantLink {
				t.Fatalf("candidate link = %+v, want %+v", c.Link, wantLink)
			}
			if _, applies := blocks.calls(); len(applies) != 0 {
				t.Fatalf("a refused member was applied: %v", applies)
			}
			if s := ledgerStatus(t, o); s.Ceiling.General.Used != 0 {
				t.Fatalf("a refused member was charged: %d", s.Ceiling.General.Used)
			}
		})
	}
}

// The firewall guard refuses a range member that covers an address it
// protects or allows. Blocking the range would cut that address off with
// the attack, so the pick ends withheld as collateral before anything is
// reserved, charged or applied.
func TestOwnerEngineGuardRefusalIsCollateral(t *testing.T) {
	for _, tc := range []struct {
		refusal  firewall.BlockRefusal
		standing bool
		want     admission.Reason
	}{
		{firewall.BlockRefusedProtected, false, admission.ReasonCollateral},
		{firewall.BlockRefusedAllowed, false, admission.ReasonCollateral},
		{firewall.BlockRefusedProtected, true, admission.ReasonCustomerStanding},
	} {
		t.Run(string(tc.refusal)+"/"+tc.want.String(), func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.refuseAt = map[int]firewall.BlockRefusal{0: tc.refusal}
			opts := executeOptions(f, blocks)
			prefix, err := admission.CanonicalPrefix("198.51.100.0/24", admission.Caps{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.standing {
				opts.Standing = func(target admission.Target) (string, bool) { return "alice", target == prefix }
			}
			o := f.start(opts)
			id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, prefix)
			if err = o.do(func() error {
				c, readErr := o.ledger.Candidate(id)
				if readErr != nil {
					return readErr
				}
				return o.execute([]execPick{{pick: admission.Pick{ID: id, Lane: admission.LaneGeneral}, c: c}})
			}); err != nil {
				t.Fatal(err)
			}
			c := candidate(t, o, id)
			if c.State != admission.StateWithheld || c.Reason != tc.want || c.Attempts != 0 {
				t.Fatalf("range = state %s reason %s attempts %d, want withheld for %s without an attempt", c.State, c.Reason, c.Attempts, tc.want)
			}
			if checks, applies := blocks.calls(); len(checks) != 1 || len(applies) != 0 {
				t.Fatalf("checks %d, applies %v; want one check and nothing applied", len(checks), applies)
			}
			if s := ledgerStatus(t, o); s.Ceiling.General.Used != 0 || s.Ceiling.Reserved.Used != 0 {
				t.Fatalf("a refused range was charged: general %d, reserved %d", s.Ceiling.General.Used, s.Ceiling.Reserved.Used)
			}
		})
	}
}

// The owner installs its collateral lookup in the ledger: a turn ends a
// range covering what must not be blocked as collateral, counts it refused
// in the comparison and hands the daemon no customer alert.
func TestOwnerRangeWithheldAsCollateral(t *testing.T) {
	for name, dryRun := range map[string]bool{"live": false, "dry run": true} {
		t.Run(name, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			opts := executeOptions(f, blocks)
			if dryRun {
				opts.Policy = func() ExecutionPolicy { return dryPolicy(1) }
			}
			prefix, err := admission.CanonicalPrefix("198.51.100.0/24", admission.Caps{})
			if err != nil {
				t.Fatal(err)
			}
			opts.Collateral = func(p netip.Prefix) (string, bool) { return "trusted_proxy_range", p == prefix.Prefix() }
			opts.Withheld = func(w []Withhold) { t.Errorf("a collateral range delivered %+v", w) }
			o := f.start(opts)
			id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, prefix)
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCollateral || c.Attempts != 0 {
				t.Fatalf("range = state %s reason %s attempts %d, want withheld as collateral", c.State, c.Reason, c.Attempts)
			}
			key := compareKey{entry: admission.EntryMailSubnet, check: registeredCheck("ssh_brute"), kind: admission.KindBlockSubnet,
				decision: decisionRefused, reason: admission.ReasonCollateral}
			o.compare.mu.Lock()
			count := o.compare.counts[key]
			o.compare.mu.Unlock()
			if count != 1 {
				t.Errorf("comparison counted %d collateral ranges, want one", count)
			}
			if _, applies := blocks.calls(); len(applies) != 0 {
				t.Fatalf("a collateral range applied %+v", applies)
			}
		})
	}
}

// Each member ends by its own effect: applied is applied, a proven failure
// keeps its charge and retries after the backoff, and an uncertain one ends
// unknown and holds its address. The uncertain member carries no apply
// error (a readback that disagrees), so no hold makes the retry a probe.
func TestOwnerFinishesEachMemberByItsEffect(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.results["192.0.2.11"] = firewall.BlockResult{Effect: firewall.BlockFailed, Refusal: firewall.BlockRefusedFull}
	blocks.results["192.0.2.12"] = firewall.BlockResult{Effect: firewall.BlockUnknown}
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	applied, now := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	failed, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	unknown, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, applied); c.State != admission.StateVerified {
		t.Fatalf("applied member = %+v", c)
	}
	// Only a proven existing block is checked again after its finish.
	if checks, _ := blocks.calls(); len(checks) != 1 {
		t.Fatalf("an ordinary failure rechecked the engine: %d checks", len(checks))
	}
	if c := candidate(t, o, failed); c.State != admission.StateQueued || c.Attempts != 1 || !c.NotBefore.After(now) || attemptOf(t, o, c).Disposition != admission.DispositionFailed {
		t.Fatalf("failed member = %+v", c)
	}
	if c := candidate(t, o, unknown); c.State != admission.StateUnknown {
		t.Fatalf("unknown member = %+v", c)
	}
	s := ledgerStatus(t, o)
	if s.Unresolved.Unknown != 1 || s.Ceiling.General.Used != 3 {
		t.Fatalf("unresolved %+v, general charges %d", s.Unresolved, s.Ceiling.General.Used)
	}
	// A failure the kernel did not reject retries in an ordinary batch.
	mono.advance(admission.RetryBackoff(1))
	f.host.advance(admission.RetryBackoff(1))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.13")
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if _, applies := blocks.calls(); len(applies) != 2 || len(applies[1]) != 2 {
		t.Fatalf("batches = %v", applies)
	}
}

// A batch the ledger refuses to run dispatches nothing: its reserved
// attempts fail, keeping their charges, and the engine is not asked.
func TestOwnerFailsReservedMembersTheLedgerWillNotRun(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	setOwnerHook(t, o, &executeLedger, func(*store.AdmissionLedger, []admission.ActionID) ([]admission.Intent, bool, error) {
		return nil, false, &admission.Error{Reason: admission.ReasonPendingRecovery, Detail: "held"}
	})
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	c := candidate(t, o, id)
	if c.State != admission.StateQueued || c.Attempts != 1 || attemptOf(t, o, c).Disposition != admission.DispositionFailed {
		t.Fatalf("candidate = %+v", c)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("the engine ran a batch the ledger refused: %v", applies)
	}
	if s := ledgerStatus(t, o); s.Ceiling.General.Used != 1 {
		t.Fatalf("general charges %d, want the reservation's", s.Ceiling.General.Used)
	}
}

// An engine that refuses the whole batch wrote and sent nothing: every
// reserved member fails, and automatic execution holds on the cause (P8)
// while the turn itself goes on.
func TestOwnerFailsTheBatchTheEngineRefuses(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.applyErr = errors.New("blocked sets unavailable")
	o := f.start(executeOptions(f, blocks))
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	if err := o.do(o.turn); err != nil {
		t.Fatalf("turn = %v", err)
	}
	if held := executionHeld(t, o); !strings.Contains(held, "blocked sets unavailable") {
		t.Fatalf("execution held = %q", held)
	}
	if c := candidate(t, o, id); c.State != admission.StateQueued || c.Attempts != 1 || attemptOf(t, o, c).Disposition != admission.DispositionFailed {
		t.Fatalf("candidate = %+v", c)
	}
}

// Without a running firewall engine, block picks wait, deferred as an
// unavailable engine; they are neither run nor previewed.
func TestOwnerDefersBlocksWithoutAnEngine(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	opts := previewOptions(f)
	opts.Blocks = func() BlockEngine { return nil }
	o := f.start(opts)
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, id); c.State != admission.StateQueued || c.Reason != admission.ReasonEngineUnavailable || c.Attempts != 0 {
		t.Fatalf("candidate = %+v", c)
	}
	if n := outcomes(ledgerStatus(t, o), admission.DispositionObserve); n != 0 {
		t.Fatalf("observed %d", n)
	}
}

// Only block_ip picks run; a pick of another kind beside them is still
// previewed, and on the live ledger its preview makes no attempt.
func TestOwnerPreviewsOtherKindsBesideABatch(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	block, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	challenge, _ := queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11", admission.KindChallenge)
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, block); c.State != admission.StateVerified {
		t.Fatalf("block = %+v", c)
	}
	if c := candidate(t, o, challenge); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("challenge = %+v", c)
	}
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 {
		t.Fatalf("applies = %v", applies)
	}
}

// A batch the kernel rejected whole fails every member, charged. Each then
// retries alone, one per turn, so a member the kernel keeps rejecting
// cannot fail healthy ones again; other work waits, untouched, until the
// rejected members are done, and then batches again (P9).
func TestOwnerRetriesRejectedMembersAlone(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.reject = 1
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	var rejected []admission.CandidateID
	for _, addr := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
		rejected = append(rejected, id)
	}
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	for _, id := range rejected {
		if c := candidate(t, o, id); c.State != admission.StateQueued || c.Attempts != 1 {
			t.Fatalf("rejected member = %+v", c)
		}
	}
	mono.advance(admission.RetryBackoff(1))
	f.host.advance(admission.RetryBackoff(1))
	waiting, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.13")
	for turn := 1; turn <= 3; turn++ {
		mono.advance(batchEvery)
		if err := o.do(o.turn); err != nil {
			t.Fatal(err)
		}
		_, applies := blocks.calls()
		if len(applies) != 1+turn || len(applies[turn]) != 1 {
			t.Fatalf("turn %d batches = %v", turn, applies)
		}
		if c := candidate(t, o, waiting); c.State != admission.StateQueued || c.Attempts != 0 || c.Reason != 0 {
			t.Fatalf("turn %d: waiting work = %+v", turn, c)
		}
	}
	for _, id := range rejected {
		if c := candidate(t, o, id); c.State != admission.StateVerified || c.Attempts != 2 {
			t.Fatalf("retried member = %+v", c)
		}
	}
	if n := isolatedCount(t, o); n != 0 {
		t.Fatalf("%d still isolated after their outcomes", n)
	}
	later, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.14")
	mono.advance(batchEvery)
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if _, applies := blocks.calls(); len(applies) != 5 || len(applies[4]) != 2 {
		t.Fatalf("batches after the retries = %v", applies)
	}
	for _, id := range []admission.CandidateID{waiting, later} {
		if c := candidate(t, o, id); c.State != admission.StateVerified {
			t.Fatalf("batched again = %+v", c)
		}
	}
}

// Isolation ends at the candidate's expiry, whether or not it ran again.
func TestOwnerForgetsIsolationAtExpiry(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.reject = 1
	o := f.start(executeOptions(f, blocks))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if isolatedCount(t, o) != 1 {
		t.Fatal("a rejected member was not isolated")
	}
	f.host.advance(25 * time.Hour)
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
	if n := isolatedCount(t, o); n != 0 {
		t.Fatalf("%d isolated after the expiry", n)
	}
}

func isolatedCount(t *testing.T, o *Owner) (n int) {
	t.Helper()
	if err := o.do(func() error { n = len(o.isolated); return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOwnerDoesNotDispatchExecutionReadback(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	previous := executeLedger
	setOwnerHook(t, o, &executeLedger, func(l *store.AdmissionLedger, ids []admission.ActionID) ([]admission.Intent, bool, error) {
		batch, _, err := previous(l, ids)
		return batch, false, err
	})
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	if err := o.do(o.turn); !errors.Is(err, admission.ErrTransitionConflict) {
		t.Fatalf("execution readback: %v", err)
	}
	_, applies := blocks.calls()
	if c := candidate(t, o, id); len(applies) != 0 || c.State != admission.StateUnknown || c.Attempts != 1 || attemptOf(t, o, c).Disposition != admission.DispositionUnknown {
		t.Fatalf("idempotent readback dispatched: %+v applies=%d", c, len(applies))
	}
}

func TestOwnerRunsEarlierGrantsAfterReservationError(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	previous := reserveLedger
	calls := 0
	failure := errors.New("reservation store unavailable")
	setOwnerHook(t, o, &reserveLedger, func(l *store.AdmissionLedger, id admission.CandidateID, lane admission.Lane, expires time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		calls++
		if calls == 2 {
			return admission.Candidate{}, admission.AttemptRecord{}, false, failure
		}
		return previous(l, id, lane, expires)
	})
	ids := []admission.CandidateID{}
	for _, addr := range []string{"192.0.2.10", "192.0.2.11"} {
		id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
		ids = append(ids, id)
	}
	if err := o.do(o.turn); !errors.Is(err, failure) {
		t.Fatalf("partial reservation: %v", err)
	}
	_, applies := blocks.calls()
	verified, queued := 0, 0
	for _, id := range ids {
		c := candidate(t, o, id)
		switch c.State {
		case admission.StateVerified:
			if c.Attempts != 1 || attemptOf(t, o, c).Disposition != admission.DispositionApplied {
				t.Fatalf("granted member: %+v", c)
			}
			verified++
		case admission.StateQueued:
			if c.Attempts != 0 {
				t.Fatalf("unreserved member: %+v", c)
			}
			queued++
		default:
			t.Fatalf("member after partial grant: %+v", c)
		}
	}
	if calls != 2 || len(applies) != 1 || len(applies[0]) != 1 || verified != 1 || queued != 1 {
		t.Fatalf("partial batch: reserve=%d applies=%v verified=%d queued=%d", calls, applies, verified, queued)
	}
}

func TestOwnerFinishesLaterMembersAfterOneFinishFails(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	previous := finishLedger
	calls := 0
	failure := errors.New("outcome store unavailable")
	setOwnerHook(t, o, &finishLedger, func(l *store.AdmissionLedger, id admission.ActionID, d admission.Disposition, lead time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
		calls++
		if calls == 1 {
			return admission.Candidate{}, admission.AttemptRecord{}, failure
		}
		return previous(l, id, d, lead)
	})
	ids := []admission.CandidateID{}
	for _, addr := range []string{"192.0.2.10", "192.0.2.11"} {
		id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
		ids = append(ids, id)
	}
	if err := o.do(o.turn); !errors.Is(err, failure) {
		t.Fatalf("finish failure: %v", err)
	}
	running, verified := 0, 0
	for _, id := range ids {
		c := candidate(t, o, id)
		if c.Attempts != 1 {
			t.Fatalf("attempt count: %+v", c)
		}
		switch c.State {
		case admission.StateExecuting:
			running++
		case admission.StateVerified:
			verified++
		default:
			t.Fatalf("finish outcome: %+v", c)
		}
	}
	if calls != 2 || running != 1 || verified != 1 {
		t.Fatalf("finishes=%d running=%d verified=%d", calls, running, verified)
	}
}

func TestOwnerIsolationFollowsQueueLifetime(t *testing.T) {
	for _, ending := range []string{"attempt_limit", "refusal", "age_out"} {
		t.Run(ending, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.reject = int(admission.MaxAttempts)
			opts := executeOptions(f, blocks)
			opts.Expiry = func(admission.Candidate) time.Duration { return 24 * time.Hour }
			o := f.start(opts)
			mono := heldMono(t, o)
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			if err := o.do(o.turn); err != nil {
				t.Fatal(err)
			}
			if isolatedCount(t, o) != 1 {
				t.Fatal("retry was not isolated")
			}
			want := admission.StateFailed
			switch ending {
			case "attempt_limit":
				for range admission.MaxAttempts - 1 {
					mono.advance(2 * time.Second)
					f.host.advance(2 * time.Second)
					if err := o.do(o.turn); err != nil {
						t.Fatal(err)
					}
				}
			case "refusal":
				if err := o.do(func() error { blocks.refuse["192.0.2.10"] = firewall.BlockRefusedProtected; return nil }); err != nil {
					t.Fatal(err)
				}
				mono.advance(time.Second)
				f.host.advance(time.Second)
				if err := o.do(o.turn); err != nil {
					t.Fatal(err)
				}
				want = admission.StateRefused
			case "age_out":
				if c := candidate(t, o, id); !c.ExpiresAt.After(c.AgeOut) {
					t.Fatalf("bad age-out fixture: %+v", c)
				}
				mono.advance(admission.QueueAgeLimit + time.Second)
				f.host.advance(admission.QueueAgeLimit + time.Second)
				if err := o.do(o.turn); err != nil {
					t.Fatal(err)
				}
				want = admission.StateDropped
			}
			if c := candidate(t, o, id); c.State != want || isolatedCount(t, o) != 0 {
				t.Fatalf("terminal candidate retained isolation: %+v", c)
			}
		})
	}
}

// An existing block the engine proves only when the batch applies ends the
// attempt failed, with its charge, and the pick refused as an existing
// effect: nothing retries against the block that holds the address. On the
// last attempt the pick has failed already and simply stays failed.
func TestOwnerEndsAnExistingEffectFoundAtApply(t *testing.T) {
	for _, wantedAttempts := range []int{1, admission.MaxAttempts - 1, admission.MaxAttempts} {
		last := wantedAttempts == admission.MaxAttempts
		p := withTestRegistry(t)
		f := newOwnerFixture(t)
		blocks := newFakeBlocks()
		o := f.start(executeOptions(f, blocks))
		mono := heldMono(t, o)
		id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
		retry := func() {
			mono.advance(admission.RetryBackoff(admission.MaxAttempts))
			f.host.advance(admission.RetryBackoff(admission.MaxAttempts))
		}
		attempts := 1
		if wantedAttempts > 1 {
			blocks.results["192.0.2.10"] = firewall.BlockResult{Effect: firewall.BlockFailed}
			for ; attempts < wantedAttempts; attempts++ {
				if err := o.do(o.turn); err != nil {
					t.Fatal(err)
				}
				retry()
			}
		}
		// The apply result's name is stale; the link comes from the fresh proof.
		proven := firewall.ExistingBlock{ID: "act_0123456789abcdef0123456789abcdef", ExpiresAt: time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)}
		blocks.existing["192.0.2.10"] = proven
		blocks.results["192.0.2.10"] = firewall.BlockResult{Effect: firewall.BlockFailed, Refusal: firewall.BlockRefusedExisting, Existing: fakeExisting}
		if err := o.do(o.turn); err != nil {
			t.Fatalf("last attempt %t: %v", last, err)
		}
		c := candidate(t, o, id)
		want, reason := admission.StateRefused, admission.ReasonExistingEffect
		link := admission.EffectLink{Effect: proven.ID, ExpiresAt: proven.ExpiresAt}
		if last {
			want, reason, link = admission.StateFailed, 0, admission.EffectLink{}
		}
		if c.State != want || c.Reason != reason || c.Attempts != uint32(attempts) || attemptOf(t, o, c).Disposition != admission.DispositionFailed || c.Link != link {
			t.Fatalf("last attempt %t: candidate %s %s %+v after %d attempts, want %s %s %+v", last, c.State, c.Reason, c.Link, c.Attempts, want, reason, link)
		}
		if s := ledgerStatus(t, o); s.Ceiling.General.Used != uint32(attempts) || executionHeld(t, o) != "" {
			t.Fatalf("last attempt %t: charges %d, held %q", last, s.Ceiling.General.Used, executionHeld(t, o))
		}
		retry()
		if err := o.do(o.turn); err != nil {
			t.Fatal(err)
		}
		if _, applies := blocks.calls(); len(applies) != attempts {
			t.Fatalf("last attempt %t: the pick retried against the block that holds it: %d batches", last, len(applies))
		}
		o.Stop()
		reopened := f.start(executeOptions(f, blocks))
		if got := candidate(t, reopened, id); got.State != want || got.Reason != reason || got.Attempts != uint32(attempts) || got.Link != link {
			t.Fatalf("persisted ending failed reopening: %+v", got)
		}
	}
}
