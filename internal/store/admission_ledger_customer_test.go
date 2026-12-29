package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// A block withheld for customer standing records the customer standing
// feature, so a build that does not know the reason refuses the ledger
// instead of misreading it. The schema stays as it was. This build reopens
// the ledger, and a feature bit it does not know is still refused.
func TestAdmissionLedgerCustomerStandingSetsFeature(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.queued()
	schema := f.schema()
	before, _ := f.metaFeatures()
	c, err := f.l.Terminate(id, admission.ReasonCustomerStanding)
	if err != nil || c.State != admission.StateWithheld || c.Disposition != admission.DispositionWithheld || c.Reason != admission.ReasonCustomerStanding {
		t.Fatalf("Terminate = %+v, %v", c, err)
	}
	if bits, found := f.metaFeatures(); !found || bits != before|featureCustomerStanding {
		t.Fatalf("features = %#x (recorded %v), want %#x", bits, found, before|featureCustomerStanding)
	}
	if got := f.schema(); got != schema {
		t.Fatalf("schema = %d, want %d unchanged", got, schema)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen with the customer standing feature: %v", err)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, before|featureCustomerStanding|unknownLedgerFeature))
	if _, err = OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, ErrAdmissionSchema) {
		t.Fatalf("opening with an unknown feature = %v, want %v", err, ErrAdmissionSchema)
	}
}

// Customer standing withholds a block on purpose, so Critical work ended
// for it raises no notice and no Critical summary. It counts one ending
// and spends no attempt or ceiling charge.
func TestAdmissionLedgerCustomerStandingRaisesNoNotice(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.criticalQueued()
	tier := f.entryTier(id)
	if tier.Severity != admission.SeverityCritical {
		t.Fatalf("tier = %+v, want Critical", tier)
	}
	notices, records := f.notices(), f.storageState().NoticeRecords
	ceiling, attempts := f.ceilingState(), f.attemptRows()
	if _, err := f.l.Terminate(id, admission.ReasonCustomerStanding); err != nil {
		t.Fatal(err)
	}
	if got := f.notices(); !reflect.DeepEqual(got, notices) || f.storageState().NoticeRecords != records {
		t.Fatalf("notices changed: %+v -> %+v", notices, got)
	}
	if n := f.countOf(admission.EventEnded, admission.ReasonCustomerStanding, tier); n != 1 {
		t.Fatalf("ended count = %d, want 1", n)
	}
	if !reflect.DeepEqual(f.ceilingState(), ceiling) || f.attemptRows() != attempts {
		t.Fatal("a customer standing ending spent an attempt or a ceiling charge")
	}
}

func TestAdmissionLedgerCustomerStandingCheckpointSetsFeature(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
		t.Fatal(err)
	}
	schema := f.schema()
	in := f.ingress()
	in.Refuse(&admission.Error{Reason: admission.ReasonCustomerStanding}, admission.SeverityCritical)
	cp := in.Checkpoint()
	before := f.snapshot()
	f.failNext("group")
	if _, _, err := f.l.EnqueueGroup(nil, &cp); err == nil || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("failed checkpoint changed the ledger")
	}
	if _, _, err := f.l.EnqueueGroup(nil, &cp); err != nil {
		t.Fatal(err)
	}
	if bits, found := f.metaFeatures(); !found || bits != featureLive|1<<5 {
		t.Fatalf("checkpoint features = %#x, want the live and customer standing bits", bits)
	}
	if got := f.schema(); got != schema {
		t.Fatalf("checkpoint schema = %d, want %d", got, schema)
	}
	key := admission.CountKey{Event: admission.EventRefused, Reason: admission.ReasonCustomerStanding}
	if got := f.count(key); got != 1 {
		t.Fatalf("checkpoint lifetime count = %d, want 1", got)
	}
	for _, span := range admission.Spans() {
		if got := f.outcomesAt(span, f.wall).Count(admission.QueueOutcome(key.Event, key.Reason, admission.Tier{})); got != 1 {
			t.Fatalf("%v count = %d, want 1", span, got)
		}
	}
	committed := f.snapshot()
	if _, _, err := f.l.EnqueueGroup(nil, &cp); err != nil || !reflect.DeepEqual(committed, f.snapshot()) {
		t.Fatalf("replayed checkpoint changed the ledger: %v", err)
	}
}

// standingAt answers account for exactly the listed targets.
func standingAt(account string, at ...admission.Target) admission.StandingLookup {
	return func(target admission.Target) (string, bool) {
		if slices.Contains(at, target) {
			return account, true
		}
		return "", false
	}
}

// intelQueued queues a block of target whose only root is outside intel.
func (f *ledgerFixture) intelQueued(target string) admission.CandidateID {
	f.t.Helper()
	f.nextGeneration()
	root := f.published(evidenceSpec{producer: f.rep, check: "reputation", target: target, cursor: fmt.Sprintf("intel=%d", f.generation)})
	_, id := f.enqueue(f.request(target, root))
	return id
}

// wantWithheld fails unless err withholds for the standing of account.
func wantWithheld(t *testing.T, what string, err error, account string) {
	t.Helper()
	var w *admission.WithheldForCustomer
	if reason, _ := admission.ReasonOf(err); reason != admission.ReasonCustomerStanding || !errors.As(err, &w) || w.Account != account {
		t.Fatalf("%s: err = %v, want withheld for customer standing", what, err)
	}
}

// wantUnnamed fails if any ledger record names account.
func (f *ledgerFixture) wantUnnamed(account string) {
	f.t.Helper()
	for k, v := range f.snapshot() {
		if strings.Contains(k, account) || strings.Contains(v, account) {
			f.t.Fatalf("ledger record %q names the customer", k)
		}
	}
}

// A block resting on outside intel alone is withheld at reservation when
// its target holds customer standing: nothing is reserved, charged or
// written. It ends withheld through Terminate, as every reservation
// refusal does, and no record names the customer.
func TestAdmissionLedgerStandingWithholdsReservation(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.30")
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
	ceiling, attempts, before := f.ceilingState(), f.attemptRows(), f.snapshot()
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "Reserve", err, "carol")
	if granted || !reflect.DeepEqual(f.ceilingState(), ceiling) || f.attemptRows() != attempts || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("a withheld reservation changed the ledger")
	}
	c, err := f.l.Terminate(id, admission.ReasonCustomerStanding)
	if err != nil || c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding || c.Attempts != 0 {
		t.Fatalf("Terminate = %+v, %v", c, err)
	}
	if !reflect.DeepEqual(f.ceilingState(), ceiling) || f.attemptRows() != attempts {
		t.Fatal("the withheld ending spent an attempt or a ceiling charge")
	}
	f.wantUnnamed("carol")
}

// A dry-run ending is withheld the same way and changes nothing.
func TestAdmissionLedgerStandingWithholdsDryRunEnding(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.30")
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
	before := f.snapshot()
	_, changed, err := f.l.EndDryRun(id)
	wantWithheld(t, "EndDryRun", err, "carol")
	if changed || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("a withheld dry-run ending changed the ledger")
	}
}

// An observe preview before the live start is withheld the same way: it
// reserves nothing and names no victim.
func TestAdmissionLedgerStandingWithholdsObserve(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.30")
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
	if f.l.LiveStarted() {
		t.Fatal("fixture: the ledger started live")
	}
	before := f.snapshot()
	_, _, granted, victim, err := f.l.ObserveVictim(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "ObserveVictim", err, "carol")
	if granted || victim != (admission.EvictionVictim{}) || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("a withheld preview changed the ledger")
	}
}

// Local evidence merged into queued intel work lifts the withhold: the
// rule reads the candidate's roots as they are at the reservation.
func TestAdmissionLedgerStandingSeesMergedLocalRoot(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.30")
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
	_, _, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "intel alone", err, "carol")
	local := f.published(evidenceSpec{target: "192.0.2.30", cursor: "local"})
	merged, created, err := f.l.Enqueue(f.request("192.0.2.30", local))
	if err != nil || created || len(merged.Roots) != 2 {
		t.Fatalf("coalesce = %+v, created %v, %v", merged, created, err)
	}
	c, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted || c.State != admission.StateReserved {
		t.Fatalf("Reserve with a local root = %+v, granted %v, %v", c, granted, err)
	}
}

// A full root set drops later roots, local evidence included, so a block
// whose root set is full goes through despite standing. One root short of
// full, intel work is still withheld.
func TestAdmissionLedgerStandingSparesFullRootSet(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.30")
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
	coalesce := func(spec evidenceSpec) (admission.EvidenceID, admission.Candidate) {
		t.Helper()
		root := f.published(spec)
		c, created, err := f.l.Enqueue(f.request("192.0.2.30", root))
		if err != nil || created {
			t.Fatalf("coalesce = %+v, created %v, %v", c, created, err)
		}
		return root, c
	}
	for i := 1; i < admission.MaxRoots-1; i++ {
		coalesce(evidenceSpec{producer: f.rep, check: "reputation", target: "192.0.2.30", cursor: fmt.Sprintf("intel-fill=%d", i)})
	}
	if n := len(f.candidateOf(id).Roots); n != admission.MaxRoots-1 {
		t.Fatalf("fixture: %d roots, want %d", n, admission.MaxRoots-1)
	}
	_, _, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "one root short of full", err, "carol")
	coalesce(evidenceSpec{producer: f.rep, check: "reputation", target: "192.0.2.30", cursor: "intel-full"})
	local, merged := coalesce(evidenceSpec{target: "192.0.2.30", cursor: "local"})
	if len(merged.Roots) != admission.MaxRoots || slices.Contains(merged.Roots, local) {
		t.Fatalf("fixture: the local root merged into a full set: %d roots", len(merged.Roots))
	}
	c, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted || c.State != admission.StateReserved {
		t.Fatalf("Reserve with a full root set = %+v, granted %v, %v", c, granted, err)
	}
}

// Standing is decided before the recovery hold: work on a target an
// unresolved attempt holds ends withheld instead of waiting for recovery.
func TestAdmissionLedgerStandingBeforeRecoveryHold(t *testing.T) {
	f := newLedgerFixture(t)
	_, u := f.admitted(time.Hour)
	if _, _, _, err := f.l.Execute(u.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.l.Finish(u.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	id := f.intelQueued("192.0.2.10")
	_, _, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantLedgerReason(t, "without standing", err, admission.ReasonPendingRecovery)
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.10")))
	_, _, _, err = f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "Reserve", err, "carol")
	_, _, err = f.l.EndDryRun(id)
	wantWithheld(t, "EndDryRun", err, "carol")
}

// A retry with standing is withheld until its absolute expiry passes;
// after that it ends stale, as a retry without standing does, since its
// block could never run.
func TestAdmissionLedgerStandingLeavesExpiredRetryStale(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.10")
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
		t.Fatal(err)
	}
	retry := f.candidateOf(id)
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.10")))
	f.tickAt(retry.NotBefore)
	_, _, _, err = f.l.Reserve(id, admission.LaneGeneral, time.Time{})
	wantWithheld(t, "retry before its expiry", err, "carol")
	_, _, _, err = f.l.ReserveLong(id, admission.LaneGeneral, time.Time{})
	wantWithheld(t, "long reservation before expiry", err, "carol")

	// Another generation can leave a recovery hold during the retry wait.
	_, other := f.admitted(time.Hour)
	if _, _, _, err = f.l.Execute(other.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(other.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	f.tickAt(retry.ExpiresAt)
	if !f.wall.Before(retry.AgeOut) {
		t.Fatal("fixture: the retry aged out before its expiry")
	}
	before := f.snapshot()
	for name, reserve := range map[string]func(admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error){
		"Reserve": f.l.Reserve, "ReserveLong": f.l.ReserveLong, "Observe": f.l.Observe,
	} {
		_, _, granted, reserveErr := reserve(id, admission.LaneGeneral, time.Time{})
		if reason, _ := admission.ReasonOf(reserveErr); granted || reason != admission.ReasonStale {
			t.Errorf("%s of an expired retry: granted %v, %v; want stale", name, granted, reserveErr)
		}
	}
	_, _, err = f.l.EndDryRun(id)
	wantLedgerReason(t, "EndDryRun of an expired retry", err, admission.ReasonStale)
	if !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("refusing an expired retry changed the ledger")
	}
}

// newIntelRangeFixture is a ledger fixture whose range entry wraps the
// intel check, so a prefix can rest on outside intel alone.
func newIntelRangeFixture(t *testing.T) *ledgerFixture {
	t.Helper()
	reg, err := admission.NewRegistry(ledgerLookup)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := reg.Register(admission.ProducerSpec{ID: "reputation_scan", Entry: admission.EntryScan, Observation: admission.ObservationScanPass, Checks: []string{"reputation"},
		Claims: []admission.ClaimKind{admission.ClaimAccount}, Attribution: admission.Attributions(admission.AttributionDerived)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reg.Register(admission.ProducerSpec{ID: "asn_crawl", Entry: admission.EntryASNCrawl, Observation: admission.ObservationScanPass, Checks: []string{"reputation"}}); err != nil {
		t.Fatal(err)
	}
	reg.Seal()
	return newLedgerFixtureWith(t, reg, rep)
}

// A prefix asks the lookup about the whole prefix once, and standing
// inside it withholds a range resting on intel alone.
func TestAdmissionLedgerStandingWithholdsPrefix(t *testing.T) {
	f := newIntelRangeFixture(t)
	prefix, err := admission.CanonicalPrefix("198.51.100.0/24", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	root := f.published(evidenceSpec{producer: f.rep, check: "reputation", target: "198.51.100.7", cursor: "range"})
	req := f.request("198.51.100.7", root)
	req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryASNCrawl
	_, id := f.enqueue(req)
	var asked []admission.Target
	f.l.SetStanding(func(target admission.Target) (string, bool) {
		asked = append(asked, target)
		return standingAt("carol", prefix)(target)
	})
	before := f.snapshot()
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "Reserve", err, "carol")
	if granted || len(asked) != 1 || asked[0] != prefix || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatalf("granted %v, lookup asked %d times, first %v", granted, len(asked), asked)
	}
}

// A range is withheld whenever any address inside it has standing, even
// when its roots are local attack evidence, as every range entry's are.
func TestAdmissionLedgerStandingWithholdsLocalPrefix(t *testing.T) {
	f := newLedgerFixture(t)
	prefix, err := admission.CanonicalPrefix("198.51.100.0/24", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	e := f.mint(evidenceSpec{target: "198.51.100.7", cursor: "range"})
	if e.Basis() != admission.BasisLocal {
		t.Fatalf("fixture: root basis %v, want local", e.Basis())
	}
	if _, err = f.l.PublishEvidence(e); err != nil {
		t.Fatal(err)
	}
	req := f.request("198.51.100.7", e.ID())
	req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryMailSubnet
	_, id := f.enqueue(req)
	f.l.SetStanding(standingAt("carol", prefix))
	before := f.snapshot()
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantWithheld(t, "Reserve", err, "carol")
	if granted || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("a withheld range reservation changed the ledger")
	}
	_, _, err = f.l.EndDryRun(id)
	wantWithheld(t, "EndDryRun", err, "carol")
}

// A root the rule cannot read is damage, never read as missing local
// evidence: the reservation fails and nothing is withheld.
func TestAdmissionLedgerStandingRootReadError(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.intelQueued("192.0.2.30")
	root := f.candidateOf(id).Roots[0]
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionEvidenceBucket)).Delete([]byte(root))
	}); err != nil {
		t.Fatal(err)
	}
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if granted || !isCorrupt(err) {
		t.Fatalf("Reserve with an unreadable root: granted %v, %v; want a corrupt record", granted, err)
	}
	_, _, err = f.l.EndDryRun(id)
	if !isCorrupt(err) {
		t.Fatalf("EndDryRun with an unreadable root: %v; want a corrupt record", err)
	}
}

// Without a lookup the rule is off: intel work reserves and ends as a dry
// run as before, and clearing a lookup turns the rule off again.
func TestAdmissionLedgerNoStandingLookupChangesNothing(t *testing.T) {
	f := newLedgerFixture(t)
	reserved := f.intelQueued("192.0.2.30")
	if _, _, granted, err := f.l.Reserve(reserved, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("Reserve without a lookup: granted %v, %v", granted, err)
	}
	f.l.SetStanding(standingAt("carol", f.target("192.0.2.31")))
	f.l.SetStanding(nil)
	dry := f.intelQueued("192.0.2.31")
	if _, changed, err := f.l.EndDryRun(dry); err != nil || !changed {
		t.Fatalf("EndDryRun after clearing the lookup: changed %v, %v", changed, err)
	}
}

// Work a schedule would defer is withheld first when its target holds
// customer standing: held or over-ceiling intel work ends withheld in the
// schedule instead of waiting until it ages out, and so does a held range
// a preview selection passes over. Work with a local root still waits.
func TestDeferredWorkWithheldForStanding(t *testing.T) {
	wantEnded := func(t *testing.T, f *ledgerFixture, id admission.CandidateID) {
		t.Helper()
		if c := f.candidateOf(id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding || c.Attempts != 0 {
			t.Fatalf("candidate %s/%s, %d attempts; want withheld for standing", c.State, c.Reason, c.Attempts)
		}
		f.wantUnnamed("carol")
	}
	wantDeferred := func(t *testing.T, f *ledgerFixture, id admission.CandidateID, reason admission.Reason) {
		t.Helper()
		if c := f.candidateOf(id); c.State != admission.StateQueued || c.Reason != reason {
			t.Fatalf("candidate %s/%s, want queued as %s", c.State, c.Reason, reason)
		}
	}
	unknownOutcome := func(t *testing.T, f *ledgerFixture, a admission.AttemptRecord) {
		t.Helper()
		if _, _, _, err := f.l.Execute(a.Attempt.ID); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionUnknown); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("held", func(t *testing.T) {
		f := newLedgerFixture(t)
		_, u := f.admitted(time.Hour)
		unknownOutcome(t, f, u)
		id := f.intelQueued("192.0.2.10")
		if _, err := f.l.Schedule(allSlots, nil); err != nil {
			t.Fatal(err)
		}
		wantDeferred(t, f, id, admission.ReasonPendingRecovery)
		f.l.SetStanding(standingAt("carol", f.target("192.0.2.10")))
		if _, err := f.l.Schedule(allSlots, nil); err != nil {
			t.Fatal(err)
		}
		wantEnded(t, f, id)
	})
	t.Run("previously full set is unavailable", func(t *testing.T) {
		f := newLedgerFixture(t)
		id := f.intelQueued("192.0.2.30")
		if _, err := f.l.Defer(id, admission.ReasonSetFull); err != nil {
			t.Fatal(err)
		}
		f.leaveCeilingCredit(0, 0)
		f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
		var reports []error
		f.l.ObserveRefusals(func(_ admission.Candidate, err error, _ time.Time) { reports = append(reports, err) })
		f.failNext("schedule")
		if _, err := f.l.Schedule(allSlots, nil); err == nil || len(reports) != 0 {
			t.Fatalf("aborted schedule returned %v and reported %v", err, reports)
		}
		wantDeferred(t, f, id, admission.ReasonSetFull)
		if picks, err := f.l.Schedule(allSlots, nil); err != nil || len(picks) != 0 {
			t.Fatalf("picks %+v, %v; want none", picks, err)
		}
		wantEnded(t, f, id)
		if len(reports) != 1 {
			t.Fatalf("got %d refusal reports, want one", len(reports))
		}
		wantWithheld(t, "committed schedule", reports[0], "carol")
	})
	t.Run("over the ceiling", func(t *testing.T) {
		f := newLedgerFixture(t)
		intel := f.intelQueued("192.0.2.30")
		f.nextGeneration()
		_, local := f.enqueue(f.request("192.0.2.31", f.published(evidenceSpec{target: "192.0.2.31", cursor: "local"})))
		f.l.SetStanding(standingAt("carol", f.target("192.0.2.30"), f.target("192.0.2.31")))
		f.leaveCeilingCredit(0, 0)
		var reported []error
		var endings []admission.Candidate
		var endedAt []time.Time
		f.l.ObserveRefusals(func(c admission.Candidate, err error, at time.Time) {
			reported, endings, endedAt = append(reported, err), append(endings, c), append(endedAt, at)
		})
		if picks, err := f.l.Schedule(allSlots, nil); err != nil || len(picks) != 0 {
			t.Fatalf("picks %+v, %v; want none without credit", picks, err)
		}
		wantEnded(t, f, intel)
		wantDeferred(t, f, local, admission.ReasonCeiling)
		// The report names the account, as a withheld reservation does.
		if len(reported) != 1 {
			t.Fatalf("reported %v, want the one withheld ending", reported)
		}
		wantWithheld(t, "reported ending", reported[0], "carol")
		// The report carries the ending itself, so the owner can describe
		// it without reading the ledger back.
		if !reflect.DeepEqual(endings[0], f.candidateOf(intel)) || !endedAt[0].Equal(f.wall) {
			t.Fatalf("reported %+v at %v, want the stored ending at %v", endings[0], endedAt[0], f.wall)
		}
	})
	t.Run("held range in a preview", func(t *testing.T) {
		f := newLedgerFixture(t)
		prefix, first := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
		_, a, _, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		unknownOutcome(t, f, a)
		f.nextGeneration()
		req := f.request("198.51.100.8", f.published(evidenceSpec{target: "198.51.100.8", cursor: "range-again"}))
		req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryMailSubnet
		_, id := f.enqueue(req)
		if picks := f.preview(nil); len(picks) != 0 {
			t.Fatalf("picks %+v; want none while the range is held", picks)
		}
		wantDeferred(t, f, id, admission.ReasonPendingRecovery)
		f.l.SetStanding(standingAt("carol", prefix))
		f.preview(nil)
		wantEnded(t, f, id)
	})
}
