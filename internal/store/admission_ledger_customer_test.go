package store

import (
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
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
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, before|featureCustomerStanding|1<<6))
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
