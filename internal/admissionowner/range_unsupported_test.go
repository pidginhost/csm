package admissionowner

import (
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

// The firewall can lose support for a queued range's address family
// before a dry-run turn reads its snapshot.
func TestStampedRangeWithheldByUnsupportedFirewall(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks := newFakeBlocks()
	blocks.refuse[testRange] = firewall.BlockRefusedUnsupported
	opts := executeOptions(f, blocks)
	opts.Policy = func() ExecutionPolicy { return dryPolicy(1) }
	sink := &actionSink{}
	opts.WriteAudit = sink.write
	o := f.start(opts)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7",
		admission.KindBlockSubnet, testPrefix(t), admission.EntryMailSubnet, stampedRange)
	turn(t, o)
	ended := candidate(t, o, id)
	reason := admission.ReasonUnsupportedContainment
	if ended.State != admission.StateWithheld || ended.Reason != reason {
		t.Fatalf("range ended %s for %s", ended.State, ended.Reason)
	}
	turn(t, o)
	o.Stop()
	steps, counted, other := rangeRefusals(sink, reason)
	if len(other) != 0 || counted != 1 || len(steps) != 1 || !reflect.DeepEqual(steps[0], rangeStepAt(id, ended, f.host.now(), reason)) {
		t.Fatalf("unsupported range steps %+v, count %d, other %+v", steps, counted, other)
	}
}
