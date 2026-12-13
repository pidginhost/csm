package admissionowner

import (
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
)

var rangeWithholds = []admission.Reason{admission.ReasonCollateral, admission.ReasonCustomerStanding}

// stampedRange marks a queued range as a preview legacy applies.
func stampedRange(req *admission.CandidateRequest) { req.Preview = true }

// withholdRange makes the owner withhold the test range for reason, as
// collateral or for a customer's standing, while on reports true.
func withholdRange(t *testing.T, opts *Options, reason admission.Reason, on func() bool) {
	t.Helper()
	prefix := testPrefix(t).Prefix()
	switch reason {
	case admission.ReasonCollateral:
		opts.Collateral = func(p netip.Prefix) (string, bool) { return "trusted_proxy_range", on() && p == prefix }
	case admission.ReasonCustomerStanding:
		opts.Standing = func(admission.Target) (string, bool) { return "alice", on() }
	}
}

func always() bool { return true }

// rangeRefusals splits what sink holds into the unlabelled refused range
// steps for reason and the total of its unlabelled mail subnet refusal
// counts, and returns every other row.
func rangeRefusals(sink *actionSink, reason admission.Reason) (steps []actionlog.Record, counted uint64, other []actionlog.Record) {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, r := range sink.recs {
		switch {
		case r.Result != decisionRefused || r.Error != reason.String() || r.Action != admission.KindBlockSubnet.String() || r.Preview != "":
			other = append(other, r)
		case r.Count != 0 && r.ActorDetail == admission.EntryMailSubnet.String():
			counted += r.Count
		case r.Count != 0:
			other = append(other, r)
		default:
			r.Timestamp = r.Timestamp.UTC()
			steps = append(steps, r)
		}
	}
	return steps, counted, other
}

// rangeStepAt is the refused step of stamped range preview id, ended as
// ended at at and withheld for reason.
func rangeStepAt(id admission.CandidateID, ended admission.Candidate, at time.Time, reason admission.Reason) actionlog.Record {
	return actionlog.Record{
		Timestamp: at.UTC(), Op: "respond.block_ip", Action: admission.KindBlockSubnet.String(), Actor: actionlog.Daemon,
		FindingID: "0123456789abcdef", ActionID: string(admission.PreviewActionID(id)), ActionVersion: uint64(ended.Transitions),
		Target: "net:" + testRange, Reason: "general lane, expires " + at.Add(24*time.Hour).UTC().Format(time.RFC3339),
		Result: decisionRefused, Error: reason.String(),
	}
}

// A stamped range preview withheld as collateral or for customer standing
// writes one unlabelled refused step and one unlabelled count, whichever
// ending meets the withhold: a live preview, a preview before the live
// start, one after a restart without the engine, or a dry run's.
func TestOwnerRangePreviewWithheldWritesStep(t *testing.T) {
	for _, reason := range rangeWithholds {
		for _, mode := range []string{"live", "before live start", "restart without engine", "switch to dry run"} {
			t.Run(reason.String()+"/"+mode, func(t *testing.T) {
				p := withTestRegistry(t)
				f := newOwnerFixture(t)
				comparisonClock(t, f.host.now)
				sink := &actionSink{}
				policies := &policyReader{p: validPolicy(1)}
				opts := previewOptions(f)
				if mode != "before live start" {
					opts = executeOptions(f, newFakeBlocks())
					opts.Policy = policies.read
				}
				opts.WriteAudit = sink.write
				withholdRange(t, &opts, reason, always)
				opts.Withheld = func(w []Withhold) { t.Errorf("a range preview delivered %+v", w) }
				o := f.start(opts)
				turn(t, o)
				id, _ := queuedThrough(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), 0, stampedRange)
				switch mode {
				case "restart without engine":
					o.Stop()
					opts.Blocks, opts.Policy = nil, nil
					o = f.start(opts)
				case "switch to dry run":
					policies.publish(dryPolicy(2))
				}
				turn(t, o)
				ended := candidate(t, o, id)
				if ended.State != admission.StateWithheld || ended.Reason != reason || ended.Attempts != 0 {
					t.Fatalf("range = %+v, want withheld for %s without an attempt", ended, reason)
				}
				turn(t, o)
				o.Stop()
				steps, counted, other := rangeRefusals(sink, reason)
				if len(other) != 0 {
					t.Fatalf("unexpected action rows %+v", other)
				}
				if len(steps) != 1 || counted != 1 {
					t.Fatalf("got steps %+v and %d refusals counted, want one each", steps, counted)
				}
				if want := rangeStepAt(id, ended, f.host.now(), reason); !reflect.DeepEqual(steps[0], want) {
					t.Fatalf("step = %+v, want %+v", steps[0], want)
				}
			})
		}
	}
}

// A stamped range preview the schedule withholds, while an unsettled range
// attempt holds its prefix, writes the same one step and count from the
// ledger's ending, live or in a dry run.
func TestOwnerScheduleWithheldRangePreviewWritesStep(t *testing.T) {
	for _, reason := range rangeWithholds {
		for _, mode := range []string{"live", "switch to dry run"} {
			t.Run(reason.String()+"/"+mode, func(t *testing.T) {
				p := withTestRegistry(t)
				f := newOwnerFixture(t)
				comparisonClock(t, f.host.now)
				sink := &actionSink{}
				policies := &policyReader{p: validPolicy(1)}
				opts := executeOptions(f, newFakeBlocks())
				opts.Policy = policies.read
				opts.WriteAudit = sink.write
				var withholding atomic.Bool
				withholdRange(t, &opts, reason, withholding.Load)
				opts.Withheld = func(w []Withhold) { t.Errorf("a range preview delivered %+v", w) }
				o := f.start(opts)
				turn(t, o)
				// A running range attempt on the prefix holds it for recovery.
				holder, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
				if err := o.do(func() error {
					_, a, _, err := o.ledger.Reserve(holder, admission.LaneGeneral, o.now.Add(time.Hour))
					if err != nil {
						return err
					}
					_, _, _, err = o.ledger.Execute(a.Attempt.ID)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				withholding.Store(true)
				id, _ := queuedThrough(t, o, p, f.host, admission.SeverityHigh, "198.51.100.8", admission.KindBlockSubnet, testPrefix(t), 0, stampedRange,
					func(req *admission.CandidateRequest) { req.Generation = 2 })
				if mode == "switch to dry run" {
					policies.publish(dryPolicy(2))
				}
				turn(t, o)
				ended := candidate(t, o, id)
				if ended.State != admission.StateWithheld || ended.Reason != reason || ended.Attempts != 0 {
					t.Fatalf("range = %+v, want withheld for %s without an attempt", ended, reason)
				}
				turn(t, o)
				o.Stop()
				steps, counted, _ := rangeRefusals(sink, reason)
				if len(steps) != 1 || counted != 1 {
					t.Fatalf("got steps %+v and %d refusals counted, want one each", steps, counted)
				}
				if want := rangeStepAt(id, ended, f.host.now(), reason); !reflect.DeepEqual(steps[0], want) {
					t.Fatalf("step = %+v, want %+v", steps[0], want)
				}
			})
		}
	}
}

// A range admission would run itself is not a preview: withheld as
// collateral or for customer standing, live or in a dry run, it is counted
// but writes no step.
func TestOwnerUnstampedRangeWithholdWritesNoStep(t *testing.T) {
	for _, reason := range rangeWithholds {
		for _, mode := range []string{"live", "dry run"} {
			t.Run(reason.String()+"/"+mode, func(t *testing.T) {
				p := withTestRegistry(t)
				f := newOwnerFixture(t)
				comparisonClock(t, f.host.now)
				sink := &actionSink{}
				opts := executeOptions(f, newFakeBlocks())
				if mode == "dry run" {
					opts.Policy = func() ExecutionPolicy { return dryPolicy(1) }
				}
				opts.WriteAudit = sink.write
				withholdRange(t, &opts, reason, always)
				o := f.start(opts)
				id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
				turn(t, o)
				if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != reason {
					t.Fatalf("range = %+v, want withheld for %s", c, reason)
				}
				turn(t, o)
				o.Stop()
				if steps, counted, _ := rangeRefusals(sink, reason); len(steps) != 0 || counted != 1 {
					t.Fatalf("got steps %+v and %d refusals counted, want no step and one count", steps, counted)
				}
			})
		}
	}
}

// A live range the schedule withholds while an unsettled attempt holds its
// prefix raises the customer alert only for customer standing. As
// collateral it names no account, so it is counted and alerts no one.
func TestOwnerScheduleWithheldRangeAlertsOnlyForStanding(t *testing.T) {
	for _, reason := range rangeWithholds {
		t.Run(reason.String(), func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			sink := &actionSink{}
			opts := executeOptions(f, newFakeBlocks())
			opts.WriteAudit = sink.write
			var withholding atomic.Bool
			withholdRange(t, &opts, reason, withholding.Load)
			var alerts []Withhold
			opts.Withheld = func(w []Withhold) { alerts = append(alerts, w...) }
			o := f.start(opts)
			turn(t, o)
			holder, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			if err := o.do(func() error {
				_, a, _, err := o.ledger.Reserve(holder, admission.LaneGeneral, o.now.Add(time.Hour))
				if err != nil {
					return err
				}
				_, _, _, err = o.ledger.Execute(a.Attempt.ID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			withholding.Store(true)
			id, _ := queuedThrough(t, o, p, f.host, admission.SeverityHigh, "198.51.100.8", admission.KindBlockSubnet, testPrefix(t), 0,
				func(req *admission.CandidateRequest) { req.Generation = 2 })
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != reason || c.Attempts != 0 {
				t.Fatalf("range = %+v, want withheld for %s without an attempt", c, reason)
			}
			turn(t, o)
			o.Stop()
			if steps, counted, _ := rangeRefusals(sink, reason); len(steps) != 0 || counted != 1 {
				t.Fatalf("got steps %+v and %d refusals counted, want no step and one count", steps, counted)
			}
			want := 0
			if reason == admission.ReasonCustomerStanding {
				want = 1
			}
			if len(alerts) != want {
				t.Fatalf("alerts = %+v, want %d", alerts, want)
			}
			if want == 1 && (alerts[0].Account != "alice" || alerts[0].Target.Key() != "net:"+testRange) {
				t.Fatalf("alert = %+v, want alice on the range", alerts[0])
			}
		})
	}
}
