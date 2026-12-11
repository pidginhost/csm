package main

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
)

func TestWithheldStepRejectsNonPreviewFields(t *testing.T) {
	r := admissionRow("block_ip", "ip:203.0.113.9", actionlog.Refused)
	r.Error, r.Preview = stepRefusal, admission.FlipIncident7d
	for name, edit := range map[string]func(*actionlog.Record){
		"actor detail": func(r *actionlog.Record) { r.ActorDetail = "expires in 2h" },
		"account":      func(r *actionlog.Record) { r.Account = "test-user" },
		"incident":     func(r *actionlog.Record) { r.IncidentID = "incident" },
		"undo link":    func(r *actionlog.Record) { r.UndoOf = r.ActionID },
		"command":      func(r *actionlog.Record) { r.Command = []string{"test"} },
		"digests":      func(r *actionlog.Record) { r.Digests = []string{"digest"} },
		"before":       func(r *actionlog.Record) { r.Before = &actionlog.FileState{} },
		"after":        func(r *actionlog.Record) { r.After = &actionlog.FileState{} },
		"undo":         func(r *actionlog.Record) { r.Undo = "undo" },
		"recovery":     func(r *actionlog.Record) { r.RecoveryPath = "/test" },
		"action ID":    func(r *actionlog.Record) { r.ActionID = "other" },
		"finding ID":   func(r *actionlog.Record) { r.FindingID = "other" },
		"expiry":       func(r *actionlog.Record) { r.Reason = "general lane, expires never" },
	} {
		bad := r
		edit(&bad)
		if _, err := NewAnonymizer(testSalt()).Action(bad); err == nil {
			t.Errorf("accepted withheld step with %s", name)
		}
	}
	a := NewAnonymizer(testSalt())
	step, err := a.Action(r)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*anonAction){
		"duration":  func(o *anonAction) { o.DurationNS = int64(time.Hour) },
		"actor IP":  func(o *anonAction) { o.ActorIP = o.Target },
		"account":   func(o *anonAction) { o.Account = a.recordAccount("test-user") },
		"incident":  func(o *anonAction) { o.IncidentID = a.ID(idIncident, "incident") },
		"undo link": func(o *anonAction) { o.UndoOf = o.ActionID },
		"before":    func(o *anonAction) { o.BeforeExists = new(bool) },
		"after":     func(o *anonAction) { o.AfterExists = new(bool) },
	} {
		bad := step
		edit(&bad)
		if a.VerifyAction(bad) == nil || compareActionShape(bad) {
			t.Errorf("verified withheld step with %s", name)
		}
	}
}

func TestWithheldStepRedeliveryKeepsItsStamp(t *testing.T) {
	step := customerWithhold("fid-"+strings.Repeat("a", 32), time.Minute, admission.FlipIncident7d)
	steps, _, err := comparisonEvidence([]anonAction{step, step})
	key := compareStepKey{step.FindingID, step.Action, step.anonTarget}
	if err != nil || len(steps[key]) != 1 {
		t.Fatalf("identical redelivery produced %v, %v", steps, err)
	}
	for _, edit := range []func(*anonAction){
		func(o *anonAction) { o.Timestamp = o.Timestamp.Add(2 * time.Hour) },
		func(o *anonAction) { o.ActionVersion++ },
	} {
		conflict := step
		edit(&conflict)
		for _, rows := range [][]anonAction{{step, conflict}, {conflict, step}} {
			if _, _, err := comparisonEvidence(rows); err != errCompareConflict {
				t.Errorf("accepted conflicting withheld stamp: got %v", err)
			}
		}
	}
}

func TestObservedFlipCannotCarryAWithholdError(t *testing.T) {
	r := admissionRow("block_ip", "ip:203.0.113.9", "observe")
	r.Preview = admission.FlipIncident7d
	a := NewAnonymizer(testSalt())
	step, err := a.Action(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Error = stepRefusal
	if _, err := a.Action(r); err == nil {
		t.Error("accepted a customer standing error as an observation")
	}
	step.HasError = true
	if a.VerifyAction(step) == nil || compareActionShape(step) {
		t.Error("verified an errored observation as flip coverage")
	}
}

func TestCustomerRefusalRequiresTheLinkedCheck(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	block := legacyBlock("fid-"+strings.Repeat("b", 32), time.Minute, "central_intel")
	count := summary(time.Hour, "unknown", "refused", stepRefusal, 1)
	count.Entry, count.Epoch = "central", 2
	actions = append(actions, block, count)
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{"explained by a designed refusal: 0\n", "  unexplained: 1: FAIL\n", "verdict: FAIL", "flips: incident_7d short\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}
