package main

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

// admissionRow is one admission audit row as the ledger owner writes it.
func admissionRow(action, target string, result actionlog.Result) actionlog.Record {
	return actionlog.Record{
		V: 1, Timestamp: recordTS, Op: "respond.block_ip", Action: action, Actor: actionlog.Daemon,
		FindingID: "0123456789abcdef", ActionID: "act_0123456789abcdef0123456789abcdef", ActionVersion: 2,
		Target: target, Reason: "general lane, expires 2026-09-08T11:00:00Z", Result: result,
	}
}

// summaryRow is one hourly admission summary.
func summaryRow(result actionlog.Result, refusal string) actionlog.Record {
	return actionlog.Record{
		V: 1, Timestamp: recordTS, Op: "respond.block_ip", Action: "block_ip", Actor: actionlog.Daemon,
		ActorDetail: "challenge_timeout", Reason: "pam_bruteforce", Result: result, Error: refusal, Count: 3,
	}
}

// The admission vocabulary is the ledger's own, so a new kind, entry,
// lane or reason is reviewed here before it can leave the host.
func TestAdmissionVocabulariesMatchTheLedger(t *testing.T) {
	wantChecks := append(checkpolicy.AllCheckNames(), "unknown")
	slices.Sort(wantChecks)
	if got := sortedKeys(admissionChecks); !slices.Equal(got, wantChecks) {
		t.Fatalf("checks = %v, want %v", got, wantChecks)
	}
	var kinds, entries, reasons, lanes, predictions []string
	for k := admission.Kind(1); k.Valid(); k++ {
		kinds = append(kinds, k.String())
	}
	for p := admission.Prediction(1); p.Valid(); p++ {
		predictions = append(predictions, p.String())
	}
	for e := admission.Entry(1); e.Valid(); e++ {
		entries = append(entries, e.String())
	}
	for r := admission.Reason(1); r.Valid(); r++ {
		reasons = append(reasons, r.String())
	}
	for l := admission.Lane(1); l.Valid(); l++ {
		lanes = append(lanes, "admission_"+l.String())
	}
	for _, tc := range []struct {
		name string
		got  map[string]bool
		want []string
	}{
		{"kinds", admissionKinds, kinds}, {"entries", admissionEntries, entries}, {"reasons", admissionRefusals, reasons},
		{"attempt results", admissionAttemptResults, []string{"applied", "dry_run", "executing", "expired_unproven", "failed", "narrowed", "observe", "reserved", "unknown"}},
		{"decisions", admissionDecisions, []string{"coalesced", "dry_run", "observe", "queued", "refused"}},
		{"predictions", admissionPredictions, predictions},
	} {
		slices.Sort(tc.want)
		if got := sortedKeys(tc.got); !slices.Equal(got, tc.want) {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, lane := range lanes {
		if !reasonKinds[lane] {
			t.Errorf("lane reason kind %q is not accepted", lane)
		}
	}
}

// An admission audit row keeps its kind and step, and its typed target maps
// to the pseudonym the legacy row for the same address gets, so the two
// streams join.
func TestAdmissionAuditRowsAreTyped(t *testing.T) {
	a := NewAnonymizer(testSalt())
	for _, tc := range []struct {
		action, target, kind string
		bits, port           int
		proto, addr          string
	}{
		{"block_ip", "ip:203.0.113.9", "ip", 0, 0, "", "203.0.113.9"},
		{"challenge", "ip:2001:db8::9", "ip", 0, 0, "", "2001:db8::9"},
		{"promote", "ip:203.0.113.9", "ip", 0, 0, "", "203.0.113.9"},
		{"block_subnet", "net:203.0.113.0/24", "cidr", 24, 0, "", "203.0.113.0"},
		{"block_service", "svc:203.0.113.9/tcp/22", "endpoint", 0, 22, "tcp", "203.0.113.9"},
	} {
		out, err := a.Action(admissionRow(tc.action, tc.target, "reserved"))
		if err != nil {
			t.Fatalf("%s %s: %v", tc.action, tc.target, err)
		}
		if out.Action != tc.action || out.TargetKind != tc.kind || out.TargetPrefix != tc.bits || out.TargetPort != tc.port ||
			out.TargetProto != tc.proto || out.Target != a.mapAddr(parseAddr(t, tc.addr)) || out.ReasonKind != "admission_general" {
			t.Errorf("%s %s -> %+v", tc.action, tc.target, out)
		}
		if err = a.VerifyAction(out); err != nil {
			t.Errorf("%s %s: verifier refused %+v: %v", tc.action, tc.target, out, err)
		}
	}
	steps := map[string]bool{}
	for result := range admissionAttemptResults {
		out, err := a.Action(admissionRow("block_ip", "ip:203.0.113.9", actionlog.Result(result)))
		if err != nil || a.VerifyAction(out) != nil {
			t.Fatalf("step %q: %+v %v", result, out, err)
		}
		steps[out.Result] = true
	}
	if len(steps) != len(admissionAttemptResults) {
		t.Fatalf("steps collapsed: %v", steps)
	}
	for lane, kind := range map[string]string{"direct": "admission_direct", "corroborated": "admission_corroborated"} {
		r := admissionRow("block_ip", "ip:203.0.113.9", "observe")
		r.Reason = lane + " lane, expires 2026-09-08T11:00:00Z"
		if out, err := a.Action(r); err != nil || out.ReasonKind != kind {
			t.Errorf("%s lane -> %+v %v", lane, out, err)
		}
	}
}

func TestAdmissionAuditRowRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		rec  actionlog.Record
		want error
	}{
		"legacy action":         {admissionRow("block", "ip:203.0.113.9", "reserved"), errUnknownAction},
		"admission kind, raw":   {admissionRow("block_ip", "203.0.113.9", actionlog.Applied), errUnknownAction},
		"queue decision":        {admissionRow("block_ip", "ip:203.0.113.9", "queued"), errUnknownResult},
		"legacy result":         {admissionRow("block_ip", "ip:203.0.113.9", actionlog.Refused), errUnknownResult},
		"name as address":       {admissionRow("block_ip", "ip:alice", "reserved"), errTargetAddress},
		"whole family":          {admissionRow("block_subnet", "net:0.0.0.0/0", "reserved"), errTargetAddress},
		"unmasked network":      {admissionRow("block_subnet", "net:203.0.113.9/24", "reserved"), errTargetAddress},
		"service without proto": {admissionRow("block_service", "svc:203.0.113.9/22", "reserved"), errTargetAddress},
		"kind and target":       {admissionRow("block_ip", "net:203.0.113.0/24", "reserved"), errTargetAddress},
		"mapped address":        {admissionRow("block_ip", "ip:::ffff:203.0.113.9", "reserved"), errTargetAddress},
		"upper-case address":    {admissionRow("block_ip", "ip:2001:DB8::9", "reserved"), errTargetAddress},
		"no action id":          {withoutAdmissionLink("action_id"), errAdmissionStep},
		"no version":            {withoutAdmissionLink("version"), errAdmissionStep},
		"no finding id":         {withoutAdmissionLink("finding_id"), errAdmissionStep},
		"no lane":               {withReason(admissionRow("block_ip", "ip:203.0.113.9", "reserved"), "CSM auto-block: brute force"), errAdmissionStep},
	} {
		if _, err := NewAnonymizer(testSalt()).Action(tc.rec); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	legacy := fullRecord()
	for _, result := range []actionlog.Result{"reserved", "executing", "observe", "narrowed", "expired_unproven", "queued", "coalesced"} {
		legacy.Result = result
		if _, err := NewAnonymizer(testSalt()).Action(legacy); !errors.Is(err, errUnknownResult) {
			t.Errorf("legacy row with %q: %v", result, err)
		}
	}
}

// A summary keeps its count, check, entry and refusal reason as typed
// fields and names no target; nothing free-form is copied.
func TestAdmissionSummaryRows(t *testing.T) {
	a := NewAnonymizer(testSalt())
	out, err := a.Action(summaryRow(actionlog.Refused, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := marshalMap(t, out)
	want := map[string]any{
		"v": 1.0, "format_version": 1.0, "ts": "2026-09-08T10:00:00Z", "op": "respond.block_ip", "action": "block_ip",
		"actor": "daemon", "target_kind": "empty", "reason_kind": "check", "check": "pam_bruteforce", "entry": "challenge_timeout",
		"result": "refused", "refusal": "policy", "has_error": true, "count": 3.0,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("summary row:\n got %v\nwant %v", got, want)
	}
	if err = a.VerifyAction(out); err != nil {
		t.Fatal(err)
	}
	for decision := range admissionDecisions {
		if decision == "refused" {
			continue
		}
		r := summaryRow(actionlog.Result(decision), "")
		if decision == "dry_run" {
			r.Prediction = "set_full"
		}
		out, err := a.Action(r)
		if err != nil || out.Count != 3 || out.Refusal != "" || a.VerifyAction(out) != nil {
			t.Errorf("%s summary -> %+v %v", decision, out, err)
		}
	}
	if d := a.Dropped(); d["action.reason"] != 0 || d["action.error"] != 0 || d["action.actor_detail"] != 0 {
		t.Errorf("typed summary fields counted as dropped: %v", d)
	}
}

// An attribution refusal summary keeps its cause, from the ledger's fixed
// vocabulary, as a typed field beside the refusal; no other row has one.
func TestAdmissionAttributionSummaryRows(t *testing.T) {
	a := NewAnonymizer(testSalt())
	for c := admission.Cause(1); c.Valid(); c++ {
		r := summaryRow(actionlog.Refused, "attribution")
		r.Cause = c.String()
		out, err := a.Action(r)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		got, _ := marshalMap(t, out)
		if got["cause"] != c.String() || got["refusal"] != "attribution" || got["has_error"] != true {
			t.Errorf("%s summary -> %v", c, got)
		}
		if err = a.VerifyAction(out); err != nil {
			t.Errorf("%s: verifier refused %+v: %v", c, out, err)
		}
	}
	// A row written before causes existed still converts.
	if out, err := a.Action(summaryRow(actionlog.Refused, "attribution")); err != nil || out.Cause != "" || a.VerifyAction(out) != nil {
		t.Fatalf("attribution row without a cause: %+v %v", out, err)
	}
	for name, mutate := range map[string]func(*actionlog.Record){
		"unknown cause":     func(r *actionlog.Record) { r.Cause = "spoofed" },
		"free cause":        func(r *actionlog.Record) { r.Cause = "target 203.0.113.9" },
		"cause on policy":   func(r *actionlog.Record) { r.Error = "policy" },
		"cause on queued":   func(r *actionlog.Record) { r.Result, r.Error = "queued", "" },
		"cause on dry runs": func(r *actionlog.Record) { r.Result, r.Error, r.Prediction = "dry_run", "", "capacity_admit" },
	} {
		r := summaryRow(actionlog.Refused, "attribution")
		r.Cause = "kind_not_allowed"
		mutate(&r)
		if _, err := NewAnonymizer(testSalt()).Action(r); err == nil {
			t.Errorf("%s: accepted %+v", name, r)
		}
	}
	step := fullRecord()
	step.Cause = "kind_not_allowed"
	if _, err := NewAnonymizer(testSalt()).Action(step); err == nil {
		t.Error("a cause on a row that is no summary was accepted")
	}
	out, err := a.Action(summaryRow(actionlog.Refused, "attribution"))
	if err != nil {
		t.Fatal(err)
	}
	out.Cause = "spoofed"
	if a.VerifyAction(out) == nil {
		t.Error("the verifier accepted an unknown cause")
	}
}

// A summary of stamped previews keeps the flip it counts, from the
// owner's fixed list, as a typed field; beside it only a live preview's
// observe step names a flip.
func TestAdmissionPreviewSummaryRows(t *testing.T) {
	covered := map[string]bool{}
	a := NewAnonymizer(testSalt())
	for _, tc := range []struct{ entry, flip string }{
		{"incident", admission.FlipIncident7d}, {"incident_spray", admission.FlipIncident7d},
		{"incident", admission.FlipLong}, {"incident_spray", admission.FlipLong},
		{"scan", admission.FlipMailLoginSpray}, {"central", admission.FlipCentralDay},
	} {
		flip := tc.flip
		covered[flip] = true
		for _, decision := range []actionlog.Result{"queued", "coalesced", "observe", actionlog.Refused} {
			r := summaryRow(decision, "")
			if decision == actionlog.Refused {
				r.Error = "policy"
			}
			r.ActorDetail, r.Preview = tc.entry, flip
			out, err := a.Action(r)
			if err != nil {
				t.Fatalf("%s %s: %v", flip, decision, err)
			}
			got, _ := marshalMap(t, out)
			if got["preview"] != flip || got["result"] != string(decision) || got["count"] != 3.0 {
				t.Errorf("%s %s summary -> %v", flip, decision, got)
			}
			if err = a.VerifyAction(out); err != nil {
				t.Errorf("%s %s: verifier refused %+v: %v", flip, decision, out, err)
			}
		}
	}
	if got, want := sortedKeys(covered), slices.Sorted(slices.Values(admission.PreviewFlips())); !slices.Equal(got, want) {
		t.Fatalf("tested flips = %v, want %v", got, want)
	}
	for name, flip := range map[string]string{"unknown flip": "forever", "free flip": "long for 203.0.113.9"} {
		r := summaryRow("observe", "")
		r.Preview = flip
		if _, err := NewAnonymizer(testSalt()).Action(r); !errors.Is(err, errSummary) {
			t.Errorf("%s: %v", name, err)
		}
	}
	show := actionlog.Record{V: 1, Timestamp: recordTS, Op: "respond.block_ip", Action: "show",
		Actor: actionlog.CLI, ActorDetail: "csm action show", Target: "cand_11111111111111111111111111111111", Result: "read"}
	for name, r := range map[string]actionlog.Record{
		"action": fullRecord(), "admission step": admissionRow("block_ip", "ip:203.0.113.9", "applied"), "show": show,
	} {
		r.Preview = admission.FlipLong
		if _, err := NewAnonymizer(testSalt()).Action(r); err == nil {
			t.Errorf("a flip on a %s row was accepted: %+v", name, r)
		}
	}
	r := summaryRow("observe", "")
	r.ActorDetail, r.Preview = "incident", admission.FlipLong
	good, err := a.Action(r)
	if err != nil {
		t.Fatal(err)
	}
	bad := good
	bad.Preview = "forever"
	if a.VerifyAction(bad) == nil {
		t.Errorf("verifier accepted an unknown flip: %+v", bad)
	}
	for name, r := range map[string]actionlog.Record{"action": fullRecord(), "show": show} {
		out, err := a.Action(r)
		if err != nil {
			t.Fatal(err)
		}
		out.Preview = admission.FlipLong
		if a.VerifyAction(out) == nil {
			t.Errorf("verifier accepted a flip on a %s row: %+v", name, out)
		}
	}
}

func TestPreviewSummaryRequiresMatchingLiveBlock(t *testing.T) {
	a := NewAnonymizer(testSalt())
	for _, tc := range []struct{ entry, kind, result string }{
		{"incident", "block_subnet", "queued"},
		{"incident", "block_ip", "dry_run"},
		{"scan", "block_ip", "observe"},
	} {
		r := summaryRow(actionlog.Result(tc.result), "")
		r.Action, r.ActorDetail = tc.kind, tc.entry
		if tc.result == dryRunDecision {
			r.Prediction = "capacity_admit"
		}
		out, err := a.Action(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Preview, out.Preview = admission.FlipLong, admission.FlipLong
		if _, err := a.Action(r); !errors.Is(err, errSummary) {
			t.Errorf("%v: raw error = %v, want malformed summary", tc, err)
		}
		if a.VerifyAction(out) == nil || compareActionShape(out) {
			t.Errorf("%v: accepted recorded preview", tc)
		}
	}
}

// A dry-run summary keeps its prediction, from the forecast's fixed
// vocabulary, as a typed field beside the decision; it is not a refusal.
func TestAdmissionDryRunSummaryRows(t *testing.T) {
	a := NewAnonymizer(testSalt())
	for p := admission.Prediction(1); p.Valid(); p++ {
		r := summaryRow("dry_run", "")
		r.Prediction = p.String()
		out, err := a.Action(r)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		got, _ := marshalMap(t, out)
		if got["prediction"] != p.String() || got["result"] != "dry_run" || got["refusal"] != nil || got["has_error"] != false || got["count"] != 3.0 {
			t.Errorf("%s summary -> %v", p, got)
		}
		if err = a.VerifyAction(out); err != nil {
			t.Errorf("%s: verifier refused %+v: %v", p, out, err)
		}
	}
	for name, mutate := range map[string]func(*actionlog.Record){
		"no prediction":        func(r *actionlog.Record) { r.Prediction = "" },
		"unknown prediction":   func(r *actionlog.Record) { r.Prediction = "would_block" },
		"free prediction":      func(r *actionlog.Record) { r.Prediction = "set full for 203.0.113.9" },
		"refusal reason":       func(r *actionlog.Record) { r.Error = "set_full" },
		"prediction on queued": func(r *actionlog.Record) { r.Result = "queued" },
		"prediction refused": func(r *actionlog.Record) {
			r.Result, r.Error = actionlog.Refused, "policy"
		},
	} {
		r := summaryRow("dry_run", "")
		r.Prediction = "capacity_admit"
		mutate(&r)
		if _, err := NewAnonymizer(testSalt()).Action(r); err == nil {
			t.Errorf("%s: accepted %+v", name, r)
		}
	}
	for _, r := range []actionlog.Record{fullRecord(), admissionRow("block_ip", "ip:203.0.113.9", "dry_run")} {
		r.Prediction = "capacity_admit"
		if _, err := NewAnonymizer(testSalt()).Action(r); err == nil {
			t.Errorf("a row that is not a summary carried a prediction: %+v", r)
		}
	}
	r := summaryRow("dry_run", "")
	r.Prediction = "capacity_admit"
	good, err := a.Action(r)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*anonAction){
		"unknown prediction": func(o *anonAction) { o.Prediction = "would_block" },
		"no prediction":      func(o *anonAction) { o.Prediction = "" },
		"observe decision":   func(o *anonAction) { o.Result = "observe" },
		"refusal":            func(o *anonAction) { o.Refusal, o.HasError = "set_full", true },
	} {
		row := good
		mutate(&row)
		if a.VerifyAction(row) == nil {
			t.Errorf("%s: verifier accepted %+v", name, row)
		}
	}
	legacy, err := a.Action(fullRecord())
	if err != nil {
		t.Fatal(err)
	}
	legacy.Prediction = "capacity_admit"
	if a.VerifyAction(legacy) == nil {
		t.Errorf("verifier accepted a prediction on an action: %+v", legacy)
	}
}

func TestAdmissionSummaryRefusals(t *testing.T) {
	for name, mutate := range map[string]func(*actionlog.Record){
		"target":            func(r *actionlog.Record) { r.Target = "203.0.113.9" },
		"finding id":        func(r *actionlog.Record) { r.FindingID = "0123456789abcdef" },
		"action id":         func(r *actionlog.Record) { r.ActionID = "act_0123456789abcdef0123456789abcdef" },
		"incident id":       func(r *actionlog.Record) { r.IncidentID = "incident-raw-0001" },
		"account":           func(r *actionlog.Record) { r.Account = "alice" },
		"command":           func(r *actionlog.Record) { r.Command = []string{"nft"} },
		"undo":              func(r *actionlog.Record) { r.Undo = "csm firewall unblock 203.0.113.9" },
		"file state":        func(r *actionlog.Record) { r.Before = &actionlog.FileState{} },
		"operator":          func(r *actionlog.Record) { r.Actor = actionlog.CLI },
		"legacy action":     func(r *actionlog.Record) { r.Action = "block" },
		"legacy result":     func(r *actionlog.Record) { r.Result = actionlog.Applied },
		"unknown entry":     func(r *actionlog.Record) { r.ActorDetail = "alice" },
		"no entry":          func(r *actionlog.Record) { r.ActorDetail = "" },
		"unknown check":     func(r *actionlog.Record) { r.Reason = "unregistered_check" },
		"free check":        func(r *actionlog.Record) { r.Reason = "brute force from 203.0.113.9" },
		"no check":          func(r *actionlog.Record) { r.Reason = "" },
		"free refusal":      func(r *actionlog.Record) { r.Error = "refused for alice" },
		"no refusal reason": func(r *actionlog.Record) { r.Error = "" },
		"reason on queued":  func(r *actionlog.Record) { r.Result = "queued" },
		"other op":          func(r *actionlog.Record) { r.Op = "respond.kill_process" },
	} {
		r := summaryRow(actionlog.Refused, "policy")
		mutate(&r)
		if _, err := NewAnonymizer(testSalt()).Action(r); err == nil {
			t.Errorf("%s: accepted %+v", name, r)
		}
	}
}

// The verifier holds summaries to the same vocabularies, and a check that
// names a learned identity is a leak.
func TestVerifyAdmissionSummaries(t *testing.T) {
	a := NewAnonymizer(testSalt())
	a.learnAccount("pam_bruteforce")
	r := summaryRow(actionlog.Refused, "policy")
	r.Reason = "wp_login_bruteforce"
	good, err := a.Action(r)
	if err != nil || a.VerifyAction(good) != nil {
		t.Fatalf("valid summary refused: %v %+v", err, good)
	}
	for name, mutate := range map[string]func(*anonAction){
		"learned account as check": func(o *anonAction) { o.Check = "pam_bruteforce" },
		"free check":               func(o *anonAction) { o.Check = "Brute Force" },
		"unknown entry":            func(o *anonAction) { o.Entry = "alice" },
		"unknown refusal":          func(o *anonAction) { o.Refusal = "alice" },
		"no count":                 func(o *anonAction) { o.Count = 0 },
		"summary with target": func(o *anonAction) {
			o.anonTarget = a.mapTarget(parsedTarget{kind: "ip", addr: parseAddr(t, "203.0.113.9")})
		},
		"legacy reason kind": func(o *anonAction) { o.ReasonKind = "scan" },
		"attempt result":     func(o *anonAction) { o.Result = "reserved" },
	} {
		row := good
		mutate(&row)
		if a.VerifyAction(row) == nil {
			t.Errorf("%s: verifier accepted %+v", name, row)
		}
	}
	legacy, err := a.Action(fullRecord())
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*anonAction){
		"count on an action":   func(o *anonAction) { o.Count = 1 },
		"check on an action":   func(o *anonAction) { o.Check = "pam_bruteforce" },
		"entry on an action":   func(o *anonAction) { o.Entry = "scan" },
		"refusal on an action": func(o *anonAction) { o.Refusal = "policy" },
		"attempt step":         func(o *anonAction) { o.Result = "observe" },
		"summary reason kind":  func(o *anonAction) { o.ReasonKind = "check" },
	} {
		row := legacy
		mutate(&row)
		if a.VerifyAction(row) == nil {
			t.Errorf("%s: verifier accepted %+v", name, row)
		}
	}
}

// The verifier holds audit rows to the ledger's kinds and steps and an
// address target.
func TestVerifyAdmissionSteps(t *testing.T) {
	a := NewAnonymizer(testSalt())
	good, err := a.Action(admissionRow("block_ip", "ip:203.0.113.9", "reserved"))
	if err != nil || a.VerifyAction(good) != nil {
		t.Fatalf("%+v %v", good, err)
	}
	for name, mutate := range map[string]func(*anonAction){
		"queue decision":  func(o *anonAction) { o.Result = "queued" },
		"legacy action":   func(o *anonAction) { o.Action = "block" },
		"operator":        func(o *anonAction) { o.Actor = string(actionlog.CLI) },
		"no action id":    func(o *anonAction) { o.ActionID = "" },
		"no version":      func(o *anonAction) { o.ActionVersion = 0 },
		"no finding id":   func(o *anonAction) { o.FindingID = "" },
		"no target":       func(o *anonAction) { o.anonTarget = anonTarget{TargetKind: "empty"} },
		"mismatched kind": func(o *anonAction) { o.Action = "block_subnet" },
		"opaque target":   func(o *anonAction) { o.anonTarget = anonTarget{Target: a.ID(idTarget, "csm"), TargetKind: "opaque"} },
	} {
		row := good
		mutate(&row)
		if a.VerifyAction(row) == nil {
			t.Errorf("%s: verifier accepted %+v", name, row)
		}
	}
}

func withReason(r actionlog.Record, reason string) actionlog.Record {
	r.Reason = reason
	return r
}

func parseAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, ok := parseTargetAddr(s)
	if !ok {
		t.Fatalf("bad test address %q", s)
	}
	return addr
}

// withAdmissionResults adds the admission steps and decisions, which a
// manifest always counts, at zero.
func withAdmissionResults(m map[string]any) map[string]any {
	for _, set := range []map[string]bool{admissionAttemptResults, admissionDecisions} {
		for r := range set {
			if _, ok := m[r]; !ok {
				m[r] = 0.0
			}
		}
	}
	return m
}

func withoutAdmissionLink(which string) actionlog.Record {
	r := admissionRow("block_ip", "ip:192.0.2.10", "observe")
	switch which {
	case "action_id":
		r.ActionID = ""
	case "version":
		r.ActionVersion = 0
	case "finding_id":
		r.FindingID = ""
	}
	return r
}

func TestVerifyNonRefusedSummariesRejectRefusalText(t *testing.T) {
	a := NewAnonymizer(testSalt())
	for _, result := range []actionlog.Result{"queued", "coalesced", "observe"} {
		good, err := a.Action(summaryRow(result, ""))
		if err != nil {
			t.Fatal(err)
		}
		good.Refusal, good.HasError = "customer.example", true
		if a.VerifyAction(good) == nil || compareActionShape(good) {
			t.Errorf("%s summary accepted raw refusal text", result)
		}
	}
}

func TestAdmissionSummariesRequireAnHourBoundary(t *testing.T) {
	a := NewAnonymizer(testSalt())
	r := summaryRow("queued", "")
	good, err := a.Action(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Timestamp = r.Timestamp.Add(time.Second)
	if _, err := a.Action(r); err == nil {
		t.Error("accepted a summary outside its hour boundary")
	}
	good.Timestamp = r.Timestamp
	if a.VerifyAction(good) == nil || compareActionShape(good) {
		t.Error("verified a summary outside its hour boundary")
	}
}

// A summary keeps the daemon run that counted it, so compare can judge
// runs apart; no other row may carry one.
func TestAdmissionSummaryKeepsItsRun(t *testing.T) {
	a := NewAnonymizer(testSalt())
	r := summaryRow(actionlog.Result("queued"), "")
	r.Epoch = 7
	out, err := a.Action(r)
	if err != nil || out.Epoch != 7 || a.VerifyAction(out) != nil {
		t.Fatalf("summary run -> %+v %v", out, err)
	}
	step := admissionRow("block_ip", "ip:203.0.113.9", actionlog.Result("observe"))
	step.Epoch = 7
	if _, err = a.Action(step); err == nil {
		t.Fatal("an audit row carried a run")
	}
	legacy, err := a.Action(fullRecord())
	if err != nil {
		t.Fatal(err)
	}
	legacy.Epoch = 7
	if a.VerifyAction(legacy) == nil {
		t.Fatal("verifier accepted a run on an action")
	}
}

// A live preview's step is an observe step that names its flip, from the
// owner's fixed list. Only an observe step may carry one.
func TestAdmissionPreviewStepRows(t *testing.T) {
	a := NewAnonymizer(testSalt())
	for _, flip := range admission.PreviewFlips() {
		r := admissionRow("block_ip", "ip:203.0.113.9", "observe")
		r.Preview = flip
		out, err := a.Action(r)
		if err != nil {
			t.Fatalf("%s: %v", flip, err)
		}
		got, _ := marshalMap(t, out)
		if got["preview"] != flip || got["result"] != "observe" || got["reason_kind"] != "admission_general" || got["action_id"] == nil || got["count"] != nil {
			t.Errorf("%s step -> %v", flip, got)
		}
		if err = a.VerifyAction(out); err != nil {
			t.Errorf("%s: verifier refused %+v: %v", flip, out, err)
		}
		bad := out
		bad.Preview = "forever"
		if a.VerifyAction(bad) == nil {
			t.Errorf("verifier accepted an unknown flip on a step: %+v", bad)
		}
		bad = out
		bad.Result = "applied"
		if a.VerifyAction(bad) == nil {
			t.Errorf("verifier accepted a flip on an applied step: %+v", bad)
		}
	}
	for name, edit := range map[string]func(*actionlog.Record){
		"unknown flip":  func(r *actionlog.Record) { r.Preview = "forever" },
		"free flip":     func(r *actionlog.Record) { r.Preview = "long for 203.0.113.9" },
		"applied step":  func(r *actionlog.Record) { r.Preview, r.Result = admission.FlipLong, "applied" },
		"reserved step": func(r *actionlog.Record) { r.Preview, r.Result = admission.FlipLong, "reserved" },
	} {
		r := admissionRow("block_ip", "ip:203.0.113.9", "observe")
		edit(&r)
		if _, err := NewAnonymizer(testSalt()).Action(r); !errors.Is(err, errAdmissionStep) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A live owner that withholds a stamped preview for customer standing
// writes a refused step naming its flip. It keeps its refusal, a ledger
// reason name. No other refused step is accepted.
func TestAdmissionStepRefusedOnlyForCustomerStanding(t *testing.T) {
	standing := admission.ReasonCustomerStanding.String()
	withheld := func() actionlog.Record {
		r := admissionRow("block_ip", "ip:203.0.113.9", actionlog.Refused)
		r.Error, r.Preview = standing, admission.FlipIncident7d
		return r
	}
	a := NewAnonymizer(testSalt())
	out, err := a.Action(withheld())
	if err != nil {
		t.Fatal(err)
	}
	got, _ := marshalMap(t, out)
	if got["result"] != "refused" || got["refusal"] != standing || got["has_error"] != true || got["preview"] != admission.FlipIncident7d ||
		got["reason_kind"] != "admission_general" || got["action_id"] == nil || got["count"] != nil {
		t.Fatalf("withheld step -> %v", got)
	}
	if err = a.VerifyAction(out); err != nil || !compareActionShape(out) {
		t.Fatalf("verifier refused %+v: %v", out, err)
	}
	if n := a.Dropped()["action.error"]; n != 0 {
		t.Fatalf("dropped %d errors of a withheld step", n)
	}
	for r := admission.Reason(1); r.Valid(); r++ {
		if r == admission.ReasonCustomerStanding {
			continue
		}
		row := withheld()
		row.Error = r.String()
		if _, err := NewAnonymizer(testSalt()).Action(row); !errors.Is(err, errUnknownResult) {
			t.Errorf("refused %s step: got %v, want unknown result", r, err)
		}
	}
	for name, c := range map[string]struct {
		edit func(*actionlog.Record)
		want error
	}{
		"no error":      {func(r *actionlog.Record) { r.Error = "" }, errUnknownResult},
		"free error":    {func(r *actionlog.Record) { r.Error = standing + " for alice" }, errUnknownResult},
		"no flip":       {func(r *actionlog.Record) { r.Preview = "" }, errAdmissionStep},
		"unknown flip":  {func(r *actionlog.Record) { r.Preview = "forever" }, errAdmissionStep},
		"service block": {func(r *actionlog.Record) { r.Action, r.Target = "block_service", "svc:203.0.113.9/tcp/22" }, errAdmissionStep},
		"challenge":     {func(r *actionlog.Record) { r.Action = "challenge" }, errAdmissionStep},
	} {
		row := withheld()
		c.edit(&row)
		if _, err := NewAnonymizer(testSalt()).Action(row); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// A legacy row that was refused keeps dropping its error text, even
	// when that text is the reason name.
	legacy := fullRecord()
	legacy.Result, legacy.Error = actionlog.Refused, standing
	if o, err := a.Action(legacy); err != nil || o.Refusal != "" || !o.HasError || a.VerifyAction(o) != nil {
		t.Fatalf("refused legacy row -> %+v %v", o, err)
	}
	for name, mutate := range map[string]func(*anonAction){
		"other refusal":      func(o *anonAction) { o.Refusal = admission.ReasonPolicy.String() },
		"no refusal":         func(o *anonAction) { o.Refusal = "" },
		"no error flag":      func(o *anonAction) { o.HasError = false },
		"no flip":            func(o *anonAction) { o.Preview = "" },
		"observe refusal":    func(o *anonAction) { o.Result = "observe" },
		"applied refusal":    func(o *anonAction) { o.Result = "applied" },
		"summary count":      func(o *anonAction) { o.Count = 1 },
		"summary check":      func(o *anonAction) { o.Check = "pam_bruteforce" },
		"legacy reason kind": func(o *anonAction) { o.ReasonKind = "incident" },
	} {
		row := out
		mutate(&row)
		if a.VerifyAction(row) == nil || compareActionShape(row) {
			t.Errorf("%s: verifier accepted %+v", name, row)
		}
	}
}

func TestPreviewStepsRequireAnIPBlock(t *testing.T) {
	for kind, target := range map[string]string{
		"challenge": "ip:203.0.113.9", "promote": "ip:203.0.113.9",
		"block_service": "svc:203.0.113.9/tcp/22", "block_subnet": "net:203.0.113.0/24",
	} {
		a := NewAnonymizer(testSalt())
		raw := admissionRow(kind, target, "observe")
		row, err := a.Action(raw)
		if err != nil {
			t.Fatal(err)
		}
		raw.Preview, row.Preview = admission.FlipLong, admission.FlipLong
		if _, err := a.Action(raw); !errors.Is(err, errAdmissionStep) {
			t.Errorf("%s preview input: got %v, want malformed step", kind, err)
		}
		if a.VerifyAction(row) == nil {
			t.Errorf("verified a %s preview step", kind)
		}
	}
}

// A live owner that withholds a stamped range preview as collateral or for
// customer standing writes an unlabelled refused step on the prefix. It
// keeps its reason and maps to the pseudonym of the legacy row for the same
// network. A range step never names a flip, and an address step keeps its
// own rule: customer standing with a flip, nothing else.
func TestAdmissionRangeStepRefusedForCollateralOrStanding(t *testing.T) {
	withheld := func(reason admission.Reason) actionlog.Record {
		r := admissionRow("block_subnet", "net:203.0.113.0/24", actionlog.Refused)
		r.Error = reason.String()
		return r
	}
	for _, reason := range []admission.Reason{admission.ReasonCollateral, admission.ReasonCustomerStanding} {
		a := NewAnonymizer(testSalt())
		out, err := a.Action(withheld(reason))
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if out.Result != "refused" || out.Refusal != reason.String() || !out.HasError || out.Preview != "" || out.ReasonKind != "admission_general" ||
			out.TargetKind != "cidr" || out.TargetPrefix != 24 || out.Target != a.mapAddr(parseAddr(t, "203.0.113.0")) {
			t.Fatalf("%s step gave %+v", reason, out)
		}
		if err = a.VerifyAction(out); err != nil || !compareActionShape(out) {
			t.Fatalf("%s: verifier refused %+v: %v", reason, out, err)
		}
		if n := a.Dropped()["action.error"]; n != 0 {
			t.Fatalf("%s: dropped %d errors of a withheld range step", reason, n)
		}
		for name, mutate := range map[string]func(*anonAction){
			"other refusal": func(o *anonAction) { o.Refusal = admission.ReasonPolicy.String() },
			"flip":          func(o *anonAction) { o.Preview = admission.FlipLong },
			"address kind":  func(o *anonAction) { o.Action = admission.KindBlockIP.String() },
		} {
			row := out
			mutate(&row)
			if a.VerifyAction(row) == nil || compareActionShape(row) {
				t.Errorf("%s %s: verifier accepted %+v", reason, name, row)
			}
		}
	}
	for name, c := range map[string]struct {
		edit func(*actionlog.Record)
		want error
	}{
		"flip":               {func(r *actionlog.Record) { r.Preview = admission.FlipLong }, errAdmissionStep},
		"other reason":       {func(r *actionlog.Record) { r.Error = admission.ReasonPolicy.String() }, errUnknownResult},
		"no finding":         {func(r *actionlog.Record) { r.FindingID = "" }, errAdmissionStep},
		"address target":     {func(r *actionlog.Record) { r.Target = "ip:203.0.113.9" }, errTargetAddress},
		"address collateral": {func(r *actionlog.Record) { r.Action, r.Target = "block_ip", "ip:203.0.113.9" }, errUnknownResult},
	} {
		row := withheld(admission.ReasonCollateral)
		c.edit(&row)
		if _, err := NewAnonymizer(testSalt()).Action(row); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}
