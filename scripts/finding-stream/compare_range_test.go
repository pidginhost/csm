package main

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
)

func TestCompareDoesNotSpendASNCrawlWithholdTwice(t *testing.T) {
	fid := "fid-" + strings.Repeat("a", 32)
	block := legacyBlock(fid, 5*time.Minute, "asn_crawl")
	other := block
	other.Target = compareOtherAddr
	step := rangeStep(fid, 6*time.Minute, stepRefusal)
	count := summary(time.Hour, "http_asn_crawl", "refused", stepRefusal, 1)
	count.Epoch = 2
	rows := append([]anonAction{block, other, step, count}, window(2, 48*time.Hour)...)
	findings := []alert.AuditEvent{{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: "http_asn_crawl"}}
	report := compareGate(t, findings, rows, flipStatusFile(t, 2, nil, nil))
	if !strings.Contains(report, "explained by a designed refusal: 1 (customer_standing 1)") ||
		!strings.Contains(report, "unexplained: 1: FAIL") || !strings.Contains(report, "verdict: FAIL") {
		t.Fatalf("one withhold explained two crawl blocks:\n%s", report)
	}
}

// On an executing run an ASN crawl range the preview withheld as
// collateral is explained by its refused step: no hourly count explains
// collateral, so nothing is spent twice.
func TestCompareASNCrawlCollateralStepExplains(t *testing.T) {
	fid := "fid-" + strings.Repeat("4", 32)
	rows := []anonAction{
		legacyBlock(fid, 5*time.Minute, "asn_crawl"),
		rangeStep(fid, 6*time.Minute, rangeRefusal),
	}
	count := summary(time.Hour, "http_asn_crawl", "refused", rangeRefusal, 1)
	count.Epoch = 2
	findings := []alert.AuditEvent{{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: "http_asn_crawl"}}
	report := compareGate(t, findings, append(append(rows, count), window(2, 48*time.Hour)...), ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false))
	for _, want := range []string{
		"legacy automatic actions: 1\n", "  explained by a designed refusal: 1 (collateral 1)\n", "  unexplained: 0: pass\n", "verdict: pass (run 2)\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

func TestCompareRangeStepWithOptionalFinding(t *testing.T) {
	fid := "fid-" + strings.Repeat("b", 32)
	step := rangeStep(fid, 6*time.Minute, "")
	step.FindingID = ""
	if compareActionShape(step) {
		t.Fatal("input validation accepted a step without its finding")
	}
	block := rangeBlock(fid, 5*time.Minute)
	other := rangeBlock("fid-"+strings.Repeat("c", 32), 5*time.Minute)
	other.Target = compareOtherAddr
	// Exercise matching separately from input validation. A step without
	// a finding still identifies one prefix and can explain one row.
	report, err := compareReport(nil, append([]anonAction{block, block, other, step}, window(2, 48*time.Hour)...))
	if err != nil || !strings.Contains(report, "matched by an admission step: 1") || !strings.Contains(report, "unexplained: 2: FAIL") ||
		!strings.Contains(report, other.FindingID+" scan_subnet") {
		t.Fatalf("range step without a finding: %v\n%s", err, report)
	}
}

func TestRangeObserveRejectsError(t *testing.T) {
	a := NewAnonymizer(testSalt())
	raw := admissionRow("block_subnet", "net:203.0.113.0/24", "observe")
	row, err := a.Action(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw.Error, row.HasError = "observation failed", true
	if _, err := a.Action(raw); err == nil {
		t.Error("accepted a range observation with an error")
	}
	if a.VerifyAction(row) == nil || compareActionShape(row) {
		t.Fatal("verified a range observation with an error")
	}
}

func TestAdmissionRangeStepRequiresMultipleAddresses(t *testing.T) {
	for _, tc := range []struct {
		target string
		bits   int
	}{{"net:203.0.113.0/24", 32}, {"net:2001:db8::/64", 128}} {
		a := NewAnonymizer(testSalt())
		raw := admissionRow("block_subnet", tc.target, actionlog.Refused)
		raw.Error = rangeRefusal
		row, err := a.Action(raw)
		if err != nil {
			t.Fatal(err)
		}
		row.TargetPrefix = tc.bits
		if a.VerifyAction(row) == nil || compareActionShape(row) {
			t.Errorf("verified a single-address /%d admission range", tc.bits)
		}
	}
}

func TestUnsupportedRangeStepIsRecordedButCannotExplainBlock(t *testing.T) {
	a := NewAnonymizer(testSalt())
	raw := admissionRow("block_subnet", "net:203.0.113.0/24", actionlog.Refused)
	raw.Error = "unsupported_containment"
	step, err := a.Action(raw)
	if err != nil || step.Refusal != raw.Error || a.VerifyAction(step) != nil || !compareActionShape(step) {
		t.Fatalf("unsupported range step: %+v, %v", step, err)
	}
	block := rangeBlock(step.FindingID, 5*time.Minute)
	block.anonTarget = step.anonTarget
	step.Timestamp = block.Timestamp
	report := compareGate(t, []alert.AuditEvent{rangeFinding(step.FindingID)},
		append([]anonAction{block, step}, window(2, 48*time.Hour)...), ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false))
	if !strings.Contains(report, "unexplained: 1: FAIL") || !strings.Contains(report, "verdict: FAIL") {
		t.Fatalf("unsupported containment explained a legacy range block:\n%s", report)
	}
}
