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

// A netblock escalation can inherit a finding from a blocked address in
// the same prefix. Its policy refusal is independent of the spray preview.
func TestCompareNetblockCannotSpendSprayPreview(t *testing.T) {
	fid := "fid-" + strings.Repeat("3", 32)
	netblock := rangeBlock(fid, 5*time.Minute)
	netblock.ReasonKind = "netblock"
	for _, refusal := range []string{"", rangeRefusal} {
		step := rangeStep(fid, 6*time.Minute, refusal)
		rows := append([]anonAction{netblock, step}, window(2, 48*time.Hour)...)
		report := compareGate(t, []alert.AuditEvent{rangeFinding(fid)}, rows,
			ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false))
		if !strings.Contains(report, "  unexplained: 1: FAIL\n") || !strings.Contains(report, "verdict: FAIL: run 2 does not pass the gate\n") {
			t.Errorf("netblock consumed spray step with refusal %q:\n%s", refusal, report)
		}
	}
}

// A netblock range rests on the newest root of the block that brought its
// prefix to the threshold, which need not be the finding legacy names. Its
// step on the same prefix explains the legacy netblock block; a step out of
// bounds, on another prefix or from a subnet summary does not.
func TestCompareNetblockMatchedByItsRangeStep(t *testing.T) {
	legacyFid, rootFid, sprayFid := "fid-"+strings.Repeat("5", 32), "fid-"+strings.Repeat("6", 32), "fid-"+strings.Repeat("7", 32)
	summaryFid := "fid-" + strings.Repeat("8", 32)
	netblock := rangeBlock(legacyFid, 5*time.Minute)
	netblock.ReasonKind = "netblock"
	findings := []alert.AuditEvent{
		{V: 1, Timestamp: compareTS, FindingID: legacyFid, Severity: "HIGH", Check: "pam_bruteforce"},
		{V: 1, Timestamp: compareTS, FindingID: rootFid, Severity: "HIGH", Check: "wp_login_bruteforce"},
		rangeFinding(sprayFid),
		{V: 1, Timestamp: compareTS, FindingID: summaryFid, Severity: "HIGH", Check: "auto_block"},
	}
	elsewhere := rangeStep(rootFid, 6*time.Minute, "")
	elsewhere.Target = compareOtherAddr
	for name, tc := range map[string]struct {
		step anonAction
		want string
	}{
		"its step":                 {rangeStep(rootFid, 6*time.Minute, ""), "  matched by an admission step: 1\n"},
		"a step on legacy's root":  {rangeStep(legacyFid, 6*time.Minute, ""), "  matched by an admission step: 1\n"},
		"a withheld step":          {rangeStep(rootFid, 6*time.Minute, rangeRefusal), "  explained by a designed refusal: 1 (collateral 1)\n"},
		"a customer withhold":      {rangeStep(rootFid, 6*time.Minute, stepRefusal), "  explained by a designed refusal: 1 (customer_standing 1)\n"},
		"a step out of bounds":     {rangeStep(rootFid, 2*time.Hour, ""), "  unexplained: 1: FAIL\n"},
		"a step on another prefix": {elsewhere, "  unexplained: 1: FAIL\n"},
		"a response summary":       {rangeStep(summaryFid, 6*time.Minute, ""), "  unexplained: 1: FAIL\n"},
		"a spray step":             {rangeStep(sprayFid, 6*time.Minute, ""), "  unexplained: 1: FAIL\n"},
	} {
		rows := append([]anonAction{netblock, tc.step}, window(2, 48*time.Hour)...)
		report := compareGate(t, findings, rows, flipStatusFile(t, 2, []string{"scan", "netblock"}, nil))
		if !strings.Contains(report, tc.want) {
			t.Errorf("%s: missing %q:\n%s", name, tc.want, report)
		}
	}
}

// The step and the hourly count describe one refusal. Only the step
// identifies which of two prefixes the owner withheld.
func TestCompareNetblockStandingUsesTheRightPrefix(t *testing.T) {
	fid := "fid-" + strings.Repeat("a", 32)
	block := rangeBlock(fid, 5*time.Minute)
	block.ReasonKind = "netblock"
	other := block
	other.Target = compareOtherAddr
	step := rangeStep(fid, 6*time.Minute, stepRefusal)
	count := summary(time.Hour, "pam_bruteforce", "refused", stepRefusal, 1)
	count.Entry, count.Action, count.Epoch = "netblock", "block_subnet", 2
	findings := []alert.AuditEvent{{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: count.Check}}
	for _, blocks := range [][]anonAction{{other}, {other, block}} {
		rows := append(append(blocks, step, count), window(2, 48*time.Hour)...)
		report := compareGate(t, findings, rows, ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false))
		if !strings.Contains(report, "  unexplained: 1: FAIL\n") {
			t.Errorf("the refusal explained the wrong prefix:\n%s", report)
		}
	}
}

// Two consecutive runs summarize the restart hour. Only the run named by
// the live status requires a step, even for a row in both reports.
func TestCompareRangeAtRestartUsesEachRunsEvidence(t *testing.T) {
	fid := "fid-" + strings.Repeat("2", 32)
	block := rangeBlock(fid, 47*time.Hour+5*time.Minute)
	count := rangeCount("refused", stepRefusal)
	count.Timestamp, count.Epoch = compareTS.Add(48*time.Hour), 1
	liveWindow := window(2, 48*time.Hour)
	for i := range liveWindow {
		liveWindow[i].Timestamp = liveWindow[i].Timestamp.Add(48 * time.Hour)
	}
	status := ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false)
	for _, withStep := range []bool{false, true} {
		rows := append(window(1, 48*time.Hour), liveWindow...)
		rows = append(rows, block, count)
		wantOld := "  unexplained: 0: pass\n"
		if withStep {
			// The older run must not spend the shared step and the hourly
			// count on two blocks.
			old := rangeBlock(fid, 46*time.Hour+55*time.Minute)
			old.Target = compareOtherAddr
			rows = append(rows, old, rangeStep(fid, 47*time.Hour+6*time.Minute, stepRefusal))
			wantOld = "  unexplained: 1: FAIL\n"
		}
		report := compareGate(t, []alert.AuditEvent{rangeFinding(fid)}, rows, status)
		oldRun, liveRun, found := strings.Cut(report, "\nrun 2\n")
		standing := "  explained by a designed refusal: 1 (customer_standing 1)\n"
		if !found || !strings.Contains(oldRun, standing) || !strings.Contains(oldRun, wantOld) {
			t.Errorf("older run must spend its hourly refusal once (step %t):\n%s", withStep, report)
		}
		if withStep {
			if !strings.Contains(liveRun, standing) || !strings.Contains(liveRun, "verdict: pass (run 2)\n") {
				t.Errorf("live run missed its refused step:\n%s", report)
			}
		} else if !strings.Contains(liveRun, "  unexplained: 1: FAIL\n") || !strings.Contains(liveRun, "verdict: FAIL: run 2 does not pass the gate\n") {
			t.Errorf("older count explained the live row:\n%s", report)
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

func TestCompareReadsExecutableASNCrawlEntry(t *testing.T) {
	report := compareGate(t, nil, window(2, 48*time.Hour), statusFile(t, 2, "asn_crawl"))
	if !strings.Contains(report, "  asn_crawl: 0 legacy, 0 matched: short\n") {
		t.Fatalf("missing ASN crawl coverage floor:\n%s", report)
	}
}

func TestCompareReadsExecutableMailSubnetEntry(t *testing.T) {
	report := compareGate(t, nil, window(2, 48*time.Hour), statusFile(t, 2, "mail_subnet"))
	if !strings.Contains(report, "  mail_subnet: 0 legacy, 0 matched: short\n") {
		t.Fatalf("missing mail subnet coverage floor:\n%s", report)
	}
}

func TestComparePreviewEntriesCountTowardCoverage(t *testing.T) {
	status := ownerMode(t, flipStatusFile(t, 2, []string{"scan"}, nil), true, false)
	rewriteStatus(t, status, `"owner":{`, `"owner":{"preview_entries":["mail_subnet","asn_crawl","netblock"],`)
	findings, actions := gateRun(2, 3, 0, 48*time.Hour)
	fid := "fid-" + strings.Repeat("a", 32)
	findings = append(findings, rangeFinding(fid))
	actions = append(actions, rangeBlock(fid, 5*time.Minute), rangeStep(fid, 6*time.Minute, ""))
	report := compareGate(t, findings, actions, status)
	for _, want := range []string{
		"  scan pam_bruteforce: 3 legacy, 3 matched: pass\n",
		"  mail_subnet: 1 legacy, 1 matched: short\n",
		"  asn_crawl: 0 legacy, 0 matched: short\n",
		"  netblock: 0 legacy, 0 matched: short\n",
		"gate: FAIL: coverage short until 168h0m0s\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

func TestCompareRejectsInvalidPreviewEntries(t *testing.T) {
	for _, name := range []string{"scan", "long", "unknown"} {
		status := ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false)
		rewriteStatus(t, status, `"owner":{`, `"owner":{"preview_entries":["`+name+`"],`)
		if _, err := readStatus(status); err != errCompareStatus {
			t.Errorf("preview entry %q: got %v, want invalid status", name, err)
		}
	}
}
