package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// flipStatusFile writes a status snapshot of run whose owner expects
// entries and previews flips.
func flipStatusFile(t *testing.T, run uint64, entries, flips []string) string {
	t.Helper()
	quote := func(names []string) string {
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = `"` + n + `"`
		}
		return strings.Join(quoted, ",")
	}
	p := filepath.Join(t.TempDir(), "status.json")
	body := fmt.Sprintf(`{"snapshot":{"admission":{"ledger":{"ingress":{"generation":%d}},"owner":{"block_entries":[%s],"preview_flips":[%s],"dry_run":{"comparison_incomplete":false}}}}}`+"\n", run, quote(entries), quote(flips))
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// rewriteStatus replaces old, which must occur once, with new in the
// status file at path.
func rewriteStatus(t *testing.T, path, old, new string) {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test temp file
	if err != nil || strings.Count(string(data), old) != 1 {
		t.Fatalf("status %s: %v", path, err)
	}
	if err = os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// flipShape is how a flip's legacy writer records a block: its reason
// kind, the check of the finding behind it and the lifetime it asked for.
var flipShape = map[string]struct {
	reason, check string
	lifetime      time.Duration
}{
	"incident_7d":      {"incident", "pam_bruteforce", 7 * 24 * time.Hour},
	"long":             {"credential_spray", "pam_bruteforce", 30 * 24 * time.Hour},
	"mail_login_spray": {"scan", "mail_bruteforce", 6 * time.Hour},
	"central_day":      {"central_intel", "pam_bruteforce", 24 * time.Hour},
}

// flipBlocks builds n legacy blocks of flip's writer, starting at the
// minute from, each previewed by a live preview step labeled stepFlip
// unless stepFlip is "none".
func flipBlocks(flip, stepFlip string, from, n int) ([]alert.AuditEvent, []anonAction) {
	shape := flipShape[flip]
	var findings []alert.AuditEvent
	var actions []anonAction
	for i := from; i < from+n; i++ {
		fid := fmt.Sprintf("fid-%032x", 0xf00<<16|i)
		findings = append(findings, alert.AuditEvent{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "CRITICAL", Check: shape.check})
		at := time.Duration(i)*time.Minute + 5*time.Minute
		block := legacyBlock(fid, at, shape.reason)
		block.DurationNS = int64(shape.lifetime)
		actions = append(actions, block)
		if stepFlip != "none" {
			step := admissionStep(fid, at+time.Second)
			step.Preview = stepFlip
			actions = append(actions, step)
		}
	}
	return findings, actions
}

// window adds the run's first and last summaries, span apart.
func window(epoch uint64, span time.Duration) []anonAction {
	first, last := summary(0, "pam_bruteforce", "observe", "", 1), summary(span, "pam_bruteforce", "queued", "", 1)
	first.Epoch, last.Epoch = epoch, epoch
	return []anonAction{first, last}
}

// Three 7-day incident blocks that legacy applied while the live owner
// previewed them are judged under incident_7d: each matches the preview's
// step of that flip, and the flip passes once the run spans 72 hours.
func TestCompareJudgesIncident7dPreviews(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{
		"legacy automatic actions: 0\n",
		"preview flips: window 72h0m0s, needs 72h0m0s: pass; floor 3 matched blocks of each\n",
		"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: pass\n",
		"gate: pass\n", "verdict: pass (run 2)\n", "flips: incident_7d pass\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// A dry-run status names no flips: legacy blocks of every shape, 7-day
// incidents and mail spray scans included, stay with their entries, where
// the dry run's unlabeled steps match them and the run passes.
func TestCompareDryRunWithoutFlipsJudgesEntries(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "", 0, 3)
	fm, am := flipBlocks("mail_login_spray", "", 3, 3)
	report := compareGate(t, append(findings, fm...), append(append(actions, am...), window(2, 48*time.Hour)...), statusFile(t, 2, "scan", "incident"))
	for _, want := range []string{
		"legacy automatic actions: 6\n", "  matched by an admission step: 6\n",
		"  incident: 3 legacy, 3 matched: pass\n", "  scan mail_bruteforce: 3 legacy, 3 matched: pass\n",
		"gate: pass\n", "verdict: pass (run 2)\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "flips") {
		t.Fatalf("a dry run judged flips:\n%s", report)
	}
}

// On a live host legacy writes no block of an executable entry, so the
// run stays short of its entry floors until it spans seven days. A flip
// with clean previews still passes at 72 hours: entry coverage is the only
// thing the run lacks.
func TestCompareFlipPassesWhileLiveEntriesAreShort(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, []string{"scan", "incident", "central"}, []string{"incident_7d"}))
	for _, want := range []string{
		"  scan: 0 legacy, 0 matched: short\n", "  incident: 0 legacy, 0 matched: short\n", "  central: 0 legacy, 0 matched: short\n",
		"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: pass\n",
		"gate: FAIL: coverage short until 168h0m0s\n", "verdict: FAIL: run 2 does not pass the gate\n", "flips: incident_7d pass\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

func TestCompareFlipNeedsStatusFromItsRun(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	status := flipStatusFile(t, 2, nil, []string{"incident_7d"})
	for _, tc := range []struct {
		epoch       uint64
		label, gate string
	}{
		{0, "unmarked", "FAIL: summaries name no run"},
		{1, "1", "not judged: the status is of run 2"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			report := compareGate(t, findings, append(actions, window(tc.epoch, 72*time.Hour)...), status)
			for _, want := range []string{
				"run " + tc.label + "\n",
				"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: short\n",
				"gate: " + tc.gate + "\n",
				"verdict: FAIL: no summaries of run 2\n",
			} {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}

func TestCompareRequiresExplicitLossState(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	actions = append(actions, window(2, 72*time.Hour)...)
	const unknown = "status does not say whether comparison rows were lost"
	for _, tc := range []struct{ name, field, reason string }{
		{"reported loss", `,"dry_run":{"comparison_incomplete":true}`, "the run lost comparison rows"},
		{"missing dry run", "", unknown},
		{"null dry run", `,"dry_run":null`, unknown},
		{"missing flag", `,"dry_run":{"active":false}`, unknown},
		{"null flag", `,"dry_run":{"comparison_incomplete":null}`, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := flipStatusFile(t, 2, nil, []string{"incident_7d"})
			rewriteStatus(t, status, `,"dry_run":{"comparison_incomplete":false}`, tc.field)
			report := compareGate(t, findings, actions, status)
			for _, want := range []string{
				"comparison complete: FAIL\n",
				"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: short\n",
				"gate: FAIL: " + tc.reason + "\n",
				"verdict: FAIL: run 2 does not pass the gate\nflips: incident_7d short\n",
			} {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}

// Any other failure in the run holds every flip at short, however clean
// its own previews: an unexplained entry block, or an invalid or queue
// overflow refusal. TestCompareMixesEntriesAndFlips shows another flip's
// failure leaves it alone.
func TestCompareRunFailureHoldsFlipsShort(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	invalid := summary(time.Hour, "pam_bruteforce", "refused", "invalid", 1)
	invalid.Epoch = 2
	overflow := summary(time.Hour, "pam_bruteforce", "refused", "queue_overflow", 1)
	overflow.Epoch = 2
	fid := "fid-" + strings.Repeat("7", 32)
	scan := legacyBlock(fid, 5*time.Minute, "scan")
	scanFinding := alert.AuditEvent{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: "pam_bruteforce"}
	for name, c := range map[string]struct {
		findings []alert.AuditEvent
		rows     []anonAction
		flips    []string
		want     []string
	}{
		"unexplained entry block": {[]alert.AuditEvent{scanFinding}, []anonAction{scan}, []string{"incident_7d"},
			[]string{"  unexplained: 1: FAIL\n", "flips: incident_7d short\n"}},
		"invalid refusal": {nil, []anonAction{invalid}, []string{"incident_7d"},
			[]string{"invalid refusals: 1: FAIL\n", "flips: incident_7d short\n"}},
		"queue overflow": {nil, []anonAction{overflow}, []string{"incident_7d"},
			[]string{"queue overflow refusals: 1: FAIL\n", "flips: incident_7d short\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			rows := append(append(append([]anonAction{}, actions...), c.rows...), window(2, 72*time.Hour)...)
			status := flipStatusFile(t, 2, []string{"scan", "incident", "central"}, c.flips)
			report := compareGate(t, append(append([]alert.AuditEvent{}, findings...), c.findings...), rows, status)
			want := append([]string{"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: short\n", "verdict: FAIL: run 2 does not pass the gate\n"}, c.want...)
			for _, w := range want {
				if !strings.Contains(report, w) {
					t.Fatalf("missing %q:\n%s", w, report)
				}
			}
		})
	}
}

// Each flip passes on its own legacy writer's blocks: incident spray
// rungs count under the incident ladder's flips.
func TestCompareJudgesEachPreviewFlip(t *testing.T) {
	for _, flip := range []string{"incident_7d", "long", "mail_login_spray", "central_day"} {
		t.Run(flip, func(t *testing.T) {
			findings, actions := flipBlocks(flip, flip, 0, 3)
			report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{flip}))
			for _, want := range []string{
				"legacy automatic actions: 0\n",
				"  " + flip + ": 3 legacy, 3 matched, 0 refused, 0 unexplained: pass\n",
				"verdict: pass (run 2)\n", "flips: " + flip + " pass\n",
			} {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}

// A flip short of three matched blocks, or judged over less than 72
// hours, is short: the executable-entry gate still passes at 48 hours,
// and a short flip does not fail it.
func TestCompareShortPreviewFlips(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 2)
	report := compareGate(t, findings, append(actions, window(2, 7*24*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{"  incident_7d: 2 legacy, 2 matched, 0 refused, 0 unexplained: short\n", "verdict: pass (run 2)\n", "flips: incident_7d short\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("floor: missing %q:\n%s", want, report)
		}
	}
	findings, actions = flipBlocks("incident_7d", "incident_7d", 0, 3)
	report = compareGate(t, findings, append(actions, window(2, 71*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{
		"preview flips: window 71h0m0s, needs 72h0m0s: short; floor 3 matched blocks of each\n",
		"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: short\n", "gate: pass\n", "verdict: pass (run 2)\n", "flips: incident_7d short\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("window: missing %q:\n%s", want, report)
		}
	}
	// A flip the status names that no legacy block exercised is short too.
	report = compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"central_day", "incident_7d"}))
	if !strings.Contains(report, "  central_day: 0 legacy, 0 matched, 0 refused, 0 unexplained: short\n") || !strings.Contains(report, "flips: central_day short, incident_7d pass\n") {
		t.Fatalf("an idle flip:\n%s", report)
	}
}

// A legacy block of a judged flip that nothing of its flip explains fails
// the flip, and with it the run.
func TestCompareFailsAnUnexplainedFlipBlock(t *testing.T) {
	findings, actions := flipBlocks("long", "long", 0, 3)
	more, bare := flipBlocks("long", "none", 3, 1)
	report := compareGate(t, append(findings, more...), append(append(actions, bare...), window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"long"}))
	for _, want := range []string{
		"  long: 4 legacy, 3 matched, 0 refused, 1 unexplained: FAIL\n",
		"    " + bare[0].FindingID + " pam_bruteforce credential_spray 2026-09-08T10:08:00Z\n",
		"gate: FAIL: preview flips FAIL: long\n", "verdict: FAIL: run 2 does not pass the gate\n", "flips: long FAIL\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// Refusals of a judged flip count against it by reason: neither its own
// labeled refusal nor the rootless policy rule explains a block of the
// incident ladder while one of its flips is judged. An unlabeled refusal,
// as a failed mint records, explains nothing either.
func TestCompareRefusalsOfAJudgedFlipFail(t *testing.T) {
	findings, matched := flipBlocks("incident_7d", "incident_7d", 0, 3)
	more, bare := flipBlocks("incident_7d", "none", 3, 1)
	findings = append(findings, more...)
	labeled := summary(time.Hour, "pam_bruteforce", "refused", "policy", 1)
	labeled.Entry, labeled.Preview, labeled.Epoch = "incident", "incident_7d", 2
	rootless := summary(time.Hour, "unknown", "refused", "policy", 1)
	rootless.Entry, rootless.Epoch = "incident", 2
	unlabeled := summary(time.Hour, "pam_bruteforce", "refused", "attribution", 1)
	unlabeled.Entry, unlabeled.Epoch = "incident", 2
	status := flipStatusFile(t, 2, nil, []string{"incident_7d"})
	for name, c := range map[string]struct {
		refusal anonAction
		want    string
	}{
		"labeled policy":    {labeled, "  incident_7d: 4 legacy, 3 matched, 1 refused (policy 1), 0 unexplained: FAIL\n"},
		"rootless policy":   {rootless, "  incident_7d: 4 legacy, 3 matched, 0 refused, 1 unexplained: FAIL\n"},
		"unlabeled refusal": {unlabeled, "  incident_7d: 4 legacy, 3 matched, 0 refused, 1 unexplained: FAIL\n"},
	} {
		t.Run(name, func(t *testing.T) {
			actions := append(append(append([]anonAction{}, matched...), bare...), c.refusal)
			report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), status)
			for _, want := range []string{c.want, "verdict: FAIL: run 2 does not pass the gate\n", "flips: incident_7d FAIL\n"} {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}

// customerWithhold is the step a live owner writes when it withholds a
// stamped preview of flip because a customer recently logged in from the
// target.
func customerWithhold(fid string, at time.Duration, flip string) anonAction {
	step := admissionStep(fid, at)
	step.Preview, step.Result, step.Refusal, step.HasError = flip, "refused", "customer_standing", true
	return step
}

// customerRefusals is the owner's hourly count of the same withholds.
func customerRefusals(n uint64) anonAction {
	s := summary(time.Hour, "pam_bruteforce", "refused", "customer_standing", n)
	s.Entry, s.Preview, s.Epoch = "incident", "incident_7d", 2
	return s
}

// A legacy block the owner withheld for customer standing is explained by
// the owner's step for it, even beside the owner's refusal summary, and does
// not fail the flip. A withhold that matches no legacy block is harmless.
// A withhold step explains only a block of its own flip, finding and target
// within an observe step's bounds.
func TestCompareFlipCustomerWithholdExplained(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	more, bare := flipBlocks("incident_7d", "none", 3, 1)
	findings = append(findings, more...)
	fid := bare[0].FindingID
	at := 8*time.Minute + time.Second
	stray := customerWithhold("fid-"+strings.Repeat("6", 32), at, "incident_7d")
	status := flipStatusFile(t, 2, nil, []string{"incident_7d"})
	rows := append(append(append([]anonAction{}, actions...), bare...), customerWithhold(fid, at, "incident_7d"), customerRefusals(1), stray)
	report := compareGate(t, findings, append(rows, window(2, 72*time.Hour)...), status)
	for _, want := range []string{
		"  incident_7d: 4 legacy, 3 matched, 0 refused, 0 unexplained: pass\n    withheld for customer standing: 1\n",
		"gate: pass\n", "verdict: pass (run 2)\n", "flips: incident_7d pass\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
	otherTarget := customerWithhold(fid, at, "incident_7d")
	otherTarget.Target = "2001:db8::77"
	for name, step := range map[string]anonAction{
		"another flip":    customerWithhold(fid, at, "long"),
		"another finding": customerWithhold("fid-"+strings.Repeat("5", 32), at, "incident_7d"),
		"another target":  otherTarget,
		"too late":        customerWithhold(fid, at+time.Hour+time.Second, "incident_7d"),
		"too early":       customerWithhold(fid, at-2*time.Hour, "incident_7d"),
	} {
		t.Run(name, func(t *testing.T) {
			rows := append(append(append([]anonAction{}, actions...), bare...), step)
			report := compareGate(t, findings, append(rows, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d", "long"}))
			for _, want := range []string{"  incident_7d: 4 legacy, 3 matched, 0 refused, 1 unexplained: FAIL\n", "flips: incident_7d FAIL, long short\n"} {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
			if strings.Contains(report, "withheld") {
				t.Fatalf("a mismatched withhold explained a block:\n%s", report)
			}
		})
	}
}

// A withheld block is explained but not matched: three blocks, two observed
// and one withheld, leave the flip short of its floor.
func TestCompareFlipCustomerWithholdNotCoverage(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 2)
	more, bare := flipBlocks("incident_7d", "none", 2, 1)
	rows := append(append(actions, bare...), customerWithhold(bare[0].FindingID, 7*time.Minute+time.Second, "incident_7d"), customerRefusals(1))
	report := compareGate(t, append(findings, more...), append(rows, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{
		"  incident_7d: 3 legacy, 2 matched, 0 refused, 0 unexplained: short\n    withheld for customer standing: 1\n",
		"verdict: pass (run 2)\n", "flips: incident_7d short\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// repeatedBlock is a further legacy incident_7d block of one finding.
func repeatedBlock(fid string, at time.Duration) anonAction {
	block := legacyBlock(fid, at, "incident")
	block.DurationNS = int64(flipShape["incident_7d"].lifetime)
	return block
}

// Withheld steps are matched before refusal counts. Two blocks of one
// finding share an observe step, and only the later also sees a withheld
// step: the earlier must keep the observe step and the later take the
// withheld one, rather than the earlier spending the refusal count.
func TestCompareFlipPrefersWithheldStepsToRefusals(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	fid := "fid-" + strings.Repeat("4", 32)
	findings = append(findings, alert.AuditEvent{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "CRITICAL", Check: "pam_bruteforce"})
	observed := admissionStep(fid, 15*time.Minute)
	observed.Preview = "incident_7d"
	withheld := customerWithhold(fid, 71*time.Minute, "incident_7d")
	withheld.ActionID = "aid-" + strings.Repeat("3", 32)
	actions = append(actions, repeatedBlock(fid, 10*time.Minute), repeatedBlock(fid, 55*time.Minute), observed, withheld, customerRefusals(1))
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{
		"  incident_7d: 5 legacy, 4 matched, 0 refused, 0 unexplained: pass\n    withheld for customer standing: 1\n",
		"verdict: pass (run 2)\n", "flips: incident_7d pass\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// One withheld step explains one legacy block: a second block of the same
// finding in its bounds stays unexplained and fails the flip.
func TestCompareFlipWithheldStepExplainsOneBlock(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	fid := "fid-" + strings.Repeat("4", 32)
	findings = append(findings, alert.AuditEvent{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "CRITICAL", Check: "pam_bruteforce"})
	actions = append(actions, repeatedBlock(fid, 10*time.Minute), repeatedBlock(fid, 20*time.Minute), customerWithhold(fid, 15*time.Minute, "incident_7d"))
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{
		"  incident_7d: 5 legacy, 3 matched, 0 refused, 1 unexplained: FAIL\n    withheld for customer standing: 1\n",
		"flips: incident_7d FAIL\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// The owner's refusal summary alone, without its step, names no finding or
// target: the block counts as refused and fails the flip.
func TestCompareFlipCustomerSummaryAloneFails(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	more, bare := flipBlocks("incident_7d", "none", 3, 1)
	rows := append(append(actions, bare...), customerRefusals(1))
	report := compareGate(t, append(findings, more...), append(rows, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{
		"  incident_7d: 4 legacy, 3 matched, 1 refused (customer_standing 1), 0 unexplained: FAIL\n",
		"gate: FAIL: preview flips FAIL: incident_7d\n", "verdict: FAIL: run 2 does not pass the gate\n", "flips: incident_7d FAIL\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "withheld") {
		t.Fatalf("a summary explained a block as withheld:\n%s", report)
	}
}

// A block judged with its entry has no preview step. The owner's
// customer_standing refusal count for the block's check explains it as a
// designed refusal, for any entry, but adds no coverage. A block with no
// finding spends the unknown check's count. The unlabeled count still
// explains nothing of a judged flip.
func TestCompareCustomerRefusalExplainsEntryBlocks(t *testing.T) {
	scanFid, crawlFid := "fid-"+strings.Repeat("a", 32), "fid-"+strings.Repeat("b", 32)
	findings := []alert.AuditEvent{
		{V: 1, Timestamp: compareTS, FindingID: scanFid, Severity: "HIGH", Check: "pam_bruteforce"},
		{V: 1, Timestamp: compareTS, FindingID: crawlFid, Severity: "HIGH", Check: "http_asn_crawl"},
	}
	netblock := legacyBlock("", 7*time.Minute, "netblock")
	netblock.Action, netblock.TargetKind, netblock.TargetPrefix = "block_subnet", "cidr", 24
	scanRefusal := summary(time.Hour, "pam_bruteforce", "refused", "customer_standing", 1)
	crawlRefusal := summary(time.Hour, "http_asn_crawl", "refused", "customer_standing", 1)
	netRefusal := summary(time.Hour, "unknown", "refused", "customer_standing", 1)
	netRefusal.Entry, netRefusal.Action = "netblock", "block_subnet"
	scanRefusal.Epoch, crawlRefusal.Epoch, netRefusal.Epoch = 2, 2, 2
	actions := []anonAction{
		legacyBlock(scanFid, 5*time.Minute, "scan"), legacyBlock(crawlFid, 6*time.Minute, "asn_crawl"), netblock,
		scanRefusal, crawlRefusal, netRefusal,
	}
	report := compareGate(t, findings, append(actions, window(2, 7*24*time.Hour)...), statusFile(t, 2))
	for _, want := range []string{
		"legacy automatic actions: 3\n", "  matched by an admission step: 0\n",
		"  explained by a designed refusal: 3 (customer_standing 3)\n", "  unexplained: 0: pass\n",
		"  scan pam_bruteforce: 1 legacy, 0 matched: short\n",
		"gate: pass; unproven: scan pam_bruteforce\n", "verdict: pass (run 2)\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
	findings, bare := flipBlocks("incident_7d", "none", 0, 1)
	unlabeled := summary(time.Hour, "pam_bruteforce", "refused", "customer_standing", 1)
	unlabeled.Entry, unlabeled.Epoch = "incident", 2
	report = compareGate(t, findings, append(append(bare, unlabeled), window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"incident_7d"}))
	for _, want := range []string{"  explained by a designed refusal: 0\n", "  incident_7d: 1 legacy, 0 matched, 0 refused, 1 unexplained: FAIL\n", "flips: incident_7d FAIL\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("judged flip: missing %q:\n%s", want, report)
		}
	}
}

// While incident_7d is not judged, a 7-day incident block stays with its
// entry and the rootless policy rule still explains it. Once either
// incident ladder flip is judged, that rule no longer explains any block
// of the incident entries. Other rootless entries keep it.
func TestCompareUnjudgedFlipKeepsTheDesignedRefusal(t *testing.T) {
	findings, bare := flipBlocks("incident_7d", "none", 0, 1)
	rootless := summary(time.Hour, "unknown", "refused", "policy", 1)
	rootless.Entry, rootless.Epoch = "incident", 2
	netblock := legacyBlock("", 7*time.Minute, "netblock")
	netblock.Action, netblock.TargetKind, netblock.TargetPrefix = "block_subnet", "cidr", 24
	netRefusal := summary(time.Hour, "unknown", "refused", "policy", 1)
	netRefusal.Entry, netRefusal.Action, netRefusal.Epoch = "netblock", "block_subnet", 2
	actions := append(append([]anonAction{}, bare...), rootless, netblock, netRefusal)
	actions = append(actions, window(2, 72*time.Hour)...)
	report := compareGate(t, findings, actions, flipStatusFile(t, 2, nil, nil))
	if !strings.Contains(report, "legacy automatic actions: 2\n") || !strings.Contains(report, "explained by a designed refusal: 2 (policy 2)\n") || !strings.Contains(report, "verdict: pass (run 2)\n") {
		t.Fatalf("no flip judged:\n%s", report)
	}
	report = compareGate(t, findings, actions, flipStatusFile(t, 2, nil, []string{"long"}))
	for _, want := range []string{"legacy automatic actions: 2\n", "explained by a designed refusal: 1 (policy 1)\n", "  unexplained: 1: FAIL\n", "verdict: FAIL: run 2 does not pass the gate\n", "flips: long short\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("long judged: missing %q:\n%s", want, report)
		}
	}
}

// A preview step explains a legacy block only within its own flip: never
// one of another flip, nor a block left with its entry, whether or not
// its own flip is judged.
func TestComparePreviewStepsStayInTheirFlip(t *testing.T) {
	status := flipStatusFile(t, 2, nil, []string{"incident_7d", "long"})
	findings, actions := flipBlocks("incident_7d", "long", 0, 1)
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), status)
	if !strings.Contains(report, "  incident_7d: 1 legacy, 0 matched, 0 refused, 1 unexplained: FAIL\n") || !strings.Contains(report, "flips: incident_7d FAIL, long short\n") {
		t.Fatalf("a long step explained a 7-day block:\n%s", report)
	}
	// Without a status that names its flip, a 7-day block stays with the
	// incident entry, where a preview step explains nothing.
	findings, actions = flipBlocks("incident_7d", "incident_7d", 0, 3)
	report = compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, []string{"incident"}, nil))
	for _, want := range []string{"legacy automatic actions: 3\n", "  matched by an admission step: 0\n", "  unexplained: 3: FAIL\n", "  incident: 3 legacy, 0 matched: short\n", "verdict: FAIL: run 2 does not pass the gate\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("flip not judged: missing %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "flips:") {
		t.Fatalf("flips reported without a flip judged:\n%s", report)
	}
	// A scan block of a check that is not a mail spray is the scan entry's
	// to judge, even while mail_login_spray is.
	fid := "fid-" + strings.Repeat("9", 32)
	scan := legacyBlock(fid, 5*time.Minute, "scan")
	scan.DurationNS = int64(time.Hour)
	step := admissionStep(fid, 5*time.Minute+time.Second)
	step.Preview = "mail_login_spray"
	findings = []alert.AuditEvent{{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: "pam_bruteforce"}}
	report = compareGate(t, findings, append([]anonAction{scan, step}, window(2, 72*time.Hour)...), flipStatusFile(t, 2, []string{"scan"}, []string{"mail_login_spray"}))
	for _, want := range []string{"legacy automatic actions: 1\n", "  unexplained: 1: FAIL\n", "  mail_login_spray: 0 legacy, 0 matched, 0 refused, 0 unexplained: short\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("scan block: missing %q:\n%s", want, report)
		}
	}
}

// A summary has no finding or target. Even when it names the right flip
// and another three blocks have steps, it cannot cover the remaining row.
func TestCompareRequiresIndividualPreviewSteps(t *testing.T) {
	findings, actions := flipBlocks("central_day", "central_day", 0, 3)
	more, bare := flipBlocks("central_day", "none", 3, 1)
	findings = append(findings, more...)
	actions = append(actions, bare...)
	status := flipStatusFile(t, 2, nil, []string{"central_day"})
	for _, epoch := range []uint64{1, 2} {
		for _, label := range []string{"", "central_day"} {
			t.Run(fmt.Sprintf("epoch%d/label=%s", epoch, label), func(t *testing.T) {
				s := summary(time.Hour, "pam_bruteforce", "coalesced", "", 4)
				s.Entry, s.Epoch, s.Preview = "central", epoch, label
				rows := append(window(2, 72*time.Hour), actions...)
				report := compareGate(t, findings, append(rows, s), status)
				_, judged, ok := strings.Cut(report, "\nrun 2\n")
				if !ok || !strings.HasSuffix(judged, "verdict: FAIL: run 2 does not pass the gate\nflips: central_day FAIL\n") ||
					!strings.Contains(judged, "central_day: 4 legacy, 3 matched, 0 refused, 1 unexplained: FAIL\n") {
					t.Fatal(report)
				}
			})
		}
	}
}

// Durable firewall actions record their successful outcome as verified.
// Re-delivery of that outcome still represents just one block.
func TestCompareJudgesVerifiedFlipBlocks(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 4)
	for i := 0; i < len(actions); i += 2 {
		block := &actions[i]
		block.Result, block.ActionVersion = "verified", 3
		block.ActionID = fmt.Sprintf("aid-%032x", i+1)
	}
	status := flipStatusFile(t, 2, nil, []string{"incident_7d"})
	rows := append(window(2, 72*time.Hour), actions[0])
	report := compareGate(t, findings, append(rows, actions...), status)
	if !strings.Contains(report, "incident_7d: 4 legacy, 4 matched, 0 refused, 0 unexplained: pass") {
		t.Fatal(report)
	}
	report = compareGate(t, findings, append(rows, actions[:len(actions)-1]...), status)
	if !strings.Contains(report, "incident_7d: 4 legacy, 3 matched, 0 refused, 1 unexplained: FAIL") ||
		!strings.Contains(report, "verdict: FAIL: run 2") {
		t.Fatal(report)
	}
}

// Two copies of one decision cannot establish different block identities.
// Input order must not decide whether the flip passes.
func TestCompareRejectsConflictingFlipEvidence(t *testing.T) {
	findings, actions := flipBlocks("incident_7d", "incident_7d", 0, 3)
	status := flipStatusFile(t, 2, nil, []string{"incident_7d"})
	for _, kind := range []string{"step", "verified"} {
		for _, conflictFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/conflictFirst=%t", kind, conflictFirst), func(t *testing.T) {
				rows := append([]anonAction{}, actions...)
				if kind == "step" {
					duplicate := actions[1]
					duplicate.Preview = "long"
					rows = append(rows, duplicate)
					if conflictFirst {
						rows[1], rows[len(rows)-1] = rows[len(rows)-1], rows[1]
					}
				} else {
					// Distinct findings have steps, but the verified blocks
					// claim the same durable action identity.
					for _, i := range []int{0, 2} {
						rows[i].Result, rows[i].ActionID, rows[i].ActionVersion = "verified", "aid-00000000000000000000000000000001", 3
					}
					if conflictFirst {
						rows[0], rows[2] = rows[2], rows[0]
					}
				}
				rows = append(rows, window(2, 72*time.Hour)...)
				var out bytes.Buffer
				if err := run(append(compareInputs(t, findings, rows), "--status", status), &out); err != errCompareConflict || out.Len() != 0 {
					t.Fatalf("conflicting action identity: err %v, report %s", err, out.String())
				}
			})
		}
	}
}

func TestCompareMissingFlipDiscriminator(t *testing.T) {
	for _, flip := range []string{"incident_7d", "long", "central_day", "mail_login_spray"} {
		t.Run(flip, func(t *testing.T) {
			findings, actions := flipBlocks(flip, flip, 0, 4)
			lastBlock := &actions[len(actions)-2]
			if flip == "mail_login_spray" {
				findings = findings[:len(findings)-1] // check cannot be joined
			} else {
				lastBlock.DurationNS = 0 // recorded without a lease
			}
			actions[len(actions)-1].Preview = "" // ordinary observe step
			report := compareGate(t, findings, append(actions, window(2, 7*24*time.Hour)...), flipStatusFile(t, 2, nil, []string{flip}))
			if !strings.Contains(report, "verdict: FAIL: run 2") || !strings.Contains(report, "flips: "+flip+" FAIL\n") ||
				!strings.Contains(report, lastBlock.FindingID) {
				t.Fatal(report)
			}
		})
	}
}

func TestCompareMailSprayUsesTheFindingCheckWithoutALease(t *testing.T) {
	findings, actions := flipBlocks("mail_login_spray", "mail_login_spray", 0, 3)
	for i := 0; i < len(actions); i += 2 {
		actions[i].DurationNS = 0
	}
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"mail_login_spray"}))
	if !strings.Contains(report, "mail_login_spray: 3 legacy, 3 matched, 0 refused, 0 unexplained: pass") {
		t.Fatal(report)
	}
}

// PERMBLOCK rows are reported with the run, never judged under a flip.
func TestComparePermblockRowsStayOutOfFlips(t *testing.T) {
	fid := "fid-" + strings.Repeat("8", 32)
	row := legacyBlock(fid, 5*time.Minute, "permblock")
	row.DurationNS = int64(30 * 24 * time.Hour)
	refusal := summary(time.Hour, "unknown", "refused", "policy", 1)
	refusal.Entry, refusal.Epoch = "permblock", 2
	findings := []alert.AuditEvent{{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: "pam_bruteforce"}}
	report := compareGate(t, findings, append([]anonAction{row, refusal}, window(2, 72*time.Hour)...), flipStatusFile(t, 2, nil, []string{"long"}))
	for _, want := range []string{"legacy automatic actions: 1\n", "explained by a designed refusal: 1 (policy 1)\n", "  long: 0 legacy, 0 matched, 0 refused, 0 unexplained: short\n", "verdict: pass (run 2)\n"} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// A run judges its entries and its flips together: a passing flip beside
// a failing one fails the run, and the flips line names each. A flip's
// failure in an earlier run does not fail the status run.
func TestCompareMixesEntriesAndFlips(t *testing.T) {
	findings, actions := gateRun(2, 3, 3, 72*time.Hour)
	for i := range actions {
		if actions[i].ReasonKind == "incident" {
			actions[i].DurationNS = int64(24 * time.Hour) // first rung
		}
	}
	f7, a7 := flipBlocks("incident_7d", "incident_7d", 10, 3)
	fc, ac := flipBlocks("central_day", "none", 20, 1)
	findings = append(append(findings, f7...), fc...)
	actions = append(append(actions, a7...), ac...)
	report := compareGate(t, findings, actions, flipStatusFile(t, 2, []string{"scan", "incident"}, []string{"incident_7d", "central_day"}))
	for _, want := range []string{
		"legacy automatic actions: 6\n", "  incident: 3 legacy, 3 matched: pass\n", "  scan pam_bruteforce: 3 legacy, 3 matched: pass\n",
		"  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: pass\n", "  central_day: 1 legacy, 0 matched, 0 refused, 1 unexplained: FAIL\n",
		"gate: FAIL: preview flips FAIL: central_day\n", "verdict: FAIL: run 2 does not pass the gate\n", "flips: central_day FAIL, incident_7d pass\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("one run: missing %q:\n%s", want, report)
		}
	}
	f1, a1 := gateRun(1, 0, 0, 30*time.Hour)
	f1 = append(f1, fc...)
	a1 = append(a1, ac...)
	f2, a2 := gateRun(2, 3, 0, 72*time.Hour)
	f2 = append(f2, f7...)
	a2 = append(a2, a7...)
	for i := range a2 {
		a2[i].Timestamp = a2[i].Timestamp.Add(31 * time.Hour)
	}
	report = compareGate(t, append(f1, f2...), append(a1, a2...), flipStatusFile(t, 2, []string{"scan"}, []string{"incident_7d", "central_day"}))
	runs := strings.Split(report, "\nrun ")
	if len(runs) != 3 || !strings.Contains(runs[1], "  central_day: 1 legacy, 0 matched, 0 refused, 1 unexplained: FAIL\n") || !strings.Contains(runs[1], "gate: not judged") {
		t.Fatalf("earlier run:\n%s", report)
	}
	if !strings.Contains(runs[2], "  incident_7d: 3 legacy, 3 matched, 0 refused, 0 unexplained: pass\n") || !strings.Contains(report, "verdict: pass (run 2)\n") || !strings.Contains(report, "flips: central_day short, incident_7d pass\n") {
		t.Fatalf("status run:\n%s", report)
	}
}

// The status names flips from the closed list; any other name refuses
// the file, and a repeated name counts once.
func TestCompareStatusFlipsAreChecked(t *testing.T) {
	findings, actions := gateRun(2, 3, 0, 72*time.Hour)
	for _, flip := range []string{"incident_30d", "customer.example", ""} {
		var out bytes.Buffer
		err := run(append(compareInputs(t, findings, actions), "--status", flipStatusFile(t, 2, []string{"scan"}, []string{flip})), &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "customer") {
			t.Errorf("flip %q: err %v, output %q", flip, err, out.String())
		}
	}
	report := compareGate(t, findings, actions, flipStatusFile(t, 2, []string{"scan"}, []string{"long", "long"}))
	if strings.Count(report, "  long: ") != 1 || !strings.Contains(report, "flips: long short\n") {
		t.Fatalf("a repeated flip:\n%s", report)
	}
}

// rangeBlock is a legacy mail spray subnet block of the /24 holding
// compareAddr, for the finding fid at.
func rangeBlock(fid string, at time.Duration) anonAction {
	b := legacyBlock(fid, at, "scan_subnet")
	b.Action, b.TargetKind, b.TargetPrefix = "block_subnet", "cidr", 24
	return b
}

// rangeStep is the owner's unlabelled step for a stamped preview of the
// same range: observed, or refused for refusal when it is set.
func rangeStep(fid string, at time.Duration, refusal string) anonAction {
	s := admissionStep(fid, at)
	s.Action, s.TargetKind, s.TargetPrefix = "block_subnet", "cidr", 24
	if refusal != "" {
		s.Result, s.Refusal, s.HasError = "refused", refusal, true
	}
	return s
}

// rangeFinding is the mail spray finding behind a range block.
func rangeFinding(fid string) alert.AuditEvent {
	return alert.AuditEvent{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "CRITICAL", Check: "mail_subnet_spray"}
}

// rangeCount is the owner's hourly mail subnet count of decision.
func rangeCount(decision, refusal string) anonAction {
	s := summary(time.Hour, "mail_subnet_spray", decision, refusal, 1)
	s.Entry, s.Action, s.Epoch = "mail_subnet", "block_subnet", 2
	return s
}

// ownerMode rewrites the status at path so its owner reports whether it
// executes and whether a dry run forecasts, and returns path.
func ownerMode(t *testing.T, path string, executing, dryRun bool) string {
	t.Helper()
	rewriteStatus(t, path, `"dry_run":{`, fmt.Sprintf(`"executing":%t,"dry_run":{"active":%t,`, executing, dryRun))
	return path
}

// A mail spray range that legacy blocked while a live owner previewed it is
// compared with the mail subnet entry, never under a flip: each block
// matches the owner's unlabelled observe step for the same finding, kind
// and prefix within the hour, and the run passes.
func TestCompareFlipRangePreviewMatched(t *testing.T) {
	var findings []alert.AuditEvent
	var actions []anonAction
	for i := range 3 {
		fid := fmt.Sprintf("fid-%032x", 0xa00+i)
		at := time.Duration(i)*time.Minute + 5*time.Minute
		findings = append(findings, rangeFinding(fid))
		actions = append(actions, rangeBlock(fid, at), rangeStep(fid, at+time.Second, ""))
	}
	report := compareGate(t, findings, append(actions, window(2, 72*time.Hour)...), ownerMode(t, flipStatusFile(t, 2, nil, []string{"incident_7d"}), true, false))
	for _, want := range []string{
		"legacy automatic actions: 3\n", "  matched by an admission step: 3\n", "  explained by a designed refusal: 0\n", "  unexplained: 0: pass\n",
		"  incident_7d: 0 legacy, 0 matched, 0 refused, 0 unexplained: short\n",
		"gate: pass\n", "verdict: pass (run 2)\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// A range preview the owner withheld as collateral or for customer
// standing has an unlabelled refused step. The step explains the legacy
// block as a designed refusal under its reason, without coverage. Copies
// of one step that disagree on the reason refuse the comparison.
func TestCompareFlipRangeCollateralExplained(t *testing.T) {
	observed, collateral, standing := "fid-"+strings.Repeat("c", 32), "fid-"+strings.Repeat("d", 32), "fid-"+strings.Repeat("e", 32)
	findings := []alert.AuditEvent{rangeFinding(observed), rangeFinding(collateral), rangeFinding(standing)}
	withheld := rangeStep(collateral, 11*time.Minute, admission.ReasonCollateral.String())
	actions := []anonAction{
		rangeBlock(observed, 5*time.Minute), rangeStep(observed, 6*time.Minute, ""),
		rangeBlock(collateral, 10*time.Minute), withheld,
		rangeBlock(standing, 15*time.Minute), rangeStep(standing, 16*time.Minute, admission.ReasonCustomerStanding.String()),
	}
	report := compareGate(t, findings, append(slices.Clone(actions), window(2, 48*time.Hour)...), ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false))
	for _, want := range []string{
		"legacy automatic actions: 3\n", "  matched by an admission step: 1\n",
		"  explained by a designed refusal: 2 (customer_standing 1, collateral 1)\n", "  unexplained: 0: pass\n",
		"gate: pass\n", "verdict: pass (run 2)\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
	conflict := withheld
	conflict.Refusal = admission.ReasonCustomerStanding.String()
	if _, _, err := comparisonEvidence([]anonAction{withheld, conflict}); err != errCompareConflict {
		t.Fatalf("copies of one step with two reasons: got %v, want a conflict", err)
	}
}

// On a run whose owner executes, only a step explains a mail spray range
// block. The owner's hourly coalesced and customer standing counts for the
// entry no longer do, and they do not rescue a step for another finding,
// another prefix, an address, or one written more than an hour after the
// block: each leaves the block unexplained and fails the gate.
func TestCompareFlipRangeMissingStepFails(t *testing.T) {
	fid := "fid-" + strings.Repeat("f", 32)
	block := rangeBlock(fid, 5*time.Minute)
	otherPrefix := rangeStep(fid, 6*time.Minute, "")
	otherPrefix.TargetPrefix = 25
	counts := []anonAction{rangeCount("coalesced", ""), rangeCount("refused", admission.ReasonCustomerStanding.String())}
	for name, step := range map[string][]anonAction{
		"hourly counts": nil,
		"other finding": {rangeStep("fid-"+strings.Repeat("0", 32), 6*time.Minute, "")},
		"other prefix":  {otherPrefix},
		"address step":  {admissionStep(fid, 6*time.Minute)},
		"late step":     {rangeStep(fid, 66*time.Minute, admission.ReasonCollateral.String())},
	} {
		t.Run(name, func(t *testing.T) {
			actions := append(append([]anonAction{block}, counts...), step...)
			report := compareGate(t, []alert.AuditEvent{rangeFinding(fid)}, append(actions, window(2, 48*time.Hour)...), ownerMode(t, flipStatusFile(t, 2, nil, nil), true, false))
			for _, want := range []string{"legacy automatic actions: 1\n", "  unexplained: 1: FAIL\n", "verdict: FAIL: run 2 does not pass the gate\n"} {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}

// Admission never takes an ASN crawl range in this release, so its legacy
// blocks keep their hourly explanations: a coalesced count, the attribution
// refusal of the crawl's scan-pass check and a customer standing count.
func TestCompareASNCrawlRangeKeepsItsExplanation(t *testing.T) {
	var findings []alert.AuditEvent
	var actions []anonAction
	for i := range 3 {
		fid := fmt.Sprintf("fid-%032x", 0xb00+i)
		findings = append(findings, alert.AuditEvent{V: 1, Timestamp: compareTS, FindingID: fid, Severity: "HIGH", Check: "http_asn_crawl"})
		actions = append(actions, legacyBlock(fid, time.Duration(i)*time.Minute+5*time.Minute, "asn_crawl"))
	}
	for _, s := range []anonAction{
		summary(time.Hour, "http_asn_crawl", "coalesced", "", 1),
		summary(time.Hour, "http_asn_crawl", "refused", admission.ReasonAttribution.String(), 1),
		summary(time.Hour, "http_asn_crawl", "refused", admission.ReasonCustomerStanding.String(), 1),
	} {
		s.Epoch = 2
		actions = append(actions, s)
	}
	report := compareGate(t, findings, append(actions, window(2, 48*time.Hour)...), flipStatusFile(t, 2, nil, nil))
	for _, want := range []string{
		"legacy automatic actions: 3\n", "  matched by a coalesced admission: 1\n",
		"  explained by a designed refusal: 2 (attribution 1, customer_standing 1)\n", "  unexplained: 0: pass\n",
		"gate: pass\n", "verdict: pass (run 2)\n",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q:\n%s", want, report)
		}
	}
}

// Only an owner that executes after the live start writes a step for every
// observed mail spray range. A dry run or a run before the live start
// writes hourly counts only, so their range blocks keep the hourly entry
// count explanations, while an executing run fails the same blocks.
func TestCompareRangeStepsRequiredOnlyWhileExecuting(t *testing.T) {
	coalesced, standing := "fid-"+strings.Repeat("7", 32), "fid-"+strings.Repeat("8", 32)
	findings := []alert.AuditEvent{rangeFinding(coalesced), rangeFinding(standing)}
	rows := []anonAction{
		rangeBlock(coalesced, 5*time.Minute), rangeBlock(standing, 10*time.Minute),
		rangeCount("coalesced", ""), rangeCount("refused", admission.ReasonCustomerStanding.String()),
	}
	explained := []string{
		"legacy automatic actions: 2\n", "  matched by a coalesced admission: 1\n",
		"  explained by a designed refusal: 1 (customer_standing 1)\n", "  unexplained: 0: pass\n",
		"gate: pass\n", "verdict: pass (run 2)\n",
	}
	for _, tc := range []struct {
		name              string
		executing, dryRun bool
		want              []string
	}{
		{"dry run", false, true, explained},
		{"before live start", false, false, explained},
		{"executing", true, false, []string{"legacy automatic actions: 2\n", "  unexplained: 2: FAIL\n", "verdict: FAIL: run 2 does not pass the gate\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := compareGate(t, findings, append(slices.Clone(rows), window(2, 48*time.Hour)...), ownerMode(t, flipStatusFile(t, 2, nil, nil), tc.executing, tc.dryRun))
			for _, want := range tc.want {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}

// Outside an executing run a mail spray range withhold for customer
// standing is spent once, as an ASN crawl one is: its hourly count explains
// one block, and its refused step does not explain a second. No hourly
// count explains collateral, so a collateral step explains its own range.
func TestCompareRangeWithholdSpentOnceWhileNotExecuting(t *testing.T) {
	first, second := "fid-"+strings.Repeat("5", 32), "fid-"+strings.Repeat("6", 32)
	other := rangeBlock(second, 10*time.Minute)
	other.Target = compareOtherAddr
	standing, collateral := admission.ReasonCustomerStanding.String(), admission.ReasonCollateral.String()
	for _, tc := range []struct {
		name string
		rows []anonAction
		want []string
	}{
		{"customer standing", []anonAction{rangeBlock(first, 5*time.Minute), other, rangeStep(first, 6*time.Minute, standing), rangeCount("refused", standing)},
			[]string{"legacy automatic actions: 2\n", "  explained by a designed refusal: 1 (customer_standing 1)\n", "  unexplained: 1: FAIL\n"}},
		{"collateral", []anonAction{rangeBlock(first, 5*time.Minute), rangeStep(first, 6*time.Minute, collateral), rangeCount("refused", collateral)},
			[]string{"legacy automatic actions: 1\n", "  explained by a designed refusal: 1 (collateral 1)\n", "  unexplained: 0: pass\n", "verdict: pass (run 2)\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := compareGate(t, []alert.AuditEvent{rangeFinding(first), rangeFinding(second)}, append(slices.Clone(tc.rows), window(2, 48*time.Hour)...),
				ownerMode(t, flipStatusFile(t, 2, nil, nil), false, true))
			for _, want := range tc.want {
				if !strings.Contains(report, want) {
					t.Fatalf("missing %q:\n%s", want, report)
				}
			}
		})
	}
}
