package main

import (
	"maps"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/checks"
)

// pendingRetryAge bounds how long after its preview a scan block can land
// from the legacy pending queue.
const pendingRetryAge = checks.PendingRetryAge

type compareDecision struct {
	kind     string
	capacity uint64
	owners   []int
	// step marks one admission step; any other decision is a summary count.
	step bool
}

type timedDecision struct {
	at      time.Time
	id      int
	preview string
}

// Matching may reassign an earlier block to another compatible decision.
// Steps share one budget across runs, including retries after a restart.
// Summary counts belong only to the run that recorded them.
// Greedy consumption can leave a later block unexplained even when both
// have evidence. Summary capacities stay counted rather than expanding
// untrusted counts into one allocation per decision.
// Evidence labeled with a flip explains only a block judged under that
// flip, and a judged flip's block takes no other evidence: its own
// refusals are matched only to be counted against it. A withheld step
// explains its block without coverage, so it is matched after observed
// evidence and before refusals. While the owner executes, a mail spray
// range block takes only steps: an unlabelled refused step explains it as
// a designed refusal under the step's reason.
func matchComparisons(checks map[string]string, runs []*compareRun, steps map[compareStepKey][]compareStep, judged []string, executing bool) {
	var decisions []compareDecision
	add := func(kind string, n uint64, step bool) int {
		decisions = append(decisions, compareDecision{kind: kind, capacity: n, step: step})
		return len(decisions) - 1
	}
	stepIDs := map[compareStepKey][]timedDecision{}
	for key, keyed := range steps {
		for _, step := range keyed {
			if step.refusal == unsupportedRange {
				// A containment failure never explains a successful legacy block.
				continue
			}
			kind := "step"
			switch {
			case step.refusal == "":
			case step.preview != "":
				kind = withheldDecision
			default:
				kind = step.refusal
			}
			stepIDs[key] = append(stepIDs[key], timedDecision{step.at, add(kind, 1, true), step.preview})
		}
	}
	var choices [][]int
	runChoices := map[*compareRun][][]int{}
	// Adjacent runs can include the same boundary hour. Match each input
	// row once even when it appears in both reports.
	blocks := map[int]int{}
	for _, run := range runs {
		summaryIDs := map[summaryKey]int{}
		for key, n := range run.summaries {
			switch key.decision {
			case "coalesced":
				summaryIDs[key] = add("coalesced", n, false)
			case "refused":
				summaryIDs[key] = add(key.refusal, n, false)
			}
		}
		for _, block := range run.legacy {
			o := block.anonAction
			i, exists := blocks[block.row]
			if !exists {
				i = len(choices)
				blocks[block.row] = i
				choices = append(choices, nil)
			}
			needsStep := executing && stepOnly(o)
			if !exists && o.Action != "permblock" && o.Action != "promote" {
				choices[i] = block.stepChoices(stepIDs, decisions, needsStep)
			}
			var summaryChoices []int
			appendSummaries := func(check, decision, refusal string) {
				end := o.Timestamp.UTC().Truncate(time.Hour).Add(time.Hour)
				for _, at := range []time.Time{end, end.Add(-time.Hour), end.Add(time.Hour)} {
					key := summaryKey{at, check, decision, refusal, legacyEntry(o), legacyKind(o), block.flip}
					if id, ok := summaryIDs[key]; ok {
						choices[i] = append(choices[i], id)
						summaryChoices = append(summaryChoices, id)
					}
				}
			}
			check := checks[o.FindingID]
			switch {
			case needsStep:
			case block.flip != "":
				for _, reason := range slices.Sorted(maps.Keys(admissionRefusals)) {
					appendSummaries(check, "refused", reason)
				}
			default:
				if o.FindingID != "" {
					appendSummaries(check, "coalesced", "")
				}
				for _, reason := range designedRefusals {
					if ruleCheck, listed := listedRule(o, check, reason, judged); listed {
						appendSummaries(ruleCheck, "refused", reason)
					}
				}
			}
			runChoices[run] = append(runChoices[run], summaryChoices)
		}
	}
	matches := matchDecisions(choices, decisions)
	for _, run := range runs {
		run.matches = make([]string, len(run.legacy))
		local := runChoices[run]
		for i, block := range run.legacy {
			if d := matches[blocks[block.row]]; d != nil && d.step {
				run.matches[i] = d.kind
				local[i] = nil
			}
		}
		// Preserve the rows assigned to this run by the shared matching.
		// Otherwise both runs can spend their counts on the same boundary
		// row and leave another unexplained despite sufficient evidence.
		// Remaining rows may still use this run's spare summary capacity.
		var order []int
		var ordered [][]int
		for _, assigned := range []bool{true, false} {
			for i, block := range run.legacy {
				d := matches[blocks[block.row]]
				own := slices.ContainsFunc(local[i], func(id int) bool { return d == &decisions[id] })
				if own == assigned {
					order = append(order, i)
					ordered = append(ordered, local[i])
				}
			}
		}
		for i, d := range matchDecisions(ordered, decisions) {
			if d != nil {
				run.matches[order[i]] = d.kind
			}
		}
	}
	// A restart mid-hour puts the old process's blocks of that hour in the
	// new run's window too. One the old run's own summaries explain is
	// explained here as well, but adds no coverage to this run. A step is
	// one decision per row, so a row a step matched is matched in every run.
	// Only entry blocks can be explained by another run's summaries.
	explained := map[int]bool{}
	for _, run := range runs {
		for i, block := range run.legacy {
			if block.flip == "" && run.matches[i] != "" {
				explained[block.row] = true
			}
		}
	}
	for _, run := range runs {
		for i, block := range run.legacy {
			if run.matches[i] == "" && explained[block.row] {
				run.matches[i] = otherRun
			}
		}
	}
}

// A finding on a range step narrows its match. A step without one still
// has to match the prefix and time, and has the same one-row capacity.
// needsStep marks a block only a step explains.
func (block compareBlock) stepChoices(steps map[compareStepKey][]timedDecision, decisions []compareDecision, needsStep bool) []int {
	o := block.anonAction
	key := compareStepKey{o.FindingID, legacyKind(o), o.anonTarget}
	linked := steps[key]
	var unlinked []timedDecision
	if key.kind == "block_subnet" && key.finding != "" {
		key.finding = ""
		unlinked = steps[key]
	}
	earliest := -time.Hour
	if o.ReasonKind == "scan" {
		// A scan block can land from the pending queue until its retry ages out.
		earliest -= pendingRetryAge
	}
	var choices []int
	for _, group := range [][]timedDecision{linked, unlinked} {
		for _, step := range group {
			// Other range blocks use the hourly count of a designed refusal.
			// Spending its step too would explain two blocks with one
			// withhold. No count explains collateral, so its step stays.
			if key.kind == "block_subnet" && !needsStep && slices.Contains(designedRefusals, decisions[step.id].kind) {
				continue
			}
			if d := step.at.Sub(o.Timestamp); step.preview == block.flip && d >= earliest && d <= time.Hour {
				choices = append(choices, step.id)
			}
		}
	}
	return choices
}

// otherRun marks a block another run's summaries explain.
const otherRun = "other run"

func matchDecisions(choices [][]int, decisions []compareDecision) []*compareDecision {
	for i := range decisions {
		decisions[i].owners = nil
	}
	matches := make([]*compareDecision, len(choices))
	seen := make([]int, len(decisions))
	var assign func(int, int, int) bool
	assign = func(block, search, pass int) bool {
		for _, id := range choices[block] {
			d := &decisions[id]
			if decisionPass(d.kind) > pass {
				continue
			}
			if seen[id] == search {
				continue
			}
			seen[id] = search
			if uint64(len(d.owners)) < d.capacity {
				d.owners = append(d.owners, block)
				matches[block] = d
				return true
			}
			for i, owner := range d.owners {
				if assign(owner, search, pass) {
					d.owners[i] = block
					matches[block] = d
					return true
				}
			}
		}
		return false
	}
	// Withheld steps and refusals explain discrepancies but cannot establish
	// coverage. Find the largest observed match first, then augment it with
	// withheld steps and last with refusals. An augmenting path leaves every
	// matched block matched and every used decision used, so a later pass
	// never loses the coverage an earlier one found.
	search := 0
	for pass := range 3 {
		for block := range choices {
			if matches[block] == nil {
				search++
				assign(block, search, pass)
			}
		}
	}
	return matches
}

// decisionPass is the first matching pass that may use a decision of kind.
func decisionPass(kind string) int {
	switch kind {
	case "step", "coalesced":
		return 0
	case withheldDecision:
		return 1
	default:
		return 2
	}
}
