package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/selftest"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/yara"
)

// packagedRulesDir is where the package installs the shipped rule files.
const packagedRulesDir = "/opt/csm/rules"

// engineRun is one engine's results.
type engineRun struct {
	Engine    selftest.Engine   `json:"engine"`
	RuleCount int               `json:"rule_count"`
	Skipped   string            `json:"skipped,omitempty"`
	Summary   selftest.Summary  `json:"summary"`
	Results   []selftest.Result `json:"results"`
}

// runSelfTest scans a bundle of samples with known verdicts and reports what
// the installed detection catches. It reads no account data and writes nothing, so
// it is safe on a production host, and it answers the question an evaluator
// actually has: what does this detect, and what does it miss.
func runSelfTest() {
	asJSON := false
	for _, arg := range os.Args[2:] {
		if arg == "--json" {
			asJSON = true
		}
	}

	// Without the operator config we cannot know which rules are disabled.
	// Falling back to a full packaged ruleset would overstate host coverage.
	cfg, err := tryLoadConfigLite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "loading self-test config: %v\n", err)
		os.Exit(1)
	}
	rulesDir := cfg.Signatures.RulesDir
	if rulesDir == "" {
		rulesDir = packagedRulesDir
	}
	disabledRules := cfg.Signatures.DisabledRules

	runs, err := selfTestRuns(rulesDir, disabledRules...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if err := writeSelfTest(os.Stdout, rulesDir, runs, asJSON); err != nil {
		fmt.Fprintf(os.Stderr, "Cannot write self-test results: %v\n", err)
		os.Exit(1)
	}
	for _, run := range runs {
		if run.Skipped == "" && run.Summary.Failed() {
			os.Exit(1)
		}
	}
}

// selfTestRuns measures every engine this build has. A build without YARA-X
// explicitly reports YARA-X as skipped so partial coverage stays visible.
func selfTestRuns(rulesDir string, disabled ...string) ([]engineRun, error) {
	scanner := signatures.NewScanner(rulesDir, disabled...)
	if loadErr := scanner.LoadError(); loadErr != nil {
		return nil, fmt.Errorf("loading realtime rules: %w", loadErr)
	}
	if scanner.RuleCount() == 0 && scanner.DisabledRuleCount() == 0 {
		return nil, fmt.Errorf("no signature rules loaded from %q; run `csm update-rules` or check signatures.rules_dir", rulesDir)
	}

	results := selftest.Run(selftest.Realtime, func(content []byte, ext string) ([]string, error) {
		var names []string
		for _, m := range scanner.ScanContent(content, ext) {
			names = append(names, m.RuleName)
		}
		return names, nil
	})
	phpResults := selftest.Run(selftest.PHP, func(content []byte, _ string) ([]string, error) {
		return checks.PHPContentIndicators(content), nil
	})
	runs := []engineRun{{
		Engine:    selftest.Realtime,
		RuleCount: scanner.RuleCount(),
		Summary:   selftest.Summarize(results),
		Results:   results,
	}, {
		Engine:  selftest.PHP,
		Summary: selftest.Summarize(phpResults),
		Results: phpResults,
	}}

	if !yara.Available() {
		return append(runs, engineRun{
			Engine:  selftest.Yara,
			Skipped: "YARA-X is not compiled into this build; YARA coverage was not tested",
		}), nil
	}
	yaraScanner, err := yara.NewScanner(rulesDir, disabled...)
	if err != nil {
		return nil, fmt.Errorf("loading YARA rules: %w", err)
	}
	if yaraScanner.RuleCount() == 0 && yaraScanner.DisabledRuleCount() == 0 {
		return nil, fmt.Errorf("no YARA rules loaded from %q; run `csm update-rules` or check signatures.rules_dir", rulesDir)
	}
	yaraResults := selftest.Run(selftest.Yara, func(content []byte, _ string) ([]string, error) {
		matches, err := yaraScanner.ScanBytesChecked(content)
		if err != nil {
			return nil, err
		}
		var names []string
		for _, m := range matches {
			names = append(names, m.RuleName)
		}
		return names, nil
	})
	return append(runs, engineRun{
		Engine:    selftest.Yara,
		RuleCount: yaraScanner.RuleCount(),
		Summary:   selftest.Summarize(yaraResults),
		Results:   yaraResults,
	}), nil
}

func writeSelfTest(w io.Writer, rulesDir string, runs []engineRun, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"rules_dir": rulesDir, "engines": runs})
	}

	for _, run := range runs {
		if run.Skipped != "" {
			if _, err := fmt.Fprintf(w, "%s: SKIPPED - %s\n\n", run.Engine, run.Skipped); err != nil {
				return err
			}
			continue
		}
		header := fmt.Sprintf("%s rules (%d loaded from %s)", run.Engine, run.RuleCount, rulesDir)
		if run.Engine == selftest.PHP {
			header = "php analysis (built in, uses no rules)"
		}
		if _, err := fmt.Fprintln(w, header); err != nil {
			return err
		}
		for _, r := range run.Results {
			if _, err := fmt.Fprintf(w, "  %-26s %-16s %s\n", r.Name, selfTestVerdict(r), r.Description); err != nil {
				return err
			}
			if len(r.Rules) > 0 {
				if _, err := fmt.Fprintf(w, "  %-26s   %v\n", "", r.Rules); err != nil {
					return err
				}
			}
			if r.Error != "" {
				if _, err := fmt.Fprintf(w, "  %-26s   %s\n", "", r.Error); err != nil {
					return err
				}
			}
		}
		s := run.Summary
		if _, err := fmt.Fprintf(w, "  %d detected, %d clean, %d known gap(s), %d missed, %d false positive(s), %d closed gap(s), %d error(s)\n\n",
			s.Detected, s.Clean, s.KnownGaps, s.Missed, s.FalsePositives, s.ClosedGaps, s.Errors); err != nil {
			return err
		}
	}
	return nil
}

// selfTestVerdict names the outcome in the terms an operator judges it by.
func selfTestVerdict(r selftest.Result) string {
	switch {
	case r.Error != "":
		return "ERROR"
	case r.KnownGap && r.Detected:
		return "GAP CLOSED"
	case r.KnownGap:
		return "known gap"
	case r.Malicious && r.Detected:
		return "detected"
	case r.Malicious:
		return "MISSED"
	case r.Detected:
		return "FALSE POSITIVE"
	default:
		return "clean"
	}
}
