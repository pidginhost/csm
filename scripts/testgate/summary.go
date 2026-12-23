package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"
)

// The summary is published, while the reports behind it are private: they name
// attack samples, hosts and build machines. Only fixed labels, counts, checked
// platform and kernel strings and the waiver reason leave this file. Errors go
// to the job log and name the report, never its content.

const (
	passed  = "pass"
	failed  = "fail"
	waived  = "waived"
	missing = "missing"
)

type counts struct{ passed, skipped, failed int }

type outcome struct {
	verdict          string
	counts           counts
	platform, kernel string
}

type suite struct {
	name string
	read func(dir string) (outcome, error)
}

var (
	kernelRelease = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*$`)
	hostPlatform  = regexp.MustCompile(`^[a-z]+ [0-9]+(\.[0-9]+)*$`)
	fixtureScan   = regexp.MustCompile(`(?m)^[1-9][0-9]* file\(s\) scanned for private terms; none found\.$`)
	promtoolPass  = regexp.MustCompile(`(?m)^ SUCCESS: \S+ is valid prometheus config file syntax$`)
)

var suites = []suite{
	{"Unit tests", eventSuite("gate-results/unit.jsonl")},
	{"Unit tests, shipped build", productionSuite("production-results/portable")},
	{"Kernel tests", kernelSuite("production-results/kernel")},
	{"Clean application corpus", eventSuite("corpus-results/tests.jsonl")},
	{"Attack replay corpus", eventSuite("attack-corpus-results/tests.jsonl")},
	{"Integration, AlmaLinux", hostSuite("dist/integ-alma9.log")},
	{"Integration, Ubuntu", hostSuite("dist/integ-ubuntu24.log")},
	{"Integration, cPanel", unlessWaived(hostSuite("dist/integ-cpanel.log"))},
}

var gates = []suite{
	// The package checks are recorded in the report that carries the waiver.
	{"cPanel package install and upgrade", unlessWaived(func(string) (outcome, error) { return outcome{verdict: passed}, nil })},
	{"Packaged service under systemd", serviceGate(".cache/systemd-account-roots/result")},
	{"Lint", sarifGate("gate-results/lint.sarif", false)},
	{"Lint, all build tags", sarifGate("gate-results/lint-tagged.sarif", false)},
	{"Security analysis", sarifGate("gosec.sarif", false)},
	{"Security analysis, shipped build", sarifGate("gate-results/gosec-tagged.sarif", false)},
	{"Known vulnerabilities", sarifGate("gate-results/govulncheck.sarif", true)},
	{"Fixture privacy", textGate("gate-results/fixtures.txt", fixtureScan)},
	{"Prometheus example", textGate("gate-results/promtool.txt", promtoolPass)},
}

func readReport(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed report names below the job's own checkout.
}

// countEvents reads a go test -json stream. Only top-level tests count, as in
// the inventories and the integration logs.
func countEvents(events io.Reader) (counts, error) {
	var result counts
	brokenPackage := false
	finished := make(map[string]bool)
	decoder := json.NewDecoder(events)
	for {
		var event struct{ Package, Test, Action string }
		if err := decoder.Decode(&event); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return counts{}, errors.New("invalid test event")
		}
		if event.Package == "" || strings.Contains(event.Test, "/") {
			continue
		}
		done := event.Action == "pass" || event.Action == "skip" || event.Action == "fail"
		if event.Test == "" {
			finished[event.Package] = done
			brokenPackage = brokenPackage || event.Action == "fail"
			continue
		}
		finished[event.Package] = false
		switch event.Action {
		case "pass":
			result.passed++
		case "skip":
			result.skipped++
		case "fail":
			result.failed++
		}
	}
	// A package that does not build, or dies outside a test, fails no test.
	if brokenPackage && result.failed == 0 {
		result.failed = 1
	}
	if result.failed > 0 {
		return result, nil
	}
	for _, done := range finished {
		if !done {
			return counts{}, errors.New("a package has no result")
		}
	}
	if result.passed == 0 {
		return counts{}, errors.New("no test passed")
	}
	return result, nil
}

func (c counts) verdict() string {
	if c.failed > 0 {
		return failed
	}
	return passed
}

func eventSuite(name string) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		file, err := os.Open(filepath.Join(dir, name)) // #nosec G304 -- fixed report names below the job's own checkout.
		if err != nil {
			return outcome{}, err
		}
		defer file.Close()
		result, err := countEvents(file)
		if err != nil {
			return outcome{}, fmt.Errorf("%s: %w", name, err)
		}
		return outcome{verdict: result.verdict(), counts: result, platform: "container"}, nil
	}
}

// productionSuite also repeats the gate's own check, so a selected or required
// test that did not run cannot be summarized as a pass.
func productionSuite(directory string) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		result, err := eventSuite(directory + "/tests.jsonl")(dir)
		if err != nil || result.verdict != passed {
			return result, err
		}
		root := filepath.Join(dir, directory)
		if verifyFiles(filepath.Join(root, "inventory.json"), filepath.Join(root, "queue-required.json"), filepath.Join(root, "tests.jsonl")) != nil {
			return outcome{}, fmt.Errorf("%s: the test inventory is missing, unreadable or not fully covered", directory)
		}
		return result, nil
	}
}

func kernelSuite(directory string) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		result, err := productionSuite(directory)(dir)
		if err != nil {
			return outcome{}, err
		}
		data, err := readReport(dir, directory+"/engines.txt")
		if err != nil {
			return outcome{}, err
		}
		for line := range strings.Lines(string(data)) {
			// uname -a: the second field is the build machine's name.
			if fields := strings.Fields(line); len(fields) > 2 && fields[0] == "Linux" && kernelRelease.MatchString(fields[2]) {
				result.kernel = fields[2]
				return result, nil
			}
		}
		return outcome{}, fmt.Errorf("%s/engines.txt: no kernel release", directory)
	}
}

// hostSuite reads the verbose log of one integration host.
func hostSuite(name string) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		data, err := readReport(dir, name)
		if err != nil {
			return outcome{}, err
		}
		result := outcome{}
		complete := false
		for line := range strings.Lines(string(data)) {
			line = strings.TrimRight(line, "\r\n")
			label, value, _ := strings.Cut(line, ": ")
			switch {
			case label == "platform" && result.platform == "":
				result.platform = value
			case label == "kernel" && result.kernel == "":
				result.kernel = value
			case label == "--- PASS":
				result.counts.passed++
			case label == "--- SKIP":
				result.counts.skipped++
			case label == "--- FAIL":
				result.counts.failed++
			case line == "PASS":
				complete = true
			case line == "FAIL":
				// A panic ends the suite without a result for its test.
				result.counts.failed = max(result.counts.failed, 1)
			}
		}
		if !hostPlatform.MatchString(result.platform) || !kernelRelease.MatchString(result.kernel) {
			return outcome{}, fmt.Errorf("%s: no platform or kernel", name)
		}
		if result.counts.failed == 0 && (!complete || result.counts.passed == 0) {
			return outcome{}, fmt.Errorf("%s: the suite did not finish", name)
		}
		result.verdict = result.counts.verdict()
		return result, nil
	}
}

const cpanelReport = "dist/cpanel-release.json"

// cpanelWaiver returns the recorded reason for a release without cPanel
// coverage, or nothing when the package checks passed on cPanel.
func cpanelWaiver(dir string) (string, error) {
	data, err := readReport(dir, cpanelReport)
	if err != nil {
		return "", err
	}
	var report struct {
		Coverage string `json:"cpanel_coverage"`
		Checks   string `json:"package_checks"`
		Reason   string `json:"reason"`
	}
	if json.Unmarshal(data, &report) != nil {
		return "", fmt.Errorf("%s: invalid report", cpanelReport)
	}
	reason := strings.Join(strings.Fields(report.Reason), " ")
	switch {
	case report.Coverage == "present" && report.Checks == "passed":
		return "", nil
	case report.Coverage == "absent" && reason != "":
		return reason, nil
	}
	return "", fmt.Errorf("%s: neither passed checks nor a reason for their absence", cpanelReport)
}

func unlessWaived(read func(string) (outcome, error)) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		reason, err := cpanelWaiver(dir)
		if err != nil {
			return outcome{}, err
		}
		if reason != "" {
			return outcome{verdict: waived}, nil
		}
		return read(dir)
	}
}

// sarifGate passes on a report without findings. With errorsOnly, lower levels
// are advice that the gate itself accepts.
func sarifGate(name string, errorsOnly bool) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		data, err := readReport(dir, name)
		if err != nil {
			return outcome{}, err
		}
		var report struct {
			Runs []struct {
				Results *[]struct{ Level string }
			}
		}
		if json.Unmarshal(data, &report) != nil || len(report.Runs) == 0 {
			return outcome{}, fmt.Errorf("%s: invalid report", name)
		}
		result := outcome{verdict: passed}
		for _, run := range report.Runs {
			if run.Results == nil {
				return outcome{}, fmt.Errorf("%s: invalid report", name)
			}
			for _, finding := range *run.Results {
				// SARIF reads an absent level as a warning.
				if !errorsOnly || finding.Level == "error" {
					result.verdict = failed
				}
			}
		}
		return result, nil
	}
}

func textGate(name string, pass *regexp.Regexp) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		data, err := readReport(dir, name)
		if err != nil {
			return outcome{}, err
		}
		if !pass.Match(data) {
			return outcome{}, fmt.Errorf("%s: no passing result", name)
		}
		return outcome{verdict: passed}, nil
	}
}

func serviceGate(name string) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		data, err := readReport(dir, name)
		if err != nil {
			return outcome{}, err
		}
		switch strings.TrimSpace(string(data)) {
		case "PASS":
			return outcome{verdict: passed}, nil
		case "FAIL":
			return outcome{verdict: failed}, nil
		}
		return outcome{}, fmt.Errorf("%s: no result", name)
	}
}

// writeSummary renders the release's test results from the job reports below
// dir. The job log always gets the table. The files for publication are only
// written when every suite and gate passed or is waived.
func writeSummary(dir, output, release string, log io.Writer) error {
	var problems []error
	read := func(s suite) outcome {
		result, err := s.read(dir)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", s.name, err))
			return outcome{verdict: missing}
		}
		if result.verdict == failed {
			problems = append(problems, fmt.Errorf("%s: failed", s.name))
		}
		return result
	}
	orDash := func(value string) string {
		if value == "" {
			return "-"
		}
		return value
	}

	var text bytes.Buffer
	var total counts
	var platforms, kernels []string
	verdicts := make(map[string]int)
	fmt.Fprintf(&text, "CSM %s test results\n\n", release)
	table := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "SUITE\tRESULT\tPASSED\tSKIPPED\tFAILED\tPLATFORM\tKERNEL")
	for _, s := range suites {
		result := read(s)
		verdicts["suite "+result.verdict]++
		passes, skips, fails := "-", "-", "-"
		if result.counts != (counts{}) {
			passes, skips, fails = fmt.Sprint(result.counts.passed), fmt.Sprint(result.counts.skipped), fmt.Sprint(result.counts.failed)
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.name, result.verdict, passes, skips, fails, orDash(result.platform), orDash(result.kernel))
		total.passed += result.counts.passed
		total.skipped += result.counts.skipped
		if result.kernel == "" {
			continue
		}
		// Container suites on an ordinary kernel are not kernel coverage.
		if !slices.Contains(kernels, result.kernel) {
			kernels = append(kernels, result.kernel)
		}
		if result.platform != "container" && !slices.Contains(platforms, result.platform) {
			platforms = append(platforms, result.platform)
		}
	}
	// Writes to a bytes.Buffer cannot fail.
	_ = table.Flush()
	fmt.Fprintln(&text)
	table = tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "GATE\tRESULT")
	for _, g := range gates {
		result := read(g)
		verdicts["gate "+result.verdict]++
		fmt.Fprintf(table, "%s\t%s\n", g.name, result.verdict)
	}
	_ = table.Flush()

	line := fmt.Sprintf("Test results: %d suites and %d gates passed, with %d tests passed and %d skipped. Platforms: %s. Kernels: %s.",
		verdicts["suite "+passed], verdicts["gate "+passed], total.passed, total.skipped, strings.Join(platforms, ", "), strings.Join(kernels, ", "))
	waiver, _ := cpanelWaiver(dir) // The cPanel rows already report the error.
	if waiver == "" {
		fmt.Fprintln(&text, "\nWaivers: none")
	} else {
		fmt.Fprintf(&text, "\nWaivers: cPanel: %s\n", waiver)
		line += fmt.Sprintf(" Waived: cPanel (%s).", html.EscapeString(waiver))
	}

	if _, err := log.Write(text.Bytes()); err != nil {
		return err
	}
	if len(problems) > 0 {
		return errors.Join(problems...)
	}
	if err := os.MkdirAll(output, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(output, "test-summary.txt"), text.Bytes(), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(output, "test-summary-line.txt"), []byte(line+"\n"), 0o600)
}

// failureLines bounds what one failing test may add to the job log.
const failureLines = 200

// printFailures shows the output of failed tests, packages and builds from a
// go test -json stream. The full stream exceeds GitLab's log limit.
func printFailures(events io.Reader, log io.Writer) error {
	type source struct{ pkg, test string }
	output := make(map[source][]string)
	reader := bufio.NewReader(events)
	for {
		raw, readErr := reader.ReadBytes('\n')
		var event struct{ Action, Package, ImportPath, Test, Output string }
		var err error
		switch {
		case len(bytes.TrimSpace(raw)) == 0:
		case json.Unmarshal(raw, &event) != nil:
			// The toolchain reports some errors outside the event stream.
			_, err = log.Write(raw)
		default:
			key := source{event.Package + event.ImportPath, event.Test}
			switch event.Action {
			case "output", "build-output":
				output[key] = append(output[key], event.Output)
				output[key] = output[key][max(0, len(output[key])-failureLines):]
			case "fail", "build-fail":
				_, err = io.WriteString(log, strings.Join(output[key], ""))
				if err == nil && event.Action == "fail" {
					_, err = fmt.Fprintln(log, strings.TrimSpace("FAILED "+key.pkg+" "+key.test))
				}
				delete(output, key)
			case "pass", "skip":
				delete(output, key)
			}
		}
		if err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
