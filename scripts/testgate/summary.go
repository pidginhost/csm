package main

import (
	"bufio"
	"bytes"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"
)

// The summary is published, while the reports behind it are private: they name
// attack samples, hosts and build machines. Only fixed labels, counts, checked
// platform and kernel strings and fixed waiver descriptions leave this file.
// Errors name the report, never its content.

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
	invalidReason  = regexp.MustCompile(`[[:cntrl:]@/\\]|[.:][^[:blank:]]`)
	reasonWords    = regexp.MustCompile(`[[:alpha:]]{2,}[[:blank:]]+[[:alpha:]]{2,}`)
	releaseVersion = regexp.MustCompile(`^v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
	revision       = regexp.MustCompile(`^[a-f0-9]{40}$`)
	// A local kernel suffix can contain a hostname or a commit hash.
	kernelRelease = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,4}` +
		`(\+deb[0-9]{1,2}-(cloud-)?amd64|-[0-9]{1,5}(-generic|-kvm|-amd64|-cloud-amd64|-pve|` +
		`(\.[0-9]{1,4}){0,2}(\.lve)?\.el[0-9]{1,2}(_[0-9]{1,2})?\.(x86_64|aarch64))?)?$`)
	hostResult   = regexp.MustCompile(`^ *--- (PASS|SKIP|FAIL): (\S+) \([0-9]+\.[0-9]+s\)$`)
	coverageLine = regexp.MustCompile(`^coverage: [0-9]+\.[0-9]+% of statements in \./internal/\.\.\.$`)
	fixtureScan  = regexp.MustCompile(`^[1-9][0-9]* fixture file\(s\) checked; no disallowed IPv4 literals\.\n[1-9][0-9]* file\(s\) scanned for private terms; none found\.\n$`)
	promtoolPass = regexp.MustCompile(`^Checking docs/src/examples/prometheus-scrape\.yml\n SUCCESS: docs/src/examples/prometheus-scrape\.yml is valid prometheus config file syntax\n\n$`)
	coverTotal   = regexp.MustCompile(`^total:\t+\(statements\)\t+([1-9]?[0-9]\.[0-9]|100\.0)%\n$`)
	parserReach  = regexp.MustCompile(`^Parser inventory: [1-9][0-9]* parsers, [1-9][0-9]* reached by their fuzz target\.\n$`)
)

var suites = []suite{
	{"Unit tests", eventSuite("gate-results/unit.jsonl")},
	{"Unit tests, shipped build", productionSuite("production-results/portable")},
	{"Kernel tests", kernelSuite("production-results/kernel")},
	{"Clean application corpus", eventSuite("corpus-results/tests.jsonl")},
	{"Attack replay corpus", eventSuite("attack-corpus-results/tests.jsonl")},
	{"Integration, AlmaLinux", hostSuite("dist/integ-alma9.log", "almalinux")},
	{"Integration, Ubuntu", hostSuite("dist/integ-ubuntu24.log", "ubuntu")},
	{"Integration, cPanel", unlessWaived(hostSuite("dist/integ-cpanel.log", "almalinux|rocky|cloudlinux|ubuntu"))},
}

var gates = []suite{
	// The package checks are recorded in the report that carries the waiver.
	{"cPanel package install and upgrade", unlessWaived(func(string) (outcome, error) { return outcome{verdict: passed}, nil })},
	{"Fedora RPM install and removal", serviceGate("gate-results/fedora-rpm.txt")},
	{"Packaged service under systemd", serviceGate(".cache/systemd-account-roots/result")},
	{"Unit tests with coverage", textGate("gate-results/coverage-total.txt", coverTotal)},
	{"Lint", sarifGate("gate-results/lint.sarif", "golangci-lint")},
	{"Lint, all build tags", sarifGate("gate-results/lint-tagged.sarif", "golangci-lint")},
	{"Security analysis", sarifGate("gosec.sarif", "gosec")},
	{"Security analysis, shipped build", sarifGate("gate-results/gosec-tagged.sarif", "gosec")},
	{"Known vulnerabilities", sarifGate("gate-results/govulncheck.sarif", "govulncheck")},
	{"Fixture privacy", textGate("gate-results/fixtures.txt", fixtureScan)},
	{"Prometheus example", textGate("gate-results/promtool.txt", promtoolPass)},
	{"Parser fuzz targets", textGate("gate-results/parsers.txt", parserReach)},
}

func readReport(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed report names below the job's own checkout.
}

// The jobs use -count=1. A second run or result is ambiguous, even if the
// last attempt passed. Track subtests too, but count only top-level tests.
// A package may run in parts. Its test names stay, so no test counts twice.
type testRun struct {
	done      bool
	parts     int
	tests     map[string]string
	open      int
	subFailed bool
	counts    counts
}

func (r *testRun) record(test, action string) error {
	if r.tests == nil {
		r.tests = make(map[string]string)
	}
	switch action {
	case "run":
		if r.tests[test] != "" {
			return errors.New("repeated test")
		}
		if parent, _, sub := strings.Cut(test, "/"); sub && r.tests[parent] != "run" {
			return errors.New("subtest outside a running test")
		}
		r.open++
	case passed, "skip", failed:
		if r.tests[test] != "run" {
			return errors.New("unmatched test result")
		}
		r.open--
		if !strings.Contains(test, "/") {
			switch action {
			case passed:
				r.counts.passed++
			case "skip":
				r.counts.skipped++
			case failed:
				r.counts.failed++
			}
		} else if action == failed {
			r.subFailed = true
		}
	default:
		return errors.New("unknown test action")
	}
	r.tests[test] = action
	return nil
}

// A test result belongs to the package run that started it. Both the gate and
// the release summary must see that run finish before accepting another part.
type packageRuns map[string]*testRun

func (packages packageRuns) read(events io.Reader) (counts, error) {
	var total counts
	reader := bufio.NewReader(events)
	for {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			break
		}
		var e struct{ Package, Test, Action, ImportPath string }
		if err != nil || json.Unmarshal(line, &e) != nil {
			return counts{}, errors.New("invalid test event")
		}
		if e.Action == "build-output" && e.ImportPath != "" {
			continue
		}
		if e.Action == "build-fail" {
			// A failed build may not start a package at all.
			total.failed++
			return total, nil
		}
		if e.Package == "" {
			return counts{}, errors.New("event without package")
		}
		run := packages[e.Package]
		idle := run == nil || run.done
		switch {
		case e.Action == "start" && idle && e.Test == "":
			next := &testRun{parts: 1}
			if run != nil {
				if len(run.tests) == 0 {
					return counts{}, errors.New("empty package part")
				}
				next.tests = run.tests
				next.parts += run.parts
			}
			packages[e.Package] = next
		case e.Action == failed && e.Test == "" && idle:
			return counts{failed: 1}, nil
		case idle:
			return counts{}, errors.New("event outside a package run")
		case e.Action == "output":
			continue
		case e.Action == "pause", e.Action == "cont", e.Action == "attr", e.Action == "artifacts":
			if run.tests[e.Test] != "run" {
				return counts{}, errors.New("event without a running test")
			}
		case e.Test != "":
			if err := run.record(e.Test, e.Action); err != nil {
				return counts{}, err
			}
		case e.Action == passed || e.Action == failed || e.Action == "skip" && len(run.tests) == 0:
			// A panic can end a package before the test reports its failure.
			if e.Action == failed && run.counts.failed == 0 {
				run.counts.failed++
			}
			if e.Action != failed && (run.open != 0 || run.subFailed) {
				return counts{}, errors.New("unfinished test")
			}
			// A single package can have no matching tests. Every part of
			// a split package must contribute its own top-level results.
			if run.parts > 1 && run.counts == (counts{}) {
				return counts{}, errors.New("empty package part")
			}
			total.passed += run.counts.passed
			total.skipped += run.counts.skipped
			total.failed += run.counts.failed
			run.done = true
		default:
			return counts{}, errors.New("invalid package event")
		}
	}
	for _, run := range packages {
		if !run.done {
			return counts{}, errors.New("a package has no result")
		}
	}
	return total, nil
}

func countEvents(events io.Reader) (counts, error) {
	total, err := make(packageRuns).read(events)
	if err == nil && total.passed == 0 && total.failed == 0 {
		return counts{}, errors.New("no test passed")
	}
	return total, err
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
		// JSONL has no trailer. A cut after the last event of one package
		// otherwise looks like a complete run with fewer packages.
		size, err := readReport(dir, name+".size")
		if err != nil {
			return outcome{}, err
		}
		info, err := file.Stat()
		if err != nil || string(size) != fmt.Sprintln(info.Size()) {
			return outcome{}, fmt.Errorf("%s: incomplete event stream", name)
		}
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
		// The producer ends with uname -a and the checkout revision. Never
		// copy the machine name, build metadata or revision to the summary.
		lines := strings.Split(string(data), "\n")
		if len(lines) < 4 || lines[len(lines)-1] != "" || !revision.MatchString(lines[len(lines)-2]) {
			return outcome{}, fmt.Errorf("%s/engines.txt: incomplete report", directory)
		}
		fields := strings.Fields(lines[len(lines)-3])
		if len(fields) < 4 || fields[0] != "Linux" || !kernelRelease.MatchString(fields[2]) {
			return outcome{}, fmt.Errorf("%s/engines.txt: no kernel release", directory)
		}
		result.kernel = fields[2]
		return result, nil
	}
}

// hostSuite reads the verbose log of one integration host.
func hostSuite(name, platform string) func(string) (outcome, error) {
	expected := regexp.MustCompile("^(" + platform + ") [0-9]{1,2}([.][0-9]{1,2})?$")
	return func(dir string) (outcome, error) {
		data, err := readReport(dir, name)
		if err != nil {
			return outcome{}, err
		}
		invalid := fmt.Errorf("%s: invalid or incomplete integration log", name)
		var result outcome
		var run testRun
		var complete, covered bool
		for raw := range strings.Lines(string(data)) {
			line := strings.TrimSuffix(raw, "\n")
			switch {
			case complete:
				if covered || !coverageLine.MatchString(line) {
					return outcome{}, invalid
				}
				covered = true
			case strings.HasPrefix(line, "platform: "):
				if result.platform != "" {
					return outcome{}, invalid
				}
				result.platform = strings.TrimPrefix(line, "platform: ")
				if !expected.MatchString(result.platform) {
					return outcome{}, invalid
				}
			case strings.HasPrefix(line, "kernel: "):
				if result.platform == "" || result.kernel != "" {
					return outcome{}, invalid
				}
				result.kernel = strings.TrimPrefix(line, "kernel: ")
				if !kernelRelease.MatchString(result.kernel) {
					return outcome{}, invalid
				}
			case strings.HasPrefix(line, "=== RUN"):
				test, ok := strings.CutPrefix(line, "=== RUN   ")
				if !ok || test == "" || result.kernel == "" || run.record(test, "run") != nil {
					return outcome{}, invalid
				}
			case strings.HasPrefix(strings.TrimLeft(line, " "), "--- "):
				m := hostResult.FindStringSubmatch(line)
				if m == nil || run.record(m[2], strings.ToLower(m[1])) != nil {
					return outcome{}, invalid
				}
			case line == "PASS":
				complete = true
			case line == "FAIL":
				return outcome{verdict: failed}, nil
			}
		}
		if !covered || !bytes.HasSuffix(data, []byte("\n")) || run.open != 0 || run.subFailed || run.counts.passed+run.counts.failed == 0 {
			return outcome{}, invalid
		}
		result.counts = run.counts
		result.verdict = result.counts.verdict()
		return result, nil
	}
}

const cpanelReport = "dist/cpanel-release.json"

// cpanelWaiver returns a public description or an empty string after a pass.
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
	reason := strings.TrimSpace(report.Reason)
	switch {
	case report.Coverage == "present" && report.Checks == "passed" && report.Reason == "":
		return "", nil
	case report.Coverage == "absent" && report.Checks == "not run" && len(reason) >= 12 && reasonWords.MatchString(reason):
		if invalidReason.MatchString(reason) {
			return "", errors.New("waiver details require sanitisation")
		}
		if _, err := os.Stat(filepath.Join(dir, "dist/integ-cpanel.log")); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("waiver conflicts with cPanel integration evidence")
		}
		// The full operator explanation stays in the private job report.
		// Even a bare account or sample name can look like ordinary prose.
		switch reason {
		case "cPanel test server is down for maintenance":
			return "cPanel test server is down for maintenance", nil
		case "no licensed cPanel server available":
			return "no licensed cPanel server available", nil
		default:
			return "cPanel test server unavailable", nil
		}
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

// Each pinned analyzer emits one run, including an explicit results array
// on a clean scan. Only govulncheck accepts uncalled advisories.
func sarifGate(name, driver string) func(string) (outcome, error) {
	return func(dir string) (outcome, error) {
		data, err := readReport(dir, name)
		if err != nil {
			return outcome{}, err
		}
		var report struct {
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name string `json:"name"`
					} `json:"driver"`
				} `json:"tool"`
				Invocations []struct {
					ExecutionSuccessful bool `json:"executionSuccessful"`
				} `json:"invocations"`
				Results []struct {
					Level  string `json:"level"`
					RuleID string `json:"ruleId"`
				} `json:"results"`
			} `json:"runs"`
		}
		invalid := fmt.Errorf("%s: invalid report", name)
		if json.Unmarshal(data, &report) != nil || report.Version != "2.1.0" || len(report.Runs) != 1 {
			return outcome{}, invalid
		}
		run := report.Runs[0]
		if run.Tool.Driver.Name != driver || run.Results == nil {
			return outcome{}, invalid
		}
		for _, invocation := range run.Invocations {
			if !invocation.ExecutionSuccessful {
				return outcome{}, invalid
			}
		}
		for _, finding := range run.Results {
			if driver != "govulncheck" || finding.Level == "error" {
				return outcome{verdict: failed}, nil
			}
			if finding.RuleID == "" || (finding.Level != "warning" && finding.Level != "note") {
				return outcome{}, invalid
			}
		}
		return outcome{verdict: passed}, nil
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
		switch string(data) {
		case "PASS\n":
			return outcome{verdict: passed}, nil
		case "FAIL\n":
			return outcome{verdict: failed}, nil
		}
		return outcome{}, fmt.Errorf("%s: no result", name)
	}
}

// writeSummary renders the release's test results from the job reports below
// dir. The job log always gets the table. The files for publication are only
// written when every suite and gate passed or is waived.
func writeSummary(dir, output, release string, log io.Writer) error {
	if !releaseVersion.MatchString(release) {
		return errors.New("invalid release version")
	}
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
		line += fmt.Sprintf(" Waived: cPanel (%s).", waiver)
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
	running := make(map[string]map[string]bool)
	report := func(key source, reason string) error {
		_, err := io.WriteString(log, strings.Join(output[key], ""))
		delete(output, key)
		if err == nil && reason != "" {
			_, err = fmt.Fprintln(log, strings.TrimSpace(reason+" "+key.pkg+" "+key.test))
		}
		return err
	}
	// A killed test may have only a package failure, or no final event at
	// all. Report it before the next part reuses the same package name.
	unfinished := func(pkg string, cut bool) error {
		tests := running[pkg]
		if cut && (len(tests) == 0 || len(output[source{pkg, ""}]) != 0) {
			tests[""] = true
		}
		for _, test := range slices.Sorted(maps.Keys(tests)) {
			if err := report(source{pkg, test}, "INCOMPLETE"); err != nil {
				return err
			}
		}
		delete(running, pkg)
		return nil
	}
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
			case "start":
				if running[key.pkg] != nil {
					err = unfinished(key.pkg, true)
				}
				running[key.pkg] = make(map[string]bool)
			case "run":
				if tests := running[key.pkg]; tests != nil {
					tests[key.test] = true
				}
			case "output", "build-output":
				output[key] = append(output[key], event.Output)
				output[key] = output[key][max(0, len(output[key])-failureLines):]
			case "build-fail":
				err = report(key, "")
			case "pass", "skip", "fail":
				if key.test == "" {
					if finishErr := unfinished(key.pkg, false); finishErr != nil {
						return finishErr
					}
				} else {
					delete(running[key.pkg], key.test)
				}
				if event.Action == "fail" {
					err = report(key, "FAILED")
				} else {
					delete(output, key)
				}
			}
		}
		if err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			for _, pkg := range slices.Sorted(maps.Keys(running)) {
				if err := unfinished(pkg, true); err != nil {
					return err
				}
			}
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
