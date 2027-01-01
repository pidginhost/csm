package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// events renders one completed package with the given top-level results.
func events(pkg string, actions ...string) string {
	var out strings.Builder
	out.WriteString(`{"Action":"start","Package":"` + pkg + `"}` + "\n")
	final := "pass"
	for i, action := range actions {
		name := "Test" + string(rune('A'+i))
		out.WriteString(`{"Action":"run","Package":"` + pkg + `","Test":"` + name + `"}` + "\n")
		out.WriteString(`{"Action":"run","Package":"` + pkg + `","Test":"` + name + `/private-sample-case"}` + "\n")
		out.WriteString(`{"Action":"` + action + `","Package":"` + pkg + `","Test":"` + name + `/private-sample-case"}` + "\n")
		out.WriteString(`{"Action":"` + action + `","Package":"` + pkg + `","Test":"` + name + `"}` + "\n")
		if action == "fail" {
			final = "fail"
		}
	}
	out.WriteString(`{"Action":"` + final + `","Package":"` + pkg + `"}` + "\n")
	return out.String()
}

const (
	cleanSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[]}]}`
	coverage   = `{"cpanel_coverage":"present","package_checks":"passed","server":"91","snapshot":"fixture"}`
	waiver     = `{"cpanel_coverage":"absent","reason":"cPanel test server is down for maintenance","package_checks":"not run"}`
)

func hostLog(platform, kernel string) string {
	return "remote banner\nplatform: " + platform + "\nkernel: " + kernel + "\n" +
		"=== RUN   TestOne\n    one_test.go:1: host detail\n=== RUN   TestOne/case\n--- PASS: TestOne (0.00s)\n    --- PASS: TestOne/case (0.00s)\n" +
		"=== RUN   TestTwo\n--- SKIP: TestTwo (0.00s)\nPASS\ncoverage: 5.5% of statements in ./internal/...\n"
}

// passingReports holds every report a release pipeline keeps, all clean.
func passingReports() map[string]string {
	inventory := `[{"Package":"pkg","Name":"TestA"}]`
	reports := map[string]string{
		"gate-results/unit.jsonl":                         events("first", "pass", "pass", "skip") + events("second", "pass"),
		"production-results/portable/tests.jsonl":         events("pkg", "pass", "skip"),
		"production-results/portable/inventory.json":      inventory,
		"production-results/portable/queue-required.json": inventory,
		"production-results/kernel/tests.jsonl":           events("pkg", "pass"),
		"production-results/kernel/inventory.json":        inventory,
		"production-results/kernel/queue-required.json":   inventory,
		"production-results/kernel/engines.txt":           "go version go1.27.5 linux/amd64\nCPUs 8\nLinux build-host 5.14.0-611.49.2.el9_7.x86_64 #1 SMP x86_64 GNU/Linux\n" + strings.Repeat("a", 40) + "\n",
		"corpus-results/tests.jsonl":                      events("corpus", "pass"),
		"attack-corpus-results/tests.jsonl":               events("attack", "pass", "pass"),
		"dist/integ-alma9.log":                            hostLog("almalinux 9.7", "5.14.0-611.49.2.el9_7.x86_64"),
		"dist/integ-ubuntu24.log":                         hostLog("ubuntu 24.04", "6.8.0-90-generic"),
		"dist/integ-cpanel.log":                           hostLog("almalinux 8.10", "4.18.0-553.186.1.el8_10.x86_64"),
		"dist/cpanel-release.json":                        coverage,
		".cache/systemd-account-roots/result":             "PASS\n",
		"gate-results/fedora-rpm.txt":                     "PASS\n",
		"gate-results/lint.sarif":                         strings.Replace(cleanSARIF, "gosec", "golangci-lint", 1),
		"gate-results/lint-tagged.sarif":                  strings.Replace(cleanSARIF, "gosec", "golangci-lint", 1),
		"gosec.sarif":                                     cleanSARIF,
		"gate-results/gosec-tagged.sarif":                 cleanSARIF,
		"gate-results/govulncheck.sarif":                  strings.Replace(cleanSARIF, "gosec", "govulncheck", 1),
		"gate-results/coverage-total.txt":                 "total:\t\t\t\t(statements)\t\t80.5%\n",
		"gate-results/fixtures.txt":                       "282 fixture file(s) checked; no disallowed IPv4 literals.\n4000 file(s) scanned for private terms; none found.\n",
		"gate-results/promtool.txt":                       "Checking docs/src/examples/prometheus-scrape.yml\n SUCCESS: docs/src/examples/prometheus-scrape.yml is valid prometheus config file syntax\n\n",
		"gate-results/parsers.txt":                        "Parser inventory: 900 parsers, 500 reached by their fuzz target.\n",
	}
	for name, content := range reports {
		if strings.HasSuffix(name, ".jsonl") {
			reports[name+".size"] = fmt.Sprintln(len(content))
		}
	}
	return reports
}

// summarize writes the reports to a scratch directory and returns what the job
// log and the two published files hold.
func summarize(t *testing.T, reports map[string]string) (log, text, line string, err error) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range reports {
		path := filepath.Join(dir, name)
		if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr != nil {
			t.Fatal(mkErr)
		}
		if writeErr := os.WriteFile(path, []byte(content), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	output := filepath.Join(dir, "release-summary")
	var out bytes.Buffer
	err = writeSummary(dir, output, "v9.0.0", &out)
	read := func(name string) string {
		data, readErr := os.ReadFile(filepath.Join(output, name))
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Fatal(readErr)
		}
		return string(data)
	}
	return out.String(), read("test-summary.txt"), read("test-summary-line.txt"), err
}

func TestSummaryListsSuitesGatesPlatformsAndCounts(t *testing.T) {
	log, text, line, err := summarize(t, passingReports())
	if err != nil {
		t.Fatalf("clean reports refused: %v\n%s", err, log)
	}
	const wantText = `CSM v9.0.0 test results

SUITE                      RESULT  PASSED  SKIPPED  FAILED  PLATFORM        KERNEL
Unit tests                 pass    3       1        0       container       -
Unit tests, shipped build  pass    1       1        0       container       -
Kernel tests               pass    1       0        0       container       5.14.0-611.49.2.el9_7.x86_64
Clean application corpus   pass    1       0        0       container       -
Attack replay corpus       pass    2       0        0       container       -
Integration, AlmaLinux     pass    1       1        0       almalinux 9.7   5.14.0-611.49.2.el9_7.x86_64
Integration, Ubuntu        pass    1       1        0       ubuntu 24.04    6.8.0-90-generic
Integration, cPanel        pass    1       1        0       almalinux 8.10  4.18.0-553.186.1.el8_10.x86_64

GATE                                RESULT
cPanel package install and upgrade  pass
Fedora RPM install and removal      pass
Packaged service under systemd      pass
Unit tests with coverage            pass
Lint                                pass
Lint, all build tags                pass
Security analysis                   pass
Security analysis, shipped build    pass
Known vulnerabilities               pass
Fixture privacy                     pass
Prometheus example                  pass
Parser fuzz targets                 pass

Waivers: none
`
	if text != wantText {
		t.Errorf("summary:\n%s\nwant:\n%s", text, wantText)
	}
	if log != text {
		t.Errorf("the job log shows a different summary:\n%s", log)
	}
	const wantLine = "Test results: 8 suites and 12 gates passed, with 11 tests passed and 5 skipped. " +
		"Platforms: almalinux 9.7, ubuntu 24.04, almalinux 8.10. " +
		"Kernels: 5.14.0-611.49.2.el9_7.x86_64, 6.8.0-90-generic, 4.18.0-553.186.1.el8_10.x86_64.\n"
	if line != wantLine {
		t.Errorf("line = %q\nwant   %q", line, wantLine)
	}
}

// Integration records the reason when the licensed test server is
// unavailable. The release must show it and count nothing as passed there.
func TestSummaryShowsTheWaiverWithItsReason(t *testing.T) {
	reports := passingReports()
	reports["dist/cpanel-release.json"] = waiver
	delete(reports, "dist/integ-cpanel.log")
	log, text, line, err := summarize(t, reports)
	if err != nil {
		t.Fatalf("recorded waiver refused: %v\n%s", err, log)
	}
	for _, want := range []string{
		"Integration, cPanel        waived  -       -        -       -              -\n",
		"cPanel package install and upgrade  waived\n",
		"Waivers: cPanel: cPanel test server is down for maintenance\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("summary misses %q:\n%s", want, text)
		}
	}
	// GitHub renders the line as Markdown, so the reason must not add markup.
	for _, want := range []string{"7 suites and 11 gates passed", "Waived: cPanel (cPanel test server is down for maintenance)."} {
		if !strings.Contains(line, want) {
			t.Errorf("line misses %q: %s", want, line)
		}
	}
	if strings.Contains(line, "8.10") || strings.Contains(line, "4.18") {
		t.Errorf("line claims a platform that did not run: %s", line)
	}

	reports["dist/cpanel-release.json"] = `{"cpanel_coverage":"absent","package_checks":"not run","reason":" "}`
	if _, _, _, err := summarize(t, reports); err == nil {
		t.Error("a waiver without a reason was published")
	}
}

func TestSummaryRefusesMissingAndUnreadableReports(t *testing.T) {
	for name := range passingReports() {
		for label, content := range map[string]string{"absent": "", "empty": "", "unparsable": "not a report\n"} {
			t.Run(name+"/"+label, func(t *testing.T) {
				reports := passingReports()
				reports[name] = content
				if label == "absent" {
					delete(reports, name)
				}
				log, text, line, err := summarize(t, reports)
				if err == nil {
					t.Fatalf("release accepted without a usable report:\n%s", log)
				}
				if !strings.Contains(log, " missing") {
					t.Errorf("report does not read as missing:\n%s", log)
				}
				if text != "" || line != "" {
					t.Error("an incomplete summary was written for publication")
				}
			})
		}
	}
}

func TestSummaryRefusesFailedAndIncompleteResults(t *testing.T) {
	truncated := events("pkg", "pass")
	truncated = truncated[:strings.LastIndex(strings.TrimSpace(truncated), "\n")+1]
	for _, tc := range []struct{ label, report, content, want string }{
		{"failed test", "gate-results/unit.jsonl", events("pkg", "pass", "fail"), "fail"},
		{"package that does not build", "gate-results/unit.jsonl", events("ok", "pass") + `{"Action":"fail","Package":"broken"}` + "\n", "fail"},
		{"package without a verdict", "gate-results/unit.jsonl", events("ok", "pass") + truncated, "missing"},
		{"nothing ran", "gate-results/unit.jsonl", events("pkg"), "missing"},
		{"everything skipped", "attack-corpus-results/tests.jsonl", events("pkg", "skip"), "missing"},
		{"required kernel test skipped", "production-results/kernel/tests.jsonl", events("pkg", "skip", "pass"), "missing"},
		{"selected test not run", "production-results/portable/inventory.json", `[{"Package":"pkg","Name":"TestGone"}]`, "missing"},
		{"failed host test", "dist/integ-alma9.log", strings.Replace(hostLog("almalinux 9.7", "5.14.0"), "--- PASS: TestOne (", "--- FAIL: TestOne (", 1), "fail"},
		{"host suite cut short", "dist/integ-alma9.log", strings.Replace(hostLog("almalinux 9.7", "5.14.0"), "\nPASS\n", "\n", 1), "missing"},
		{"host suite panicked", "dist/integ-alma9.log", strings.Replace(hostLog("almalinux 9.7", "5.14.0"), "\nPASS\n", "\nFAIL\n", 1), "fail"},
		{"host without a kernel", "dist/integ-alma9.log", hostLog("almalinux 9.7", ""), "missing"},
		{"host with an odd platform", "dist/integ-alma9.log", hostLog("server1.example.com", "5.14.0"), "missing"},
		{"kernel line with an odd release", "production-results/kernel/engines.txt", "Linux build-host server1.example.com #1\n", "missing"},
		{"analyser finding", "gosec.sarif", strings.Replace(cleanSARIF, `"results":[]`, `"results":[{"ruleId":"G101","level":"note"}]`, 1), "fail"},
		{"called vulnerability", "gate-results/govulncheck.sarif", strings.Replace(passingReports()["gate-results/govulncheck.sarif"], `"results":[]`, `"results":[{"level":"error"}]`, 1), "fail"},
		{"analyser without results", "gosec.sarif", strings.Replace(cleanSARIF, `,"results":[]`, "", 1), "missing"},
		{"analyser without runs", "gosec.sarif", `{"version":"2.1.0","runs":[]}`, "missing"},
		{"Fedora RPM failed", "gate-results/fedora-rpm.txt", "FAIL\n", "fail"},
		{"service failed", ".cache/systemd-account-roots/result", "FAIL\n", "fail"},
		{"service not run", ".cache/systemd-account-roots/result", "NOT RUN\n", "missing"},
		{"private-term scan skipped", "gate-results/fixtures.txt", "282 fixture file(s) checked; no disallowed IPv4 literals.\nprivate-term scan skipped: no terms file\n", "missing"},
		{"package checks failed", "dist/cpanel-release.json", strings.Replace(coverage, "passed", "failed", 1), "missing"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			reports := passingReports()
			reports[tc.report] = tc.content
			if strings.HasSuffix(tc.report, ".jsonl") {
				reports[tc.report+".size"] = fmt.Sprintln(len(tc.content))
			}
			log, text, line, err := summarize(t, reports)
			if err == nil || text != "" || line != "" {
				t.Fatalf("release accepted: err=%v\n%s", err, log)
			}
			if !strings.Contains(log, " "+tc.want) {
				t.Errorf("result does not read as %q:\n%s", tc.want, log)
			}
		})
	}
}

// govulncheck lists advisories for code CSM never calls as warnings and notes.
// Its own gate passes on those.
func TestSummaryAcceptsUncalledVulnerabilities(t *testing.T) {
	reports := passingReports()
	reports["gate-results/govulncheck.sarif"] = strings.Replace(reports["gate-results/govulncheck.sarif"], `"results":[]`, `"results":[{"ruleId":"A","level":"note"},{"ruleId":"B","level":"warning"}]`, 1)
	if log, _, _, err := summarize(t, reports); err != nil {
		t.Fatalf("uncalled advisories block the release: %v\n%s", err, log)
	}
}

// Attack corpus tests are named after private samples, and uname names the
// build host. Neither may reach the published text, the job log or an error.
func TestSummaryNamesNoTestSampleOrHost(t *testing.T) {
	for _, action := range []string{"pass", "fail"} {
		reports := passingReports()
		reports["attack-corpus-results/tests.jsonl"] = events("attack", "pass", action)
		reports["attack-corpus-results/tests.jsonl.size"] = fmt.Sprintln(len(reports["attack-corpus-results/tests.jsonl"]))
		log, text, line, err := summarize(t, reports)
		if (err == nil) != (action == "pass") {
			t.Fatalf("%s: err=%v", action, err)
		}
		all := log + text + line
		if err != nil {
			all += err.Error()
		}
		for _, private := range []string{"private-sample-case", "TestB", "build-host", "remote banner", "fixture\"", "host detail"} {
			if strings.Contains(all, private) {
				t.Errorf("%s: %q was published:\n%s", action, private, all)
			}
		}
	}
}

// The job log caps out below the size of the event stream, so it gets the
// failures only, with everything needed to read them.
func TestFailuresPrintsOnlyWhatFailed(t *testing.T) {
	const stream = `{"Action":"start","Package":"good"}
{"Action":"output","Package":"good","Test":"TestGood","Output":"quiet detail\n"}
{"Action":"pass","Package":"good","Test":"TestGood"}
{"Action":"output","Package":"good","Output":"ok good\n"}
{"Action":"pass","Package":"good"}
{"ImportPath":"broken","Action":"build-output","Output":"broken.go:3: undefined: x\n"}
{"ImportPath":"broken","Action":"build-fail"}
plain text from the toolchain
{"Action":"output","Package":"bad","Test":"TestBad","Output":"    bad_test.go:9: wrong value\n"}
{"Action":"fail","Package":"bad","Test":"TestBad"}
{"Action":"output","Package":"bad","Output":"panic: outside a test\n"}
{"Action":"fail","Package":"bad"}
`
	var out strings.Builder
	if err := printFailures(strings.NewReader(stream), &out); err != nil {
		t.Fatal(err)
	}
	const want = `broken.go:3: undefined: x
plain text from the toolchain
    bad_test.go:9: wrong value
FAILED bad TestBad
panic: outside a test
FAILED bad
`
	if out.String() != want {
		t.Errorf("failures:\n%s\nwant:\n%s", out.String(), want)
	}

	// One runaway test must not push the others out of the log.
	long := strings.Repeat(`{"Action":"output","Package":"p","Test":"T","Output":"line\n"}`+"\n", 5000)
	out.Reset()
	if err := printFailures(strings.NewReader(long+`{"Action":"fail","Package":"p","Test":"T"}`), &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out.String(), "line\n"); got != failureLines {
		t.Errorf("printed %d lines of one test, want %d", got, failureLines)
	}
	if err := printFailures(io.MultiReader(strings.NewReader("{"), errorReader{}), io.Discard); err == nil {
		t.Error("a read error was hidden")
	}
}

func TestFailuresReportsInterruptedPartsSeparately(t *testing.T) {
	const cut = `{"Action":"start","Package":"pkg"}
{"Action":"run","Package":"pkg","Test":"TestCut"}
{"Action":"output","Package":"pkg","Test":"TestCut","Output":"last detail\n"}
`
	for name, stream := range map[string]string{
		"first":  cut + events("pkg", "pass"),
		"second": events("pkg", "pass") + cut,
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			if err := printFailures(strings.NewReader(stream), &out); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != "last detail\nINCOMPLETE pkg TestCut\n" {
				t.Fatalf("interrupted test output = %q", got)
			}
		})
	}
	var out strings.Builder
	if err := printFailures(strings.NewReader(cut+`{"Action":"fail","Package":"pkg"}`+"\n"+events("pkg", "pass")), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "last detail\nINCOMPLETE pkg TestCut\nFAILED pkg\n" {
		t.Fatalf("killed package output = %q", got)
	}
	out.Reset()
	if err := printFailures(strings.NewReader(cut+`{"Action":"output","Package":"pkg","Output":"package detail\n"}`+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "package detail\nINCOMPLETE pkg\nlast detail\nINCOMPLETE pkg TestCut\n" {
		t.Fatalf("interrupted package output = %q", got)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSummaryRejectsInconsistentReports(t *testing.T) {
	good := passingReports()
	const host = "dist/integ-alma9.log"
	const unit = "gate-results/unit.jsonl"
	const total = "gate-results/coverage-total.txt"
	replaceHost := func(old, next string) string { return strings.Replace(good[host], old, next, 1) }
	for _, tc := range []struct{ label, name, bad string }{
		{"cut at package boundary", unit, events("first", "pass", "pass", "skip")},
		{"coverage over 100 percent", total, "total:\t(statements)\t100.1%\n"},
		{"coverage with extra digits", total, "total:\t(statements)\t080.5%\n"},
		{"truncated coverage total", total, strings.TrimSuffix(good[total], "\n")},
		{"duplicate coverage total", total, good[total] + good[total]},
		{"host retry", host, replaceHost("TestTwo", "TestOne")},
		{"host retry after skip", host, replaceHost("\nPASS\n", "\n=== RUN   TestTwo\n--- PASS: TestTwo (0.01s)\nPASS\n")},
		{"host unfinished", host, replaceHost("--- SKIP: TestTwo (0.00s)", "")},
		{"host malformed", host, replaceHost("--- PASS: TestOne (0.00s)", "--- PASS: junk")},
		{"host trailing run", host, good[host] + "=== RUN   TestThree\n"},
		{"host truncated coverage", host, strings.TrimSuffix(good[host], "...\n")},
		{"host address", host, replaceHost("5.14.0-611.49.2.el9_7.x86_64", "192.0.2.1")},
		{"host suffix", host, replaceHost("x86_64", "x86_64.example.invalid")},
		{"platform name", host, replaceHost("almalinux", "privateaccount")},
		{"platform mismatch", host, replaceHost("almalinux 9.7", "ubuntu 24.04")},
		{"kernel truncated", "production-results/kernel/engines.txt", strings.TrimSuffix(good["production-results/kernel/engines.txt"], strings.Repeat("a", 40)+"\n")},
		{"empty requirements", "production-results/kernel/queue-required.json", "[]"},
		{"null requirements", "production-results/portable/queue-required.json", "null"},
		{"duplicate status", cpanelReport, strings.Replace(coverage, `"package_checks":`, `"package_checks":"failed","package_checks":`, 1)},
		{"duplicate results", "gosec.sarif", strings.Replace(cleanSARIF, `"results":[]`, `"results":[{"level":"error"}],"results":[]`, 1)},
		{"waiver with host results", cpanelReport, waiver},
		{"inconsistent waiver", cpanelReport, strings.Replace(waiver, "not run", "failed", 1)},
		{"partial privacy check", "gate-results/fixtures.txt", "4 file(s) scanned for private terms; none found.\n"},
		{"contradictory privacy check", "gate-results/fixtures.txt", good["gate-results/fixtures.txt"] + "FAIL\n"},
		{"two promtool results", "gate-results/promtool.txt", good["gate-results/promtool.txt"] + " FAILED\n"},
		{"parsers listed but not reached", "gate-results/parsers.txt", "Parser inventory: 900 parsers, 500 with a fuzz target.\n"},
		{"partial sarif", "gosec.sarif", `{"runs":[{"results":[]}]}`},
		{"wrong tool", "gosec.sarif", good["gate-results/lint.sarif"]},
		{"failed invocation", "gosec.sarif", strings.Replace(cleanSARIF, `"results":[]`, `"invocations":[{"executionSuccessful":false}],"results":[]`, 1)},
		{"invalid advisory", "gate-results/govulncheck.sarif", strings.Replace(good["gate-results/govulncheck.sarif"], `"results":[]`, `"results":[{}]`, 1)},
	} {
		t.Run(tc.label, func(t *testing.T) {
			reports := passingReports()
			reports[tc.name] = tc.bad
			if tc.label == "inconsistent waiver" {
				delete(reports, "dist/integ-cpanel.log")
			}
			if _, text, line, err := summarize(t, reports); err == nil || text != "" || line != "" {
				t.Fatal("invalid report produced public results")
			}
		})
	}
}

func TestSummaryAcceptsCoverageEndpoints(t *testing.T) {
	for _, percent := range []string{"0.0", "9.9", "10.0", "99.9", "100.0"} {
		reports := passingReports()
		reports["gate-results/coverage-total.txt"] = "total:\t\t(statements)\t" + percent + "%\n"
		if _, _, _, err := summarize(t, reports); err != nil {
			t.Errorf("coverage %s%% rejected: %v", percent, err)
		}
	}
}

func TestCountEventsRequiresCompleteUniqueTests(t *testing.T) {
	ok := events("pkg", "pass", "skip")
	for label, stream := range map[string]string{
		"duplicate action":        strings.Replace(ok, `"Action":"pass"`, `"Action":"skip","Action":"pass"`, 1),
		"duplicate final outcome": strings.Replace(ok, `"Action":"pass","Package":"pkg","Test":"TestA"`, `"Action":"skip","Action":"pass","Package":"pkg","Test":"TestA"`, 1),
		"unmatched pause":         strings.Replace(ok, "\n", "\n"+`{"Action":"pause","Package":"pkg","Test":"TestMissing"}`+"\n", 1),
		"retry":                   ok + ok,
		"skip then pass":          strings.ReplaceAll(events("pkg", "skip", "pass"), "TestB", "TestA"),
		"no package start":        strings.SplitN(ok, "\n", 2)[1],
		"unfinished test":         strings.Replace(ok, `{"Action":"skip","Package":"pkg","Test":"TestB"}`, "", 1),
		"missing test start":      strings.Replace(ok, `{"Action":"run","Package":"pkg","Test":"TestA"}`, "", 1),
		"test after package":      ok + `{"Action":"run","Package":"pkg","Test":"TestA/case"}` + "\n",
		"missing package":         ok + "{}\n",
		"invalid build":           ok + `{"Action":"build-fail","ImportPath":"p"}` + "\n",
		"unknown action":          strings.Replace(ok, `"skip"`, `"other"`, 1),
		"subtest failed":          strings.Replace(ok, `"skip"`, `"fail"`, 1),
		"unterminated":            strings.TrimSpace(ok),
	} {
		t.Run(label, func(t *testing.T) {
			if result, err := countEvents(strings.NewReader(stream)); err == nil && result.failed == 0 {
				t.Fatalf("invalid events passed with %+v", result)
			}
		})
	}
}

// The production job runs internal/checks in two processes, each with its own
// share of the tests.
func TestCountEventsAddsThePartsOfAPackage(t *testing.T) {
	first := events("pkg", "pass", "skip")
	second := strings.NewReplacer("TestA", "TestC", "TestB", "TestD").Replace(events("pkg", "pass", "pass"))
	got, err := countEvents(strings.NewReader(first + events("other", "pass") + second))
	if err != nil || got != (counts{passed: 4, skipped: 1}) {
		t.Fatalf("counts = %+v, error = %v", got, err)
	}
	for label, stream := range map[string]string{
		"test in both parts":  first + events("pkg", "pass"),
		"empty first part":    events("pkg") + second,
		"empty second part":   first + events("pkg"),
		"skipped first part":  strings.Replace(events("pkg"), `"pass"`, `"skip"`, 1) + second,
		"overlapping parts":   strings.SplitN(first, "\n", 2)[0] + "\n" + second,
		"second part cut":     first + second[:strings.LastIndex(strings.TrimSpace(second), "\n")+1],
		"result without part": first + `{"Action":"pass","Package":"pkg"}` + "\n",
	} {
		if result, err := countEvents(strings.NewReader(stream)); err == nil {
			t.Errorf("%s: passed with %+v", label, result)
		}
	}
	failedPart := strings.NewReplacer("TestA", "TestC").Replace(events("pkg", "fail"))
	if got, err := countEvents(strings.NewReader(failedPart + first)); err != nil || got.failed != 1 {
		t.Errorf("failed first part: counts = %+v, error = %v", got, err)
	}
}

func TestSummaryRequiresBothPartsEvenWithMatchingSize(t *testing.T) {
	const root = "production-results/portable/"
	first := events("pkg", "pass")
	second := strings.ReplaceAll(first, "TestA", "TestB")
	reportsFor := func(stream string) map[string]string {
		reports := passingReports()
		reports[root+"inventory.json"] = `[{"Package":"pkg","Name":"TestA","Parts":2},{"Package":"pkg","Name":"TestB","Parts":2}]`
		reports[root+"tests.jsonl"] = stream
		reports[root+"tests.jsonl.size"] = fmt.Sprintln(len(stream))
		return reports
	}
	if _, text, line, err := summarize(t, reportsFor(first+second)); err != nil || text == "" || line == "" {
		t.Fatalf("valid split was rejected: %v", err)
	}
	for name, stream := range map[string]string{
		"first absent":     second,
		"second absent":    first,
		"first cut":        first[:strings.LastIndex(strings.TrimSpace(first), "\n")+1] + second,
		"second cut":       first + second[:strings.LastIndex(strings.TrimSpace(second), "\n")+1],
		"empty part":       first + second + events("pkg"),
		"missing boundary": events("pkg", "pass", "pass"),
		"extra run":        first + second + strings.ReplaceAll(first, "TestA", "TestC"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, text, line, err := summarize(t, reportsFor(stream)); err == nil || text != "" || line != "" {
				t.Fatal("incomplete parts produced a public summary")
			}
		})
	}
}

func TestSummaryProtectsPrivateWaiverDetails(t *testing.T) {
	for _, detail := range []string{"privateaccount", "private-sample-case", "2001:db8::1", "192.0.2.1", "host.example.invalid", "/private", strings.Repeat("a", 64), "[link](file)", "<b>maintenance</b>"} {
		reports := passingReports()
		delete(reports, "dist/integ-cpanel.log")
		reports[cpanelReport] = strings.Replace(waiver, "maintenance", detail, 1)
		log, text, line, err := summarize(t, reports)
		if detail == "privateaccount" && (err != nil || !strings.Contains(text, "Waivers: cPanel: cPanel test server unavailable") || !strings.Contains(line, "Waived: cPanel (cPanel test server unavailable)")) {
			t.Fatal("a valid private reason must yield a fixed public waiver")
		}
		if strings.Contains(log+text+line+fmt.Sprint(err), detail) {
			t.Error("waiver detail escaped into output")
		}
	}
}

func TestSummaryRejectsNonVersionTag(t *testing.T) {
	var log bytes.Buffer
	if err := writeSummary(t.TempDir(), t.TempDir(), "v1.2.3/privateaccount", &log); err == nil || strings.Contains(log.String(), "privateaccount") {
		t.Fatal("unsafe tag echoed in summary")
	}
}

func TestCountEventsKeepsTopLevelFailureCounts(t *testing.T) {
	stream := events("pkg", "pass", "fail", "skip", "fail")
	got, err := countEvents(strings.NewReader(stream))
	if err != nil || got != (counts{passed: 1, failed: 2, skipped: 1}) {
		t.Fatalf("counts = %+v, error = %v", got, err)
	}
}

func TestSummaryAcceptsDebianKernelRunner(t *testing.T) {
	reports := passingReports()
	const path = "production-results/kernel/engines.txt"
	const kernel = "6.12.57+deb13-amd64"
	reports[path] = strings.Replace(reports[path], "5.14.0-611.49.2.el9_7.x86_64", kernel, 1)
	if _, text, line, err := summarize(t, reports); err != nil || !strings.Contains(text, kernel) || !strings.Contains(line, kernel) {
		t.Fatalf("kernel runner report rejected: %v", err)
	}
}

func TestKernelReleaseNames(t *testing.T) {
	for _, name := range []string{
		"4.18.0-553.el8_10.x86_64",
		"4.18.0-553.5.1.lve.el8.x86_64",
		"5.14.0-611.49.2.el9_7.x86_64",
		"6.8.0-90-generic",
		"6.8.0-1031-kvm",
		"6.12.57+deb13-amd64",
	} {
		if !kernelRelease.MatchString(name) {
			t.Errorf("%s: a distribution kernel must not block a release", name)
		}
	}
	for _, name := range []string{
		"6.8.0-90-generic-host1",
		"6.8.0-host1",
		"5.14.0-611.host1.el9_7.x86_64",
		"6.8.0-g0123456789ab",
		"192.0.2.10",
	} {
		if kernelRelease.MatchString(name) {
			t.Errorf("%s: a local suffix can name a host and must not be published", name)
		}
	}
}
