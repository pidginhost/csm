//go:build linux

package daemon

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/yara"
)

// excludingYARABackend matches EVIL_MARKER_A unless CLEAN_MARKER is in view.
type excludingYARABackend struct{ matchingFanotifyYARABackend }

func (excludingYARABackend) ScanBytesChecked(data []byte) ([]yara.Match, error) {
	if !bytes.Contains(data, []byte("EVIL_MARKER_A")) || bytes.Contains(data, []byte("CLEAN_MARKER")) {
		return nil, nil
	}
	return []yara.Match{{RuleName: "test_excluding"}}, nil
}

const excludingRule = `
version: 1
rules:
  - name: test_excluding
    severity: high
    category: obfuscation
    file_types: [".php", ".html", ".pl", ".htaccess", ".ini"]
    patterns: ["EVIL_MARKER_A"]
    exclude_patterns: ["CLEAN_MARKER"]
    min_match: 1
`

// Realtime reads the start of a file. A rule exclusion past that part was not
// seen at detection, so it must not clear the finding at the re-check either.
func TestRecheckJudgesThePartRealtimeJudged(t *testing.T) {
	useRealtimeRules(t, excludingRule)
	previous := yara.Active()
	yara.SetActive(excludingYARABackend{})
	t.Cleanup(func() { yara.SetActive(previous) })
	php := "<?php echo 'EVIL_MARKER_A'; ?>"
	for label, tc := range map[string]struct {
		htaccess, name, body string
		excludedAt           int
	}{
		"plain php":   {"", "x.php", php, 33000},
		"mapped html": {phpHandlerFor(".html"), "x.html", php, 33000},
		"mapped page": {phpHandlerFor(".html"), "x.html", strings.Repeat(" ", 17000) + "EVIL_MARKER_A", 33000},
		"page":        {"", "x.html", `<form><input type="email">EVIL_MARKER_A</form>`, 17000},
		"cgi":         {"", "x.pl", "#!/usr/bin/perl\n# EVIL_MARKER_A\n", 33000},
	} {
		t.Run(label, func(t *testing.T) {
			body := tc.body + strings.Repeat(" ", tc.excludedAt-len(tc.body)) + "CLEAN_MARKER"
			if label == "mapped page" {
				body += php // PHP past the scanned part leaves the page rules in charge
			}
			found := ruleFindings(t, tc.htaccess, tc.name, []byte(body))
			for _, f := range found {
				if res := recheckFinding(t, f); !res.Checked || res.Resolved || res.Demote {
					t.Errorf("%s: %+v, want the untouched file still flagged", f.Check, res)
				}
			}
			// Text added after the detection clears nothing either.
			appendToFile(t, found[0].FilePath, "\nCLEAN_MARKER\n")
			for _, f := range found {
				if res := recheckFinding(t, f); !res.Checked || res.Resolved || res.Demote {
					t.Errorf("%s: %+v, want the grown file still flagged", f.Check, res)
				}
			}
		})
	}
}

// The parts must not keep a finding none of the current rules raises.
func TestRecheckClearsLargeFileWhenItsRuleIsGone(t *testing.T) {
	useRealtimeRules(t, excludingRule)
	previous := yara.Active()
	yara.SetActive(excludingYARABackend{})
	t.Cleanup(func() { yara.SetActive(previous) })
	found := ruleFindings(t, "", "x.php", []byte("<?php echo 'EVIL_MARKER_A'; ?>"+strings.Repeat(" ", 50000)))
	useRealtimeRules(t, strings.ReplaceAll(excludingRule, "EVIL_MARKER_A", "EVIL_MARKER_B"))
	yara.SetActive(cleanYARABackend{})
	for _, f := range found {
		if res := recheckFinding(t, f); !res.Checked || !res.Resolved {
			t.Errorf("%s: %+v, want the outdated finding resolved", f.Check, res)
		}
	}
}

type cleanYARABackend struct{ matchingFanotifyYARABackend }

func (cleanYARABackend) ScanBytesChecked([]byte) ([]yara.Match, error) { return nil, nil }

// ruleFindings returns the finding of each rule engine for a new file.
func ruleFindings(t *testing.T, htaccess, name string, body []byte) []alert.Finding {
	t.Helper()
	var found []alert.Finding
	for _, f := range analyzeMappedFindings(t, htaccess, name, 0o644, body) {
		if f.Check == "signature_match_realtime" || f.Check == "yara_match_realtime" {
			found = append(found, f)
		}
	}
	if len(found) != 2 {
		t.Fatalf("findings = %+v, want one from each rule engine", found)
	}
	return found
}

func appendToFile(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// A rule's size limit is about the file, not about the part realtime read.
func TestRuleSizeLimitCountsTheWholePageOrScript(t *testing.T) {
	useRealtimeRules(t, strings.Replace(excludingRule, "min_match: 1", "max_file_bytes: 40000\n    min_match: 1", 1))
	for name, body := range map[string]string{
		"x.html": `<form><input type="email">EVIL_MARKER_A</form>`,
		"x.pl":   "#!/usr/bin/perl\n# EVIL_MARKER_A\n",
	} {
		for size, want := range map[int]int{39000: 1, 41000: 0} {
			found := analyzeMappedFindings(t, "", name, 0o644, []byte(body+strings.Repeat(" ", size-len(body))))
			if len(found) != want {
				t.Errorf("%s with %d bytes: findings = %+v, want %d", name, size, found, want)
			}
			for _, f := range found {
				if res := recheckFinding(t, f); !res.Checked || res.Resolved {
					t.Errorf("%s with %d bytes: %+v, want the untouched file still flagged", name, size, res)
				}
			}
		}
	}
}

// An account can append a rule's exclusion after realtime read the file and
// before it records the finding. Nobody judged that text, so it clears nothing.
func TestTextAppendedDuringAnalysisClearsNothing(t *testing.T) {
	useRealtimeRules(t, excludingRule)
	previous := yara.Active()
	yara.SetActive(excludingYARABackend{})
	t.Cleanup(func() { yara.SetActive(previous) })
	for name, window := range map[string]int{
		"x.php":     checks.RealtimeCodeHeadBytes,
		"x.html":    checks.RealtimePageHeadBytes,
		"x.pl":      checks.RealtimeCodeHeadBytes,
		".htaccess": htaccessRealtimeMaxBytes + 1,
		"php.ini":   checks.PHPConfigMaxBytes + 1,
	} {
		for _, size := range []int{14000, 16383, 16384, 32767, 32768} {
			if size > window {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", name, size), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), name)
				body := "EVIL_MARKER_A" + strings.Repeat(" ", size-len("EVIL_MARKER_A"))
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
				fd := openRawFd(t, path)
				data := readFromFd(fd, window)
				appendToFile(t, path, "CLEAN_MARKER")
				alerts := make(chan alert.Finding, 8)
				fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
				fm.runEventSignatureScan(fd, data, window, path, filepath.Ext(name), "")
				if len(alerts) != 2 {
					t.Fatalf("findings = %d, want one from each rule engine", len(alerts))
				}
				for len(alerts) > 0 {
					f := <-alerts
					if res := recheckFinding(t, f); !res.Checked || res.Resolved || res.Demote {
						t.Errorf("%s: %+v, want the grown file still flagged", f.Check, res)
					}
				}
			})
		}
	}
}

// A rule update can add an exclusion that realtime sees in the part it reads.
// The re-check must then agree with it, not judge a shorter part.
func TestRecheckClearsWhatRealtimeNoLongerFlags(t *testing.T) {
	previous := yara.Active()
	t.Cleanup(func() { yara.SetActive(previous) })
	php := "<?php echo 'EVIL_MARKER_A'; ?>"
	for label, tc := range map[string]struct {
		name, body string
		excludedAt int
	}{
		"plain php": {"x.php", php, 20000},
		"cgi":       {"x.pl", "#!/usr/bin/perl\n# EVIL_MARKER_A\n", 20000},
		"page":      {"x.html", `<form><input type="email">EVIL_MARKER_A</form>`, 10000},
		"htaccess":  {".htaccess", "# EVIL_MARKER_A\n#", 40000},
		"user.ini":  {".user.ini", "; EVIL_MARKER_A\n;", 40000},
	} {
		t.Run(label, func(t *testing.T) {
			body := tc.body + strings.Repeat(" ", tc.excludedAt-len(tc.body)) + "CLEAN_MARKER" + strings.Repeat(" ", 20000)
			useRealtimeRules(t, strings.ReplaceAll(excludingRule, "CLEAN_MARKER", "NOT_IN_THE_FILE"))
			yara.SetActive(matchingFanotifyYARABackend{})
			found := ruleFindings(t, "", tc.name, []byte(body))
			useRealtimeRules(t, excludingRule)
			yara.SetActive(excludingYARABackend{})
			if again := analyzeMappedFindings(t, "", tc.name, 0o644, []byte(body)); len(again) != 0 {
				t.Fatalf("findings = %+v, want none under the updated rule", again)
			}
			for _, f := range found {
				if res := recheckFinding(t, f); !res.Checked || !res.Resolved {
					t.Errorf("%s: %+v, want the outdated finding resolved", f.Check, res)
				}
			}
		})
	}
}
