//go:build linux

package daemon

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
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
    file_types: [".php", ".html", ".pl"]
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
		"page":        {"", "x.html", `<form><input type="email">EVIL_MARKER_A</form>`, 17000},
		"cgi":         {"", "x.pl", "#!/usr/bin/perl\n# EVIL_MARKER_A\n", 33000},
	} {
		t.Run(label, func(t *testing.T) {
			body := tc.body + strings.Repeat(" ", tc.excludedAt-len(tc.body)) + "CLEAN_MARKER"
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
