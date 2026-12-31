package signatures

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestArchiveLoaderFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/archive_loader.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Name   string
		Rule   string
		Want   bool
		Sample string
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures) == 0 {
		t.Fatal("no archive loader fixtures")
	}
	scanner := loadRepoScanner(t)
	for _, tc := range fixtures {
		t.Run(tc.Name, func(t *testing.T) {
			got := hasRule(scanner.ScanContent([]byte(tc.Sample), ".php"), tc.Rule)
			if got != tc.Want {
				t.Fatalf("%s match = %v, want %v", tc.Rule, got, tc.Want)
			}
		})
	}
}

// Reverification scans whole files, so the realtime prefix limit cannot keep
// the archive proximity check cheap when both tokens occur far apart.
func TestArchiveLoaderScanBudget(t *testing.T) {
	repo := loadRepoScanner(t)
	var rules []Rule
	for _, rule := range repo.rules {
		if rule.Name == "backdoor_archive_loader" {
			rules = append(rules, rule)
		}
	}
	if len(rules) != 1 {
		t.Fatalf("archive rules = %d, want 1", len(rules))
	}
	scanner := &Scanner{rules: rules}
	// Compare with the same rule's other branches so race instrumentation and
	// slower CI CPUs do not turn the scan-cost regression into a timing flake.
	controlRule := rules[0]
	controlRule.compiledRegexPairs = nil
	controlRule.compiledRegexes = nil
	for _, re := range rules[0].compiledRegexes {
		if !strings.Contains(re.String(), `\?>`) {
			controlRule.compiledRegexes = append(controlRule.compiledRegexes, re)
		}
	}
	control := &Scanner{rules: []Rule{controlRule}}
	// Without the gap, only the scanner with the proximity check should hit.
	// Otherwise the two timings could be measuring the same work.
	const header = "<?php\n"
	const eval = "eval('?>' . $t); "
	const read = "$z->getFromName('data'); "
	near := []byte(header + eval + read)
	if hits := scanner.ScanContent(near, ".php"); len(hits) != 1 {
		t.Fatalf("nearby archive read: got %d matches, want 1", len(hits))
	}
	if hits := control.ScanContent(near, ".php"); len(hits) != 0 {
		t.Fatalf("control matched nearby archive read: %v", hits)
	}
	gap := strings.Repeat(" ", 2000)
	for _, size := range []int{32 << 10, 64 << 10, 1 << 20} {
		t.Run(fmt.Sprintf("%d_bytes", size), func(t *testing.T) {
			// Grow both lists of offsets. With only one archive read, even
			// comparing every read with every eval takes linear time.
			n := (size - len(header) - len(gap)) / (2*len(eval) + len(read))
			content := []byte(header + strings.Repeat(eval, 2*n) + gap + strings.Repeat(read, n))
			measure := func(s *Scanner) time.Duration {
				return timeArchiveScan(t, func() {
					if hits := s.ScanContent(content, ".php"); len(hits) != 0 {
						t.Fatalf("unrelated archive read matched: %v", hits)
					}
				})
			}
			// Warm both scanners, then take the faster of two interleaved runs.
			measure(control)
			measure(scanner)
			baseline, used := measure(control), measure(scanner)
			baseline = min(baseline, measure(control))
			used = min(used, measure(scanner))
			t.Logf("%d bytes: %s, other branches: %s", len(content), used, baseline)
			if used > 3*baseline {
				t.Errorf("archive scan took %s, budget is three times the other branches (%s)", used, baseline)
			}
		})
	}
}
