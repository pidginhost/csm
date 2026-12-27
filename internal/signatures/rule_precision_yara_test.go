//go:build yara

package signatures

import (
	"os"
	"path/filepath"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"
)

func TestRulePrecisionYARA(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "configs", "malware.yar"))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := yara_x.Compile(string(source))
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Destroy()
	scanner := yara_x.NewScanner(rules)
	defer scanner.Destroy()
	for _, tc := range rulePrecisionCases() {
		if tc.yara == "" {
			continue
		}
		t.Run(tc.yara+"/"+tc.name, func(t *testing.T) {
			results, err := scanner.Scan([]byte(tc.sample))
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, rule := range results.MatchingRules() {
				got = got || rule.Identifier() == tc.yara
			}
			if got != tc.want {
				t.Errorf("%s match = %t, want %t", tc.yara, got, tc.want)
			}
		})
	}
}
