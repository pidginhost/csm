//go:build yara

package signatures

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/yara"
)

func TestRulePrecisionYARA(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "configs", "malware.yar"))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := yara.CompileSources([]yara.Source{{Name: "malware.yar", Text: source}})
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Destroy()
	for _, tc := range rulePrecisionCases() {
		if tc.yara == "" {
			continue
		}
		t.Run(tc.yara+"/"+tc.name, func(t *testing.T) {
			results, err := rules.Scan([]byte(tc.sample))
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, rule := range results {
				got = got || rule.RuleName == tc.yara
			}
			if got != tc.want {
				t.Errorf("%s match = %t, want %t", tc.yara, got, tc.want)
			}
		})
	}
}
