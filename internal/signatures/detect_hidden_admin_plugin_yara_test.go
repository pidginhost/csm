//go:build yara

package signatures

import (
	"os"
	"path/filepath"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"
)

func TestHiddenAdminPluginYARARule(t *testing.T) {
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
	checkHiddenAdminPluginSamples(t, func(source string) bool {
		results, err := scanner.Scan([]byte(source))
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range results.MatchingRules() {
			if rule.Identifier() == "wp_hidden_admin_plugin" {
				return true
			}
		}
		return false
	})
}
