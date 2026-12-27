package yara

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	csm "github.com/pidginhost/csm"
)

func shippedNames(t *testing.T, dir string, disabled ...string) []string {
	t.Helper()
	sources, _, err := ReadSources(dir, disabled)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name := range ShippedRuleNames(sources) {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestEmbeddedRulesAreTheShippedFile(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("..", "..", "configs", "malware.yar"))
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != csm.ShippedYARARules || len(RuleNames(want)) == 0 {
		t.Fatal("the embedded rules differ from configs/malware.yar")
	}
}

// Only the unedited rule file of this build is trusted to act. The file name
// and the rule metadata are text anybody with a rule file can copy.
func TestShippedRuleNamesNeedTheUneditedFile(t *testing.T) {
	all := RuleNames([]byte(csm.ShippedYARARules))
	slices.Sort(all)

	unedited := writeRulesDir(t, map[string]string{
		"malware.yar":         csm.ShippedYARARules,
		"yara-forge-core.yar": "rule forge_rule { meta: severity = \"critical\" category = \"webshell\" condition: true }",
	})
	if got := shippedNames(t, unedited); !slices.Equal(got, all) {
		t.Fatalf("unedited file: %d trusted names, want exactly the %d shipped rules", len(got), len(all))
	}

	edited := writeRulesDir(t, map[string]string{
		"malware.yar": csm.ShippedYARARules + "\nrule added { condition: true }\n",
	})
	if got := shippedNames(t, edited); len(got) != 0 {
		t.Fatalf("edited file: trusted %v, want none", got)
	}
}

// A disabled shipped rule leaves its name free for an operator's own rule, so
// the name alone must not carry trust.
func TestShippedRuleNamesOmitDisabledRules(t *testing.T) {
	name := RuleNames([]byte(csm.ShippedYARARules))[0]
	dir := writeRulesDir(t, map[string]string{
		"malware.yar": csm.ShippedYARARules,
		"local.yar":   "rule " + name + " { condition: true }",
	})
	if got := shippedNames(t, dir, name); slices.Contains(got, name) || len(got) == 0 {
		t.Fatalf("disabled shipped rule %s is still trusted, or nothing is", name)
	}
}
