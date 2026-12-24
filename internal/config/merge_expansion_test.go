package config

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Each level names the one before it ten times.
func TestAliasExpansionIsBounded(t *testing.T) {
	document := func(levels int) *yaml.Node {
		var text strings.Builder
		text.WriteString("a0: &a0 [x]\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&text, "a%d: &a%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d,", i-1), 10), ","))
		}
		var root yaml.Node
		if err := yaml.Unmarshal([]byte(text.String()), &root); err != nil {
			t.Fatal(err)
		}
		return &root
	}
	if _, err := normalizeYAMLForMerge(document(3)); err != nil {
		t.Errorf("three levels: %v", err)
	}
	if _, err := normalizeYAMLForMerge(document(6)); err == nil || !strings.Contains(err.Error(), "alias expansion exceeds") {
		t.Errorf("six levels: err = %v", err)
	}
}
