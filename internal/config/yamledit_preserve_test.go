package config

import (
	"bytes"
	"testing"
)

func TestYAMLEditRefusesSharedValues(t *testing.T) {
	for _, path := range [][]string{{"section", "nested", "old"}, {"section", "nested", "new"}} {
		in := []byte("section: &shared\n  nested: {old: 1}\nother: *shared\n")
		if out, err := YAMLEdit(in, []YAMLChange{{Path: path, Value: 2}}); err == nil {
			t.Errorf("edit changed the other section too: %s", out)
		}
	}
}

func TestYAMLEditPreservesSurroundingText(t *testing.T) {
	runYAMLEditCases(t, []yamlEditCase{
		{"unicode before value", "a: {name: caf\u00e9, n: 1} # keep\n", []YAMLChange{set(2, "a", "n")}, "a: {name: caf\u00e9, n: 2} # keep\n"},
		{"inline list", "a: {ips: [], n: 1} # keep\n", []YAMLChange{set([]string{"a,b", "c"}, "a", "ips")}, "a: {ips: ['a,b', c], n: 1} # keep\n"},
		{"duplicate items", "ips:\n  - a # one\n  - a # two\n", []YAMLChange{set([]string{"a", "a", "b"}, "ips")}, "ips:\n  - a # one\n  - a # two\n  - b\n"},
	})
}

func TestYAMLEditNeverDropsCommentBeforeQuotedText(t *testing.T) {
	in := []byte("name: !!str # keep\n  'old'\nx: 1\n")
	out, err := YAMLEdit(in, []YAMLChange{set("new", "name")})
	if err == nil && string(out) != "name: !!str # keep\n  new\nx: 1\n" {
		t.Errorf("lost text around quoted value: %s", out)
	}
}

func TestYAMLEditPreservesCommentsInsideFlowLists(t *testing.T) {
	in := []byte("ips: [\n  # keep\n  a, b]\nother: 1\n")
	out, err := YAMLEdit(in, []YAMLChange{set([]string{"a", "b", "c"}, "ips")})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(out, []byte("# keep")) != 1 {
		t.Errorf("lost comment inside list: %s", out)
	}
}

func TestYAMLEditPreservesAliasComment(t *testing.T) {
	in := []byte("first: &v old\nname:\n  *v # keep\nother: 1\n")
	out, err := YAMLEdit(in, []YAMLChange{set("new", "name")})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "first: &v old\nname:\n  new # keep\nother: 1\n" {
		t.Errorf("lost text around an alias: %s", out)
	}
}

func TestYAMLEditRefusesToRebindAlias(t *testing.T) {
	in := []byte("first: &name old\nnames: [&name current]\nother: *name\n")
	out, err := YAMLEdit(in, []YAMLChange{set([]string{"new"}, "names")})
	if err == nil {
		t.Errorf("replacing the list changed the alias target: %s", out)
	}
}
