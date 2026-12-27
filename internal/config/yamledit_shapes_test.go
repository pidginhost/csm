package config

import (
	"testing"
)

type yamlEditCase struct {
	name    string
	in      string
	changes []YAMLChange
	want    string
}

func runYAMLEditCases(t *testing.T, cases []yamlEditCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := YAMLEdit([]byte(tc.in), tc.changes)
			if err != nil {
				t.Fatalf("YAMLEdit: %v", err)
			}
			if string(out) != tc.want {
				t.Fatalf("got:\n%s\nwant:\n%s", out, tc.want)
			}
		})
	}
}

func set(value any, path ...string) YAMLChange { return YAMLChange{Path: path, Value: value} }

func TestYAMLEditCreatesMissingSections(t *testing.T) {
	account, license := set("1", "geoip", "account_id"), set("dummy", "geoip", "license_key")
	const section = "geoip:\n  account_id: \"1\"\n  license_key: dummy\n"
	runYAMLEditCases(t, []yamlEditCase{
		{"missing", "x: 1\n", []YAMLChange{license, account}, "x: 1\n" + section},
		{"no final newline", "x: 1", []YAMLChange{account, license}, "x: 1\n" + section},
		{"null", "geoip:  # location data\n  # none yet\nx: 1\n", []YAMLChange{account, license}, "geoip:  # location data\n  account_id: \"1\"\n  license_key: dummy\n  # none yet\nx: 1\n"},
		{"tilde", "geoip: ~\nx: 1\n", []YAMLChange{account, license}, section + "x: 1\n"},
		{"empty flow map", "geoip: {}  # location data\nx: 1\n", []YAMLChange{account, license}, "geoip:  # location data\n  account_id: \"1\"\n  license_key: dummy\nx: 1\n"},
		{"two levels", "reputation:\n  whitelist: []\nx: 1\n", []YAMLChange{
			set(true, "reputation", "rspamd", "enabled"), set([]string{"a", "b"}, "reputation", "rspamd", "list"), set(5, "reputation", "timeout"),
		}, "reputation:\n  whitelist: []\n  rspamd:\n    enabled: true\n    list:\n      - a\n      - b\n  timeout: 5\nx: 1\n"},
		{"beside an edit", "a:\n  b: 1\nx: 1\n", []YAMLChange{set(2, "a", "b"), set(3, "a", "c"), account, license}, "a:\n  b: 2\n  c: 3\nx: 1\n" + section},
		{"after a text block", "a:\n  b: |\n    one\n\n    two\n\n# end\n", []YAMLChange{set(3, "a", "c")}, "a:\n  b: |\n    one\n\n    two\n  c: 3\n\n# end\n"},
		{"after a wrapped value", "a:\n  b: one\n    two\nx: 1\n", []YAMLChange{set(3, "a", "c")}, "a:\n  b: one\n    two\n  c: 3\nx: 1\n"},
		{"after a wrapped list", "a:\n  b: [1,\n    2]\nx: 1\n", []YAMLChange{set(3, "a", "c")}, "a:\n  b: [1,\n    2]\n  c: 3\nx: 1\n"},
		{"empty list and null", "x: 1\n", []YAMLChange{set([]string{}, "a", "b"), set(nil, "a", "c")}, "x: 1\na:\n  b: []\n  c: null\n"},
	})
}

// An inline map takes new keys at its end; the operator's bytes stay.
func TestYAMLEditAddsKeysToAnInlineMap(t *testing.T) {
	b, c := set(2, "a", "b"), set("p, q", "a", "c")
	runYAMLEditCases(t, []yamlEditCase{
		{"one key", "a: {k: 1}\nx: 1\n", []YAMLChange{b}, "a: {k: 1, b: 2}\nx: 1\n"},
		{"empty value", "a: {k: \"\"} # note\n", []YAMLChange{b, c}, "a: {k: \"\", b: 2, c: 'p, q'} # note\n"},
		{"spaces", "a: { k: one two }\n", []YAMLChange{b}, "a: { k: one two, b: 2 }\n"},
		{"trailing comma", "a: {k: 1,}\n", []YAMLChange{b}, "a: {k: 1, b: 2,}\n"},
		{"several lines", "a: {\n  k: [1, 2], # note }\n  m: 'it''s' # last\n}\nx: 1\n", []YAMLChange{b}, "a: {\n  k: [1, 2], # note }\n  m: 'it''s', b: 2 # last\n}\nx: 1\n"},
		{"unindented lines", "a: {\nk: one\ntwo\n}\nx: 1\n", []YAMLChange{b}, "a: {\nk: one\ntwo, b: 2\n}\nx: 1\n"},
		{"beside an edit of its last value", "a: {k: 1}\n", []YAMLChange{set(5, "a", "k"), b}, "a: {k: 5, b: 2}\n"},
		{"section and list", "a: {k: 1}\n", []YAMLChange{set([]string{"p", "q"}, "a", "s", "l"), set(true, "a", "s", "up")}, "a: {k: 1, s: {l: [p, q], up: true}}\n"},
		{"nested", "a: {k: {m: 1}}\n", []YAMLChange{set(3, "a", "k", "z"), b}, "a: {k: {m: 1, z: 3}, b: 2}\n"},
		{"text of several lines", "a: {k: 1}\n", []YAMLChange{set("p\nq", "a", "b")}, "a: {k: 1, b: \"p\\nq\"}\n"},
		{"alias", "v: &v 1\na: {k: *v}\n", []YAMLChange{b}, "v: &v 1\na: {k: *v, b: 2}\n"},
		{"whole document", "{x: 1}\n", []YAMLChange{b}, "{x: 1, a: {b: 2}}\n"},
	})
}

func TestYAMLEditKeepsTheLineComment(t *testing.T) {
	runYAMLEditCases(t, []yamlEditCase{
		{"scalar", "t:\n  warn: 500  # raised after incident\n  x: 1\n", []YAMLChange{set(600, "t", "warn")}, "t:\n  warn: 600  # raised after incident\n  x: 1\n"},
		{"quoted", "a: \"x # \\\" y\"\t# note\n", []YAMLChange{set("z", "a")}, "a: z\t# note\n"},
		{"single quoted", "a: 'it''s # x' # note\n", []YAMLChange{set("z", "a")}, "a: z # note\n"},
		{"hash in a plain value", "a: x#y # note\n", []YAMLChange{set("z", "a")}, "a: z # note\n"},
		{"apostrophe in a plain value", "a: it's # note\n", []YAMLChange{set("z", "a")}, "a: z # note\n"},
		{"inline list", "ips: [192.0.2.1] # office\nx: 1\n", []YAMLChange{set([]string{}, "ips")}, "ips: [] # office\nx: 1\n"},
		{"inline list to block", "ips: [\"a # b]\"] # office\nx: 1\n", []YAMLChange{set([]string{"a", "b"}, "ips")}, "ips: # office\n  - a\n  - b\nx: 1\n"},
		{"null", "a: # note\nx: 1\n", []YAMLChange{set(5, "a")}, "a: 5 # note\nx: 1\n"},
		{"text block", "a: |  # note\n  one\n\n  two\nx: 1\n", []YAMLChange{set("z", "a")}, "a: z  # note\nx: 1\n"},
		{"windows line ends", "a: 1  # note\r\nx: 1\r\n", []YAMLChange{set(2, "a")}, "a: 2  # note\r\nx: 1\r\n"},
		{"value on the next line", "a:  # one\n  v  # two\nx: 1\n", []YAMLChange{set([]string{"p", "q"}, "a")}, "a:  # one  # two\n  - p\n  - q\nx: 1\n"},
	})
}

func TestYAMLEditListShapes(t *testing.T) {
	const sameIndent, wrapped = "ips:\n- a\n- b\nx: 1\n", "ips: [a,\n  \"b\"] # office\nx: 1\n"
	empty, one, three := []string{}, []string{"c"}, []string{"c", "d", "e"}
	runYAMLEditCases(t, []yamlEditCase{
		{"same indent cleared", sameIndent, []YAMLChange{set(empty, "ips")}, "ips:\n  []\nx: 1\n"},
		{"same indent to null", sameIndent, []YAMLChange{set(nil, "ips")}, "ips:\n  null\nx: 1\n"},
		{"same indent shorter", sameIndent, []YAMLChange{set(one, "ips")}, "ips:\n- c\nx: 1\n"},
		{"same indent longer", sameIndent, []YAMLChange{set(three, "ips")}, "ips:\n- c\n- d\n- e\nx: 1\n"},
		{"nested same indent cleared", "a:\n  ips:\n  - a\n  - b\n  y: 1\n", []YAMLChange{set(empty, "a", "ips")}, "a:\n  ips:\n    []\n  y: 1\n"},
		{"wrapped cleared", wrapped, []YAMLChange{set(empty, "ips")}, "ips: [] # office\nx: 1\n"},
		{"wrapped shorter", wrapped, []YAMLChange{set(one, "ips")}, "ips: # office\n  - c\nx: 1\n"},
		{"wrapped longer", wrapped, []YAMLChange{set(three, "ips")}, "ips: # office\n  - c\n  - d\n  - e\nx: 1\n"},
		{"wrapped with a comment inside", "ips: [a,  # it's ]\n  b]\nx: 1\n", []YAMLChange{set(empty, "ips")}, "ips: []\nx: 1\n"},
		{"wrapped last item", "ips:\n  - a\n  - b\n    c\nx: 1\n", []YAMLChange{set(one, "ips")}, "ips:\n  - c\nx: 1\n"},
	})
}

func TestYAMLEditKeepsCommentsOfListItemsThatStay(t *testing.T) {
	runYAMLEditCases(t, []yamlEditCase{
		{
			"block", "ips:\n  # sites\n  - \"a\" # office\n  # old\n  - b # gone\n  # home\n  - c # vpn\n  # end\n\nx: 1\n",
			[]YAMLChange{set([]string{"a", "c", "d"}, "ips")},
			"ips:\n  # sites\n  - \"a\" # office\n  # home\n  - c # vpn\n  - d\n  # end\n\nx: 1\n",
		},
		{
			"wrapped", "ips: [\n  a, # office\n  b, # gone\n  c # vpn\n] # all\nx: 1\n",
			[]YAMLChange{set([]string{"a", "c", "d"}, "ips")},
			"ips: # all\n  - a # office\n  - c # vpn\n  - d\nx: 1\n",
		},
	})
}

// A refused edit leaves the file alone; a wrong one would lose settings.
func TestYAMLEditRefusesAnEditThatChangesOtherSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		in     string
		change YAMLChange
	}{
		"scalar where a section belongs": {"a: 1\nx: 1\n", set(2, "a", "b")},
		"list where a section belongs":   {"a:\n  - 1\nx: 1\n", set(2, "a", "b")},
		"value other keys refer to":      {"a: &v 1\nx: *v\n", set(2, "a")},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := YAMLEdit([]byte(tc.in), []YAMLChange{tc.change}); err == nil {
				t.Fatalf("edit was accepted:\n%s", out)
			}
		})
	}
	runYAMLEditCases(t, []yamlEditCase{
		{"inline map keeps its other keys", "a: {k: 1, b: 2} # note\nx: 1\n", []YAMLChange{set(5, "a", "k")}, "a: {k: 5, b: 2} # note\nx: 1\n"},
	})
}
