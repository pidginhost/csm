package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const sampleSource = `package a

import (
	"bufio"
	j "encoding/json"
	"io"
	"strings"
)

type record struct{}

func parseLine(s string) string { return strings.TrimSpace(s) }

func parseNothing() {}

func load(r io.Reader) error { return j.NewDecoder(r).Decode(&record{}) }

func (r *record) UnmarshalJSON(b []byte) error { return nil }

var lines = func(r io.Reader) { bufio.NewScanner(r) }

func plain(s string) string { return s }

func writes(json fake) { json.Unmarshal() }

type fake struct{}

func (fake) Unmarshal() {}
`

func sampleTree() fstest.MapFS {
	return fstest.MapFS{
		"internal/a/a.go":           {Data: []byte(sampleSource)},
		"internal/a/a_test.go":      {Data: []byte("package a\n\nimport \"testing\"\n\nfunc parseHelper(s string) {}\n\nfunc FuzzParseLine(f *testing.F) {}\n")},
		"internal/a/testdata/x.go":  {Data: []byte("package x\n\nfunc parseX(s string) {}\n")},
		"scripts/tool/main.go":      {Data: []byte("package main\n\nfunc parseTool(s string) {}\n")},
		"internal/a/a_other.go":     {Data: []byte("//go:build !linux\n\npackage a\n\nfunc parseLine(s string) string { return s }\n")},
		"internal/a/fuzz_x_test.go": {Data: []byte("package a_test\n\nimport \"testing\"\n\nfunc FuzzOther(f *testing.F) {}\nfunc FuzzNot(t *testing.T) {}\n")},
	}
}

func TestScanFindsParsersAndTargets(t *testing.T) {
	got, err := scan(sampleTree())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"internal/a.lines", "internal/a.load", "internal/a.parseLine", "internal/a.record.UnmarshalJSON"}
	if names := slices.Sorted(maps.Keys(got.parsers)); !slices.Equal(names, want) {
		t.Errorf("parsers %q, want %q", names, want)
	}
	if names := slices.Sorted(maps.Keys(got.targets)); !slices.Equal(names, []string{"internal/a.FuzzOther", "internal/a.FuzzParseLine"}) {
		t.Errorf("targets %q", names)
	}
}

func TestInventoryHasToMatchTheSource(t *testing.T) {
	complete := func() inventory {
		return inventory{
			Fuzzed: map[string]string{"internal/a.parseLine": "internal/a.FuzzParseLine", "internal/a.load": "internal/a.FuzzOther"},
			Exempt: map[string]map[string]string{
				"own": {"internal/a.record.UnmarshalJSON": "a record of our own", "internal/a.lines": "a file of our own"},
			},
		}
	}
	for name, tc := range map[string]struct {
		change func(inv inventory)
		want   string
	}{
		"complete":           {func(inventory) {}, ""},
		"missing parser":     {func(inv inventory) { delete(inv.Fuzzed, "internal/a.load") }, "internal/a.load: not in the inventory"},
		"stale fuzzed":       {func(inv inventory) { inv.Fuzzed["internal/a.gone"] = "internal/a.FuzzOther" }, "internal/a.gone: no such parser"},
		"stale exempt":       {func(inv inventory) { inv.Exempt["own"]["internal/a.gone"] = "x" }, "internal/a.gone: no such parser"},
		"unknown target":     {func(inv inventory) { inv.Fuzzed["internal/a.load"] = "internal/a.FuzzGone" }, "internal/a.load: no fuzz target internal/a.FuzzGone"},
		"listed twice":       {func(inv inventory) { inv.Exempt["own"]["internal/a.load"] = "x" }, "internal/a.load: listed more than once"},
		"exempt without why": {func(inv inventory) { inv.Exempt["own"]["internal/a.lines"] = " " }, "internal/a.lines: exempt without a reason"},
		"untrusted source": {func(inv inventory) {
			inv.Exempt["customer"] = map[string]string{"internal/a.lines": "x"}
			delete(inv.Exempt["own"], "internal/a.lines")
		}, "customer: input from this source needs a fuzz target"},
	} {
		t.Run(name, func(t *testing.T) {
			source, err := scan(sampleTree())
			if err != nil {
				t.Fatal(err)
			}
			inv := complete()
			tc.change(inv)
			problems := strings.Join(inv.check(source), "\n")
			if problems != tc.want {
				t.Errorf("problems %q, want %q", problems, tc.want)
			}
		})
	}
}

// The name of a target proves nothing. It has to run the parser.
func TestReachRunsTheNamedTarget(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":               "module example.com/m\n\ngo 1.25\n",
		"internal/a/a.go":      "package a\n\nfunc parseA(s string) int {\n\treturn len(s)\n}\n",
		"internal/a/b.go":      "package a\n\nfunc parseB(s string) int {\n\treturn len(s)\n}\n\nfunc ParseC(s string) int {\n\treturn len(s)\n}\n",
		"internal/a/a_test.go": "package a\n\nimport \"testing\"\n\nfunc FuzzA(f *testing.F) {\n\tf.Add(\"x\")\n\tf.Fuzz(func(t *testing.T, s string) { parseA(s) })\n}\n",
		"internal/c/c.go":      "package c\n",
		"internal/c/c_test.go": "package c\n\nimport (\n\t\"testing\"\n\n\t\"example.com/m/internal/a\"\n)\n\nfunc FuzzC(f *testing.F) {\n\tf.Add(\"x\")\n\tf.Fuzz(func(t *testing.T, s string) { a.ParseC(s) })\n}\n\nfunc FuzzFails(f *testing.F) {\n\tf.Add(\"x\")\n\tf.Fuzz(func(t *testing.T, s string) { a.ParseC(s); t.Error(s) })\n}\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source, err := scan(os.DirFS(root))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ parser, target, want string }{
		"same package":    {"internal/a.parseA", "internal/a.FuzzA", ""},
		"another package": {"internal/a.ParseC", "internal/c.FuzzC", ""},
		"not reached":     {"internal/a.parseB", "internal/a.FuzzA", "internal/a.parseB: internal/a.FuzzA does not reach it"},
		"target fails":    {"internal/a.ParseC", "internal/c.FuzzFails", "internal/c.FuzzFails: "},
	} {
		t.Run(name, func(t *testing.T) {
			problems, err := reach(t.Context(), root, source, map[string]string{tc.parser: tc.target})
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(problems, "\n")
			if tc.want == "" && got != "" || !strings.HasPrefix(got, tc.want) {
				t.Errorf("problems %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParserInventoryIsComplete(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), []string{"-root", "../.."}, &out); err != nil {
		t.Fatalf("%v\n%s", err, &out)
	}
}
