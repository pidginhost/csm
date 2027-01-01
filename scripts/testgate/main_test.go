package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVerifyRejectsMissingSkippedAndFailedRequiredTests(t *testing.T) {
	inventory := []testID{{Package: "pkg", Name: "TestRequired"}}
	completed := func(pkg, action string) string {
		return strings.ReplaceAll(events(pkg, action), "TestA", "TestRequired")
	}
	good := completed("pkg", "pass")
	for _, tc := range []struct {
		name, events string
		wantErr      bool
	}{
		{"pass", good, false},
		{"empty", "", true},
		{"skip", completed("pkg", "skip"), true},
		{"failed", completed("pkg", "fail"), true},
		{"package_missing", strings.TrimSuffix(good, `{"Action":"pass","Package":"pkg"}`+"\n"), true},
		{"invalid", "not JSON", true},
		{"unselected", completed("different", "pass"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verify(inventory, inventory, strings.NewReader(tc.events))
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyRequiresEverySelectedTest(t *testing.T) {
	events := strings.ReplaceAll(events("pkg", "pass"), "TestA", "TestFirst")
	inventory := []testID{{Package: "pkg", Name: "TestFirst"}, {Package: "pkg", Name: "TestNew"}}
	if err := verify(inventory, nil, strings.NewReader(events)); err == nil {
		t.Fatal("new test omitted from execution was accepted")
	}
}

func TestVerifyRequiresCompleteDisjointParts(t *testing.T) {
	first := events("pkg", "pass")
	second := strings.ReplaceAll(first, "TestA", "TestB")
	other := events("other", "pass")
	withoutResult := func(part string) string {
		return part[:strings.LastIndex(strings.TrimSpace(part), "\n")+1]
	}
	selected := []testID{{Package: "pkg", Name: "TestA"}, {Package: "pkg", Name: "TestB"}}
	if err := verify(selected, selected, strings.NewReader(first+other+second)); err != nil {
		t.Fatal(err)
	}
	for name, stream := range map[string]string{
		"first never started":  other + second,
		"second never started": first + other,
		"first cut":            withoutResult(first) + other + second,
		"second cut":           first + other + withoutResult(second),
		"missing start":        first + strings.SplitN(second, "\n", 2)[1],
		"partial last line":    first + strings.TrimSpace(second),
		"unfinished subtest":   first + strings.Replace(second, `{"Action":"pass","Package":"pkg","Test":"TestB/private-sample-case"}`+"\n", "", 1),
		"skipped then passed":  events("pkg", "skip") + second + first,
		"repeated result":      first + second + `{"Action":"pass","Package":"pkg","Test":"TestB"}` + "\n",
		"build failed":         first + `{"Action":"build-fail","ImportPath":"other"}` + "\n" + second,
	} {
		t.Run(name, func(t *testing.T) {
			if err := verify(selected, selected, strings.NewReader(stream)); err == nil {
				t.Fatal("invalid execution evidence was accepted")
			}
		})
	}
}

func TestInventoryIncludesFuzzTargetsAndRunnableExamples(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("go.mod", []byte("module example.test/parts\n\ngo 1.26.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const src = `package parts_test
import ("fmt"; "testing")
func TestPHP(t *testing.T) {}
func FuzzPHP(f *testing.F) { f.Add("seed"); f.Fuzz(func(*testing.T, string) {}) }
func Fuzzhelper() {}
func Example() {
	fmt.Println("example")
	// Output: example
}
func Example_empty() {
	// Output:
}
func Example_documentation() {}
`
	if err := os.WriteFile("parts_test.go", []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	const raceTest = "//go:build race\n\npackage parts_test\nimport \"testing\"\nfunc TestRaceOnly(t *testing.T) {}\n"
	if err := os.WriteFile("race_test.go", []byte(raceTest), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := inventory("", ".", []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, test := range got {
		names = append(names, test.Name)
	}
	if want := []string{"Example", "Example_empty", "FuzzPHP", "TestPHP", "TestRaceOnly"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("inventory = %v, want %v", names, want)
	}
}

func TestInventoryTracksBuildTagsAndNewPackages(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	files := map[string]string{
		"go.mod":                    "module example.test/inventory\n\ngo 1.26.7\n",
		"first/normal_test.go":      "package first\nimport \"testing\"\nfunc TestNormal(t *testing.T) {}\nfunc TestMain(m *testing.M) { m.Run() }\n",
		"first/tagged_test.go":      "//go:build bpf && journal\n\npackage first\nimport \"testing\"\nfunc TestTagged(t *testing.T) {}\n",
		"newpackage/tagged_test.go": "//go:build yara\n\npackage newpackage\nimport \"testing\"\nfunc TestNewTagged(t *testing.T) {}\n",
	}
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	selected, err := inventory("yara,journal,bpf", ".", []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	want := []testID{{Package: "example.test/inventory/first", Name: "TestNormal", Source: "normal_test.go"}, {Package: "example.test/inventory/first", Name: "TestTagged", Source: "tagged_test.go"}, {Package: "example.test/inventory/newpackage", Name: "TestNewTagged", Source: "tagged_test.go"}}
	if !reflect.DeepEqual(selected, want) {
		t.Fatalf("selected=%+v want=%+v", selected, want)
	}
	selected, err = inventory("", ".", []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(selected, want[:1]) {
		t.Fatalf("untagged inventory = %+v", selected)
	}
}

func TestAdditionalTagsSelectNewPackagesAndArbitraryTestNames(t *testing.T) {
	ordinary := testID{Package: "pkg", Name: "TestOrdinary"}
	attachment := testID{Package: "pkg", Name: "TestAttachment"}
	added := testID{Package: "newpkg", Name: "TestDelivery"}
	selected, err := additionalTests([]testID{ordinary, attachment, added}, []testID{ordinary, attachment}, []testID{attachment})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(selected, []testID{attachment, added}) {
		t.Fatalf("selected=%+v", selected)
	}
	swapped := ordinary
	swapped.Source = "kernel_test.go"
	selected, err = additionalTests([]testID{swapped}, []testID{ordinary}, nil)
	if err != nil || !reflect.DeepEqual(selected, []testID{swapped}) {
		t.Fatalf("a different tagged file reused the test name: selected=%+v err=%v", selected, err)
	}
	if _, err := additionalTests([]testID{ordinary}, nil, []testID{attachment}); err == nil {
		t.Fatal("missing required test was accepted")
	}
}
