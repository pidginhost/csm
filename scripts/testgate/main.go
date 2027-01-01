// testgate records selected tests, verifies that go test executed them, prints
// the failures of a run and summarizes the job reports of a release.
package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

type testID struct {
	Package string
	Name    string
	Source  string `json:",omitempty"`
	Parts   int    `json:",omitempty"`
}

type listedPackage struct {
	ImportPath   string
	Dir          string
	TestGoFiles  []string
	XTestGoFiles []string
}

func inventory(tags, pattern string, packages []string) ([]testID, error) {
	selected, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	args := append([]string{"list", "-json", "-race", "-tags", tags}, packages...)
	cmd := exec.Command("go", args...)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	var tests []testID
	for {
		var pkg listedPackage
		if err := decoder.Decode(&pkg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		for _, name := range append(pkg.TestGoFiles, pkg.XTestGoFiles...) {
			parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(pkg.Dir, name), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			add := func(test string) {
				if selected.MatchString(test) {
					tests = append(tests, testID{Package: pkg.ImportPath, Name: test, Source: name})
				}
			}
			for _, declaration := range parsed.Decls {
				fn, ok := declaration.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || fn.Name.Name == "TestMain" {
					continue
				}
				for _, prefix := range []string{"Test", "Fuzz"} {
					if suffix, found := strings.CutPrefix(fn.Name.Name, prefix); found && (suffix == "" || !unicode.IsLower([]rune(suffix)[0])) {
						add(fn.Name.Name)
					}
				}
			}
			// Like go test, run only examples with an output directive.
			for _, example := range doc.Examples(parsed) {
				if example.Output != "" || example.EmptyOutput {
					add("Example" + example.Name)
				}
			}
		}
	}
	if len(tests) == 0 {
		return nil, errors.New("no tests selected")
	}
	sort.Slice(tests, func(i, j int) bool {
		if tests[i].Package != tests[j].Package {
			return tests[i].Package < tests[j].Package
		}
		return tests[i].Name < tests[j].Name
	})
	return tests, nil
}

func (test testID) key() testID { return testID{Package: test.Package, Name: test.Name} }

func additionalTests(selected, baseline, required []testID) ([]testID, error) {
	old := make(map[testID]bool)
	present := make(map[testID]bool)
	mustRun := make(map[testID]bool)
	for _, test := range baseline {
		old[test] = true
	}
	for _, test := range selected {
		present[test.key()] = true
	}
	for _, test := range required {
		if !present[test.key()] {
			return nil, fmt.Errorf("required test was not selected: %+v", test)
		}
		mustRun[test.key()] = true
	}
	var result []testID
	for _, test := range selected {
		if !old[test] || mustRun[test.key()] {
			result = append(result, test)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no additional tests selected")
	}
	return result, nil
}

func verify(selected, required []testID, events io.Reader) error {
	if len(selected) == 0 {
		return errors.New("empty inventory")
	}
	packages := make(packageRuns)
	total, err := packages.read(events)
	if err != nil {
		return fmt.Errorf("test output: %w", err)
	}
	if total.failed != 0 {
		return errors.New("test failure")
	}
	result := func(test testID) string {
		if run := packages[test.Package]; run != nil {
			return run.tests[test.Name]
		}
		return ""
	}
	for _, test := range selected {
		if result(test) == "" {
			return fmt.Errorf("selected test was not completed: %+v", test)
		}
		if got := packages[test.Package].parts; test.Parts != 0 && got != test.Parts {
			return fmt.Errorf("expected %d package runs for %s, got %d", test.Parts, test.Package, got)
		}
	}
	for _, test := range required {
		if got := result(test); got != passed {
			return fmt.Errorf("required test did not pass: %+v (%s)", test, got)
		}
	}
	return nil
}

func run() error {
	baseTags := flag.String("base-tags", "", "select tests added to these baseline tags")
	patternFile := flag.String("pattern-file", "", "write an exact test-name expression")
	tags := flag.String("tags", "yara,journal,bpf", "build tags")
	pattern := flag.String("run", ".", "selected top-level test expression")
	splitPackage := flag.String("split-package", "", "record two expected runs of this package in the inventory")
	output := flag.String("inventory", "", "inventory JSON path")
	events := flag.String("events", "", "verify an existing go test JSON stream")
	requiredPath := flag.String("required", "", "required test JSON path")
	failures := flag.String("failures", "", "print the failed tests of a go test JSON stream")
	summary := flag.String("summary", "", "summarize the job reports below the current directory into this directory")
	release := flag.String("release", "", "release name shown in the summary")
	flag.Parse()
	if *failures != "" {
		file, err := os.Open(*failures) // #nosec G304 -- the caller names the event stream to print.
		if err != nil {
			return err
		}
		defer file.Close()
		return printFailures(file, os.Stdout)
	}
	if *summary != "" {
		if *release == "" {
			return errors.New("-summary requires -release")
		}
		return writeSummary(".", *summary, *release, os.Stdout)
	}
	if *output == "" {
		return errors.New("-inventory is required")
	}
	if *events == "" {
		selected, err := inventory(*tags, *pattern, flag.Args())
		if err != nil {
			return err
		}

		if *baseTags != "" {
			baseline, baselineErr := inventory(*baseTags, *pattern, flag.Args())
			if baselineErr != nil {
				return baselineErr
			}
			data, readErr := os.ReadFile(*requiredPath)
			if readErr != nil {
				return readErr
			}
			var required []testID
			if decodeErr := json.Unmarshal(data, &required); decodeErr != nil {
				return decodeErr
			}
			selected, err = additionalTests(selected, baseline, required)
			if err != nil {
				return err
			}
		}
		// If both events at the join are lost, the tests otherwise look
		// like a single complete run.
		if *splitPackage != "" {
			for i := range selected {
				if selected[i].Package == *splitPackage {
					selected[i].Parts = 2
				}
			}
		}
		if *patternFile != "" {
			names := make([]string, 0, len(selected))
			for _, test := range selected {
				names = append(names, regexp.QuoteMeta(test.Name))
			}
			if writeErr := os.WriteFile(*patternFile, []byte("^("+strings.Join(names, "|")+")$\n"), 0o600); writeErr != nil {
				return writeErr
			}
		}
		data, err := json.MarshalIndent(selected, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(*output, append(data, '\n'), 0o600)
	}
	return verifyFiles(*output, *requiredPath, *events)
}

func verifyFiles(inventoryPath, requiredPath, eventsPath string) error {
	var selected, required []testID
	for name, dest := range map[string]*[]testID{inventoryPath: &selected, requiredPath: &required} {
		if name == "" {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := jsonv2.Unmarshal(data, dest); err != nil {
			return err
		}
		if len(*dest) == 0 {
			return errors.New("empty test list")
		}
	}
	file, err := os.Open(eventsPath)
	if err != nil {
		return err
	}
	defer file.Close()
	return verify(selected, required, file)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
