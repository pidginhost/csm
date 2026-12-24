package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"
)

// reach runs each fuzz target on its seeds and returns the parsers that the
// target the inventory names for them did not run.
func reach(ctx context.Context, root string, source sources, fuzzed map[string]string) ([]string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "parsergate-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	module, err := goCommand(ctx, root, "list", "-m", "-f", "{{.Path}}").Output()
	if err != nil {
		return nil, fmt.Errorf("reading the module path: %w", err)
	}
	prefix := strings.TrimSpace(string(module)) + "/"

	// One binary for each package, and one run for each target in it.
	targets := map[string]map[string][]string{} // package, target, parsers
	covered := map[string]bool{}
	for parser, target := range fuzzed {
		pkg, name := cutSymbol(target)
		if targets[pkg] == nil {
			targets[pkg] = map[string][]string{}
		}
		targets[pkg][name] = append(targets[pkg][name], parser)
		covered[prefix+packageOf(source.parsers[parser])] = true
	}
	// The same list for every build lets them share compiled packages.
	coverpkg := strings.Join(slices.Sorted(maps.Keys(covered)), ",")

	var mu sync.Mutex
	var problems []string
	report := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	parallel(4, slices.Sorted(maps.Keys(targets)), func(pkg string) {
		binary := filepath.Join(work, strings.ReplaceAll(pkg, "/", "_"))
		if out, buildErr := goCommand(ctx, root, "test", "-c", "-covermode=set", "-coverpkg="+coverpkg, "-o", binary, "./"+pkg).CombinedOutput(); buildErr != nil {
			report("%s: build: %v\n%s", pkg, buildErr, out)
			return
		}
		parallel(max(1, runtime.GOMAXPROCS(0)/4), slices.Sorted(maps.Keys(targets[pkg])), func(name string) {
			profile := binary + "." + name
			// #nosec G204 -- a test binary built above from this repository.
			cmd := exec.CommandContext(ctx, binary, "-test.run=^"+name+"$", "-test.timeout=2m", "-test.coverprofile="+profile)
			cmd.Dir = filepath.Join(root, pkg)
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				report("%s.%s: %v\n%s", pkg, name, runErr, tail(out))
				return
			}
			ran, readErr := executedLines(profile, prefix)
			if readErr != nil {
				report("%s.%s: %v", pkg, name, readErr)
				return
			}
			for _, parser := range targets[pkg][name] {
				if !slices.ContainsFunc(source.parsers[parser], ran.within) {
					report("%s: %s.%s does not reach it", parser, pkg, name)
				}
			}
		})
	})
	slices.Sort(problems)
	return problems, ctx.Err()
}

func goCommand(ctx context.Context, root string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	return cmd
}

func cutSymbol(symbol string) (pkg, name string) {
	dir, base := filepath.Split(symbol)
	first, rest, _ := strings.Cut(base, ".")
	return dir + first, rest
}

func packageOf(spans []span) string {
	if len(spans) == 0 {
		return ""
	}
	return filepath.ToSlash(filepath.Dir(spans[0].file))
}

func parallel(limit int, items []string, work func(string)) {
	var group errgroup.Group
	group.SetLimit(limit)
	for _, item := range items {
		group.Go(func() error {
			work(item)
			return nil
		})
	}
	_ = group.Wait()
}

func tail(out []byte) []byte {
	const limit = 2000
	return bytes.TrimSpace(out[max(0, len(out)-limit):])
}

// lines holds the first line of every block that ran, for each file.
type lines map[string][]int

func (l lines) within(at span) bool {
	return slices.ContainsFunc(l[at.file], func(line int) bool { return at.start <= line && line <= at.end })
}

func executedLines(profile, prefix string) (lines, error) {
	file, err := os.Open(profile) // #nosec G304 -- a file this command wrote.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	ran := lines{}
	// module/dir/file.go:12.34,15.2 3 1
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		name, block, ok := strings.Cut(scanner.Text(), ".go:")
		if !ok || strings.HasSuffix(block, " 0") {
			continue
		}
		start, _, _ := strings.Cut(block, ".")
		line, err := strconv.Atoi(start)
		if err != nil {
			return nil, fmt.Errorf("coverage profile: %w", err)
		}
		name = strings.TrimPrefix(name, prefix) + ".go"
		ran[name] = append(ran[name], line)
	}
	return ran, scanner.Err()
}
