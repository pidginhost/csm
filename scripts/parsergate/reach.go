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

	// Each package shares a test binary across its seed and baseline runs.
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
		dir, err := os.MkdirTemp(work, "pkg-")
		if err != nil {
			report("%s: %v", pkg, err)
			return
		}
		binary := filepath.Join(dir, "parser.test")
		if out, buildErr := goCommand(ctx, root, "test", "-c", "-covermode=atomic", "-coverpkg="+coverpkg, "-o", binary, "./"+pkg).CombinedOutput(); buildErr != nil {
			report("%s: build: %v\n%s", pkg, buildErr, out)
			return
		}
		parallel(max(1, runtime.GOMAXPROCS(0)/4), slices.Sorted(maps.Keys(targets[pkg])), func(name string) {
			// A run with no matching seeds includes package initialization
			// and target setup. Only count additional visits made by seeds.
			run := func(pattern string) (lines, error) {
				profile := binary + "." + name
				// #nosec G204 -- a test binary built above from this repository.
				cmd := exec.CommandContext(ctx, binary, "-test.run="+pattern, "-test.timeout=2m", "-test.coverprofile="+profile)
				cmd.Dir = filepath.Join(root, pkg)
				if out, err := cmd.CombinedOutput(); err != nil {
					return nil, fmt.Errorf("%w\n%s", err, tail(out))
				}
				return executedLines(profile, prefix)
			}
			pattern := "^" + name + "$"
			baseline, err := run(pattern + "/^$")
			if err != nil {
				report("%s.%s: %v", pkg, name, err)
				return
			}
			ran, err := run(pattern)
			if err != nil {
				report("%s.%s: %v", pkg, name, err)
				return
			}
			for file, blocks := range baseline {
				for pos, count := range blocks {
					if ran[file][pos] <= count {
						delete(ran[file], pos)
					}
				}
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
	i := strings.LastIndexByte(symbol, '.')
	return symbol[:i], symbol[i+1:]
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

// Blocks on the same line can belong to different functions.
type lines map[string]map[position]int

func (l lines) within(at span) bool {
	for pos := range l[at.file] {
		if (pos.line > at.start.line || pos.line == at.start.line && pos.column >= at.start.column) &&
			(pos.line < at.end.line || pos.line == at.end.line && pos.column < at.end.column) {
			return true
		}
	}
	return false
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
		start, _, _ := strings.Cut(block, ",")
		row, col, _ := strings.Cut(start, ".")
		line, err := strconv.Atoi(row)
		if err != nil {
			return nil, fmt.Errorf("coverage profile: %w", err)
		}
		column, err := strconv.Atoi(col)
		if err != nil {
			return nil, fmt.Errorf("coverage profile: %w", err)
		}
		count, err := strconv.Atoi(block[strings.LastIndexByte(block, ' ')+1:])
		if err != nil {
			return nil, fmt.Errorf("coverage profile: %w", err)
		}
		name = strings.TrimPrefix(name, prefix) + ".go"
		if ran[name] == nil {
			ran[name] = map[position]int{}
		}
		ran[name][position{line, column}] = count
	}
	return ran, scanner.Err()
}
