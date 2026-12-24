// parsergate checks that every function that parses input is known, and that
// a fuzz target runs those that read input from outside.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"path"
	"slices"
	"strings"
)

// exemptSources are the origins that need no fuzz target. Input of a hosting
// account, a network peer, an outside service or an unprivileged worker does.
var exemptSources = []string{"notparser", "operator", "own", "rootconfig", "tool"}

type inventory struct {
	// Fuzzed maps a parser to a fuzz target that runs it.
	Fuzzed map[string]string `json:"fuzzed"`
	// Exempt maps a source to its parsers and the origin of their input.
	Exempt map[string]map[string]string `json:"exempt"`
}

// check compares the inventory with the source tree.
func (inv inventory) check(source sources) []string {
	var problems []string
	listed := map[string]bool{}
	list := func(name string) {
		switch _, ok := source.parsers[name]; {
		case !ok:
			problems = append(problems, name+": no such parser")
		case listed[name]:
			problems = append(problems, name+": listed more than once")
		}
		listed[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(inv.Fuzzed)) {
		list(name)
		if target := inv.Fuzzed[name]; !source.targets[target] {
			problems = append(problems, fmt.Sprintf("%s: no fuzz target %s", name, target))
		}
	}
	for _, from := range slices.Sorted(maps.Keys(inv.Exempt)) {
		if !slices.Contains(exemptSources, from) {
			problems = append(problems, from+": input from this source needs a fuzz target")
		}
		for _, name := range slices.Sorted(maps.Keys(inv.Exempt[from])) {
			list(name)
			if strings.TrimSpace(inv.Exempt[from][name]) == "" {
				problems = append(problems, name+": exempt without a reason")
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(source.parsers)) {
		if !listed[name] {
			problems = append(problems, name+": not in the inventory")
		}
	}
	return problems
}

// The inventory contains only objects with string leaves. Decoding it
// directly into maps would silently overwrite duplicate classifications.
func checkObject(d *json.Decoder, depth int) error {
	if depth > 3 {
		return errors.New("inventory nested too deeply")
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return fmt.Errorf("invalid or duplicate key %q", key)
		}
		if depth == 1 && name != "exempt" && name != "fuzzed" {
			return fmt.Errorf("unknown field %q", name)
		}
		seen[name] = true
		v, err := d.Token()
		if err != nil {
			return err
		}
		if v == json.Delim('{') {
			if err := checkObject(d, depth+1); err != nil {
				return err
			}
		} else if _, ok := v.(string); !ok {
			return fmt.Errorf("invalid entry for %q", name)
		}
	}
	_, err := d.Token()
	return err
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("parsergate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", ".", "repository root")
	name := flags.String("inventory", "scripts/parser-inventory.json", "inventory path relative to root")
	runTargets := flags.Bool("reach", false, "run the fuzz targets and check that they reach their parsers")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	tree := os.DirFS(*root)
	data, err := fs.ReadFile(tree, path.Clean(*name))
	if err != nil {
		return err
	}
	var inv inventory
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return fmt.Errorf("%s: expected an inventory object", *name)
	}
	if err = checkObject(decoder, 1); err != nil {
		return fmt.Errorf("%s: %w", *name, err)
	}
	if err = json.Unmarshal(data, &inv); err != nil {
		return fmt.Errorf("%s: %w", *name, err)
	}
	source, err := scan(tree)
	if err != nil {
		return err
	}
	problems := inv.check(source)
	if len(problems) == 0 && *runTargets {
		if problems, err = reach(ctx, *root, source, inv.Fuzzed); err != nil {
			return err
		}
	}
	for _, problem := range problems {
		fmt.Fprintln(stdout, problem)
	}
	if len(problems) != 0 {
		return fmt.Errorf("parser inventory: %d problems", len(problems))
	}
	covered := "with a fuzz target"
	if *runTargets {
		covered = "reached by their fuzz target"
	}
	fmt.Fprintf(stdout, "Parser inventory: %d parsers, %d %s.\n", len(source.parsers), len(inv.Fuzzed), covered)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
