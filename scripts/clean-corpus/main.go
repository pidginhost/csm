package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pidginhost/csm/internal/corpusgate"
)

func main() {
	manifestPath := flag.String("manifest", "scripts/clean-corpus/manifest.json", "pinned source manifest")
	cache := flag.String("cache", ".cache/clean-corpus-archives", "verified archive cache")
	destination := flag.String("destination", "", "new extraction directory")
	output := flag.String("output", "", "inventory output directory")
	libraries := flag.Bool("libraries", false, "read a library manifest, whose sources belong to no CMS")
	flag.Parse()
	prepare := run
	if *libraries {
		prepare = runLibraries
	}
	if err := prepare(*manifestPath, *cache, *destination, *output, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(manifestPath, cache, destination, output string, stdout io.Writer) error {
	var manifest corpusgate.Manifest
	if err := readManifest(manifestPath, destination, output, &manifest); err != nil {
		return err
	}
	rows, err := corpusgate.Prepare(context.Background(), manifest, cache, destination)
	if err != nil {
		return err
	}
	if err := writeEvidence(output, "manifest.json", manifest); err != nil {
		return err
	}
	if err := writeEvidence(output, "inventory.json", rows); err != nil {
		return err
	}
	return writeSummary(stdout, manifest, len(rows))
}

func runLibraries(manifestPath, cache, destination, output string, stdout io.Writer) error {
	// A string would lose the distinction between absent, empty and null.
	var input struct {
		Version int `json:"library_version"`
		Sources []struct {
			corpusgate.Source
			CMS json.RawMessage `json:"cms"`
		} `json:"sources"`
	}
	if err := readManifest(manifestPath, destination, output, &input); err != nil {
		return err
	}
	manifest := corpusgate.LibraryManifest{Version: input.Version}
	for _, s := range input.Sources {
		if s.CMS != nil {
			return fmt.Errorf("source %q: a library must not declare a cms", s.ID)
		}
		manifest.Sources = append(manifest.Sources, s.Source)
	}
	rows, err := corpusgate.PrepareLibraries(context.Background(), manifest, cache, destination)
	if err != nil {
		return err
	}
	// The archive checksums already prove the contents, and an inventory of
	// these releases would add megabytes to every pipeline's kept results.
	if err = writeEvidence(output, "libraries.json", manifest); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Verified and extracted %d files from %d pinned libraries\n", len(rows), len(manifest.Sources))
	return err
}

func readManifest(path, destination, output string, manifest any) error {
	if destination == "" || output == "" {
		return fmt.Errorf("destination and output are required")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied manifest path
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(manifest); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected data after corpus manifest")
	}
	return nil
}

func writeEvidence(output, name string, value any) error {
	if err := os.MkdirAll(output, 0700); err != nil {
		return err
	}
	return corpusgate.WriteJSON(filepath.Join(output, name), value)
}

// writeSummary reports which supported CMSs the corpus covers and which
// still lack clean-corpus evidence. A pending line records absent evidence,
// never a passing scan.
func writeSummary(w io.Writer, manifest corpusgate.Manifest, files int) error {
	sourced := map[string]bool{}
	for _, s := range manifest.Sources {
		sourced[s.CMS] = true
	}
	kinds := make([]string, 0, len(sourced))
	for k := range sourced {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	pending := append([]corpusgate.PendingCMS(nil), manifest.Pending...)
	sort.Slice(pending, func(i, j int) bool { return pending[i].CMS < pending[j].CMS })
	var b strings.Builder
	fmt.Fprintf(&b, "Verified and extracted %d files from %d pinned applications\n", files, len(manifest.Sources))
	fmt.Fprintf(&b, "sourced: %s\n", strings.Join(kinds, ", "))
	b.WriteString("pending (no clean-corpus evidence):\n")
	for _, p := range pending {
		fmt.Fprintf(&b, "  %s: %s\n", p.CMS, p.Reason)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
