//go:build qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

// TestExperimentBinaries runs the converter and the calibrator built from
// one clean revision, CRAWL_VERIFY_SHA, from CRAWL_VERIFY_DIR: the round-trip
// logs become a fresh bundle, and one replay passes its assertions while
// another, with an impossible one, exits 1 after writing its report.
// Missing variables fail: the gate never passes by skipping.
func TestExperimentBinaries(t *testing.T) {
	root := os.Getenv("CRAWL_VERIFY_DIR")
	if root == "" || os.Getenv("CRAWL_VERIFY_SHA") == "" {
		t.Fatal("missing verification location or revision")
	}
	// Both commands change directory before executing their binary.
	root = absolute(t, root)
	t.Setenv("CRAWL_VERIFY_DIR", root)
	dir, err := os.MkdirTemp(root, "evidence-")
	if err != nil {
		t.Fatal(err)
	}
	x, pass, fail := binaryExperiment(t, dir)
	for code, path := range []string{pass, fail} {
		got, r := runBinary(t, x, path, dir)
		if got != code || r.Acceptance == nil || r.Acceptance.Passed != (code == 0) || len(r.Acceptance.Failures) != code {
			t.Fatalf("exit %d, want %d with matching acceptance", got, code)
		}
		if code == 1 && (r.Acceptance.Failures[0].Assertion != "never" || r.Acceptance.Failures[0].Reason != "failed") {
			t.Fatal("wrong refusal")
		}
		if len(r.Runs) != 1 || r.Runs[0].FullBounds == nil || r.Runs[0].FullBounds.Validate() != nil {
			t.Fatal("missing measurement")
		}
	}
}

// binaryExperiment converts the round-trip logs with the rebuilt converter
// into fresh private outputs, under a salt and registry it creates, then
// writes a scoring experiment over that bundle and two assertions files
// bound to it: one requiring certified coverage, one also requiring an
// impossible detected value for the one episode. It returns the experiment,
// passing and failing paths.
func binaryExperiment(t *testing.T, dir string) (string, string, string) {
	t.Helper()
	dir = resolvedDir(t, dir)
	src, limits := absolute(t, roundTrip), absolute(t, testLimitsFile)
	// The inventory names its logs relative to the converter's package;
	// name the same copies by absolute path.
	var inventory map[string]any
	if err := json.Unmarshal(mustRead(t, filepath.Join(src, "inventory.json")), &inventory); err != nil {
		t.Fatal(err)
	}
	sites, _ := inventory["sites"].([]any)
	for _, s := range sites {
		site, _ := s.(map[string]any)
		logs, _ := site["logs"].([]any)
		for i, l := range logs {
			name, _ := l.(string)
			logs[i] = filepath.Join(src, filepath.Base(name))
		}
	}
	inventoryPath := writePrivate(t, dir, "inventory.json", inventory)
	records, volume, manifest := filepath.Join(dir, "records.jsonl"), filepath.Join(dir, "volume.jsonl"), filepath.Join(dir, "manifest.json")
	cmd := exec.Command(filepath.Join(os.Getenv("CRAWL_VERIFY_DIR"), "domlog-stream"), "convert", "--limits", limits, // #nosec G204 -- the verified build
		"--salt-file", filepath.Join(dir, "salt"), "--inventory", inventoryPath, "--labels", filepath.Join(src, "labels.json"),
		"--bot-evidence", filepath.Join(src, "bots.json"), "--out", records, "--volume-out", volume, "--manifest", manifest)
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		t.Fatal("converter failed")
	}
	raw := mustRead(t, manifest)
	m, err := crawlreplay.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := crawlreplay.DecodeManifest(mustRead(t, filepath.Join(src, "manifest.json")))
	if err != nil {
		t.Fatal(err)
	}
	if m.Tool.Revision != os.Getenv("CRAWL_VERIFY_SHA") || !m.Tool.Clean() || len(m.Sites) != len(golden.Sites) ||
		len(m.Outputs) != len(golden.Outputs) || m.Period != golden.Period {
		t.Fatal("converter revision, sites, outputs or period differ")
	}
	for i, s := range m.Sites {
		if s.Records != golden.Sites[i].Records || s.Lines != golden.Sites[i].Lines {
			t.Fatalf("site %d counts differ from the round trip", i)
		}
	}
	paths := map[string]string{"records": records, "volume": volume}
	for i, o := range m.Outputs {
		data := mustRead(t, paths[o.Kind])
		if o.Kind != golden.Outputs[i].Kind || o.Rows != golden.Outputs[i].Rows || o.SHA256 != digestOf(data) || o.Bytes != int64(len(data)) {
			t.Fatalf("%s output differs from its manifest or the round trip's counts", o.Kind)
		}
	}
	// The proof template certifies the round-trip period; rename its sites
	// by inventory position and bind it to the new manifest.
	var proof crawlreplay.CoverageProof
	if err = crawlreplay.DecodeStrictJSON(mustRead(t, "testdata/roundtrip-coverage.json"), &proof); err != nil || len(proof.Sites) != len(m.Sites) {
		t.Fatalf("proof template: %v", err)
	}
	for i := range proof.Sites {
		proof.Sites[i].Site = m.Sites[i].Site
	}
	proof.ManifestSHA256 = digestOf(raw)
	b := bundle{manifest: manifest, records: records, volume: volume, coverage: writePrivate(t, dir, "coverage.json", proof), period: m.Period}
	x := fullExperiment(b)
	x.Truth = attackTruth(t, records)
	path := writePrivate(t, dir, "experiment.json", x)
	cov := assertion{Name: "coverage", Metric: "certified_coverage", Statistic: "value", Op: ">=", Limit: 1, MinSamples: 1, Units: "bool"}
	never := assertion{Name: "never", Metric: "episode_detected", Statistic: "value", Op: ">=", Limit: 2, MinSamples: 1, Units: "bool"}
	return path, writeAssertions(t, path, cov), writeAssertions(t, path, cov, never)
}

// attackTruth names the one labeled attack episode in the converted
// records with its L1 key, that key's L2 parent and the site key.
func attackTruth(t *testing.T, records string) []crawlreplay.EpisodeTruth {
	t.Helper()
	found := map[string]crawlreplay.EpisodeTruth{}
	err := crawlreplay.ReadRecords(bytes.NewReader(mustRead(t, records)), func(r crawlreplay.Record) error {
		if keys := crawlreplay.SessionKeys(&r); r.Episode != "" && r.Label == crawlreplay.LabelAttack && len(keys) == 3 {
			found[r.Site+" "+r.Episode+" "+keys[2].Key] = crawlreplay.EpisodeTruth{Episode: r.Episode, Label: r.Label, Site: r.Site, Keys: keys}
		}
		return nil
	})
	if err != nil || len(found) != 1 {
		t.Fatalf("labeled attack: %v, %d episode keys", err, len(found))
	}
	for _, tr := range found {
		return []crawlreplay.EpisodeTruth{tr}
	}
	return nil
}

// runBinary replays x with the rebuilt calibrator, measuring and profiling
// into a fresh private directory, and returns its exit status and report
// after checking its output, file modes, revisions and digests.
func runBinary(t *testing.T, x, path, dir string) (int, report) {
	t.Helper()
	call, err := os.MkdirTemp(resolvedDir(t, dir), "call-")
	if err != nil {
		t.Fatal(err)
	}
	bounds, profiles, out := filepath.Join(call, "bounds"), filepath.Join(call, "profiles"), filepath.Join(call, "report.json")
	for _, d := range []string{bounds, profiles} {
		if err = os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	limits := absolute(t, testLimitsFile)
	cmd := exec.Command(filepath.Join(os.Getenv("CRAWL_VERIFY_DIR"), "crawl-calibrate"), "--experiment", x, "--limits", limits, // #nosec G204 -- the verified build
		"--assertions", path, "--out", out, "--full-bounds", bounds, "--profile", profiles)
	cmd.Dir = call
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	var exit *exec.ExitError
	if err = cmd.Run(); errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	switch {
	case stdout.Len() != 0:
		t.Fatal("calibrator wrote to stdout")
	case code == 0 && stderr.Len() != 0, code == 1 && stderr.String() != "crawl-calibrate: "+string(errAcceptance)+"\n", code < 0 || code > 1:
		t.Fatalf("unexpected calibrator exit or stderr (exit %d)", code)
	}
	sha := os.Getenv("CRAWL_VERIFY_SHA")
	r := readReport(t, out)
	var spec experiment
	if err = json.Unmarshal(mustRead(t, x), &spec); err != nil || len(spec.Bundles) != 1 {
		t.Fatalf("experiment: %v", err)
	}
	p := r.Provenance
	switch {
	case p.Calibrator.Revision != sha || !p.Calibrator.Clean():
		t.Fatal("calibrator revision")
	case len(p.Bundles) != 1 || p.Bundles[0].Converter.Revision != sha || !p.Bundles[0].Converter.Clean():
		t.Fatal("converter revision")
	case p.ExperimentSHA256 != digestOf(mustRead(t, x)), p.LimitsSHA256 != digestOf(mustRead(t, limits)),
		p.Bundles[0].ManifestSHA256 != digestOf(mustRead(t, spec.Bundles[0].Manifest)),
		p.Bundles[0].ProofSHA256 != digestOf(mustRead(t, spec.Bundles[0].Coverage)), p.Coverage != coverageCertified:
		t.Fatal("control or bundle digests")
	case r.Acceptance == nil || r.Acceptance.AssertionsSHA256 != digestOf(mustRead(t, path)) || r.Acceptance.WorkloadRevision != p.ExperimentSHA256:
		t.Fatal("assertion digests")
	}
	for name, mode := range map[string]os.FileMode{out: 0o600, filepath.Join(bounds, "run-0"): os.ModeDir | 0o700,
		filepath.Join(bounds, "run-0", "full-bounds.snapshot"): 0o600, filepath.Join(profiles, "cpu-0.pprof"): 0o600,
		filepath.Join(profiles, "heap-0.pprof"): 0o600, filepath.Join(profiles, "allocs-0.pprof"): 0o600} {
		fi, err := os.Lstat(name)
		if err != nil || fi.Mode() != mode || (!fi.IsDir() && fi.Size() == 0) {
			t.Fatalf("%s: %v %v", filepath.Base(name), fi, err)
		}
	}
	return code, r
}

// resolvedDir names dir without symlinks, as the calibrator requires of
// its measurement directories and report parent.
func resolvedDir(t *testing.T, dir string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func absolute(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// writePrivate stores v as JSON in a new private file in dir.
func writePrivate(t *testing.T, dir, name string, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- inside the private verification directory
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.Write(raw)
	if err = errors.Join(writeErr, f.Close()); err != nil {
		t.Fatal(err)
	}
	return path
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
