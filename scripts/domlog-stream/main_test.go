package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

const ts = "[26/Sep/2026:19:00:00 +0000]"

func cleanTool() crawlreplay.ToolRevision {
	return crawlreplay.ToolRevision{Revision: strings.Repeat("a", 40), GoVersion: "go-test"}
}

// testNow is after every synthetic recording period.
var testNow = time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC)

func testEnv() env {
	return env{fs: osFS{}, now: func() time.Time { return testNow }, revision: cleanTool}
}

type fixture struct {
	dir, salt, registry, inventory, labels, evidence, out, volume, manifest string
}

func newFixture(t *testing.T, lines map[string]string, gzipped map[string]bool) fixture {
	t.Helper()
	dir := t.TempDir()
	f := fixture{
		dir: dir, salt: filepath.Join(dir, "salt"), registry: testRegistryPath(dir), inventory: filepath.Join(dir, "inventory.json"),
		labels: filepath.Join(dir, "labels.json"), evidence: filepath.Join(dir, "bots.json"), out: filepath.Join(dir, "records.jsonl.gz"),
		volume: filepath.Join(dir, "volume.jsonl.gz"), manifest: filepath.Join(dir, "manifest.json"),
	}
	if err := os.WriteFile(f.salt, bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, body := range lines {
		path := filepath.Join(dir, name)
		data := []byte(body)
		if gzipped[name] {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(data); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			data = buf.Bytes()
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inv := `{"period":{"from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z"},
	 "sites":[{"name":"example.com","account":"acct1","aliases":["example.com","www.example.com"],
	  "logs":["` + filepath.Join(dir, "example.com") + `","` + filepath.Join(dir, "example.com-ssl_log.gz") + `"]},
	 {"name":"shop.example","account":"acct2","aliases":["shop.example"],"logs":["` + filepath.Join(dir, "shop.example") + `"]}],
	 "trusted_proxies":["198.51.100.9"],"infrastructure":["192.0.2.200"]}`
	if err := os.WriteFile(f.inventory, []byte(inv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.evidence, []byte(googlebotEvidence), 0o600); err != nil {
		t.Fatal(err)
	}
	labels := `{"labels":[
	 {"site":"example.com","from":"2026-09-26T19:00:00Z","to":"2026-09-26T20:00:00Z","label":"attack","episode":"e1","name_prefixes":["filter_"]},
	 {"site":"example.com","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z","label":"healthy"}]}`
	if err := os.WriteFile(f.labels, []byte(labels), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) args() []string {
	return append(append([]string{"convert", "--salt-file", f.salt}, registryArgs(f.registry)...), "--inventory", f.inventory, "--labels", f.labels,
		"--bot-evidence", f.evidence, "--out", f.out, "--volume-out", f.volume, "--manifest", f.manifest, "--limits", testLimitsFile)
}

// testLimitsFile is the synthetic limits file both commands share.
const testLimitsFile = "../crawl-calibrate/testdata/limits.json"

func testLimits(tb testing.TB) crawlreplay.ExperimentLimits {
	tb.Helper()
	raw, err := os.ReadFile(testLimitsFile)
	if err != nil {
		tb.Fatal(err)
	}
	l, err := crawlreplay.ParseLimits(raw)
	if err != nil {
		tb.Fatal(err)
	}
	return l
}

// testLedger is a fresh conversion ledger under the shared limits.
func testLedger(tb testing.TB) *ledger {
	tb.Helper()
	g, err := newLedger(testLimits(tb))
	if err != nil {
		tb.Fatal(err)
	}
	return g
}

// editedLimits writes a private copy of the shared limits after edit and
// returns its path.
func editedLimits(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(mustRead(t, testLimitsFile), &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "limits.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// argsWithLimits is args with the limits pair naming an edited private copy.
func (f fixture) argsWithLimits(t *testing.T, edit func(fixture, map[string]any)) []string {
	t.Helper()
	args := f.args()
	args[slices.Index(args, "--limits")+1] = editedLimits(t, func(m map[string]any) { edit(f, m) })
	return args
}

// withoutFlag drops flag and its value.
func withoutFlag(args []string, flag string) []string {
	at := slices.Index(args, flag)
	return append(args[:at:at], args[at+2:]...)
}

// assertNoOutputs is what TestConvertRefusalsWriteNothing ends with: a
// refusal publishes nothing, leaves no staging file and saves no registry
// for a salt that had none.
func assertNoOutputs(t *testing.T, f fixture) {
	t.Helper()
	assertUnpublished(t, f)
	if _, err := os.Lstat(f.registry); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refusal saved a registry: %v", err)
	}
}

// assertUnpublished checks that no final output or staging file remains.
func assertUnpublished(t *testing.T, f fixture) {
	t.Helper()
	for _, p := range []string{f.out, f.volume, f.manifest} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refusal left %s: %v", filepath.Base(p), err)
		}
	}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".domlog-stream-") {
			t.Fatalf("refusal left %s", e.Name())
		}
	}
}

// inputSizes lists every present input but the limits file by path: its
// size on disk and after decompression, gzip known by its magic. The salt
// is only stat'ed.
func inputSizes(t *testing.T, f fixture) map[string][2]int64 {
	t.Helper()
	info, err := os.Stat(f.salt)
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string][2]int64{f.salt: {info.Size(), info.Size()}}
	inv, err := parseInventory(mustRead(t, f.inventory))
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{f.inventory, f.labels, f.evidence}
	if _, err = os.Lstat(f.registry); err == nil {
		paths = append(paths, f.registry)
	}
	for _, s := range inv.Sites {
		paths = append(paths, s.Logs...)
	}
	for _, p := range paths {
		raw := mustRead(t, p)
		inflated := int64(len(raw))
		if len(raw) > 1 && raw[0] == 0x1f && raw[1] == 0x8b {
			inflated = int64(len(readGz(t, p)))
		}
		sizes[p] = [2]int64{int64(len(raw)), inflated}
	}
	return sizes
}

func largestOnDisk(t *testing.T, f fixture) int64 {
	t.Helper()
	var n int64
	for _, s := range inputSizes(t, f) {
		n = max(n, s[0])
	}
	return n
}

func largestInflated(t *testing.T, f fixture) int64 {
	t.Helper()
	var n int64
	for _, s := range inputSizes(t, f) {
		n = max(n, s[1])
	}
	return n
}

// registryArgs names the registry for a salt the test wrote itself, and
// marks its first conversion as an operator does once for such a salt.
func registryArgs(registry string) []string {
	if _, err := os.Lstat(registry); errors.Is(err, os.ErrNotExist) {
		return []string{"--registry", registry, "--new-registry"}
	}
	return []string{"--registry", registry}
}

// googlebotEvidence proves the googlebot range on the fixture day.
const googlebotEvidence = `{"format_version":1,"d2_revision":"` + d2Revision + `","config_sha256":"` + d2Config + `",
 "proofs":[{"bot":"googlebot","kind":"range","prefix":"203.0.113.0/24","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z"}]}`

const (
	d2Revision = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	d2Config   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func defaultLogs() (map[string]string, map[string]bool) {
	plain := strings.Join([]string{
		`192.0.2.10 - - ` + ts + ` "GET /category/?filter_color=red HTTP/1.1" 200 5 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - ` + ts + ` "GET /category/?filter_size=m HTTP/1.1" 200 5 "https://www.example.com/c/" "Mozilla/5.0"`,
		`198.51.100.9 - - ` + ts + ` "GET /shop/?s=ring HTTP/1.1" 200 5 "-" "Mozilla/5.0" "garbage, 192.0.2.11"`,
		`198.51.100.9 - - ` + ts + ` "GET /shop/?s=ring HTTP/1.1" 200 5 "-" "Mozilla/5.0"`,
		`203.0.113.5 - - ` + ts + ` "GET /?p=1 HTTP/1.1" 200 5 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"`,
		`192.0.2.200 - - ` + ts + ` "GET /status?x=1 HTTP/1.1" 200 5 "-" "probe"`,
		`192.0.2.12 - - ` + ts + ` "GET /style.css HTTP/1.1" 200 5 "-" "Mozilla/5.0"`,
		`not a log line`,
		`192.0.2.13 - - [bad-time] "GET / HTTP/1.1" 200 5`,
		`192.0.2.14 - - ` + ts + ` "GET /` + strings.Repeat("a", 70000) + ` HTTP/1.1" 414 0 "-" "-"`,
	}, "\n") + "\n"
	ssl := `192.0.2.10 - - [26/Sep/2026:19:01:00 +0000] "GET /category/?filter_color=blue HTTP/2" 200 5 "-" "Mozilla/5.0"` + "\r\n"
	shop := `192.0.2.10 - - [26/Sep/2026:19:02:00 +0000] "GET /category/?filter_color=red HTTP/1.1" 500 5 "-" "Mozilla/5.0"` + "\n"
	return map[string]string{"example.com": plain, "example.com-ssl_log.gz": ssl, "shop.example": shop},
		map[string]bool{"example.com-ssl_log.gz": true}
}

func readGz(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func convertOK(t *testing.T, f fixture) ([]crawlreplay.Record, []crawlreplay.Volume, crawlreplay.Manifest) {
	t.Helper()
	var out bytes.Buffer
	if err := run(f.args(), &out, testEnv()); err != nil {
		t.Fatalf("convert: %v", err)
	}
	for _, want := range []string{"lines: 12\n", "records: 9\n", "ns/line: ", "platform: "} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("summary lacks %q: %s", want, out.String())
		}
	}
	var recs []crawlreplay.Record
	if err := crawlreplay.ReadRecords(bytes.NewReader(readGz(t, f.out)), func(r crawlreplay.Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var vols []crawlreplay.Volume
	if err := crawlreplay.ReadVolume(bytes.NewReader(readGz(t, f.volume)), func(v crawlreplay.Volume) error {
		vols = append(vols, v)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	m, err := crawlreplay.DecodeManifest(raw)
	if err != nil {
		t.Fatalf("manifest is not canonical: %v", err)
	}
	return recs, vols, m
}

func TestConvertWritesNoRawIdentity(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	convertOK(t, f)
	for _, path := range []string{f.out, f.volume} {
		body := string(readGz(t, path))
		for _, raw := range []string{"example.com", "shop.example", "192.0.2", "198.51.100", "203.0.113", "filter_", "category", "Mozilla", "acct1", "ring"} {
			if strings.Contains(body, raw) {
				t.Fatalf("%s leaks %q", filepath.Base(path), raw)
			}
		}
	}
	m, err := os.ReadFile(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"example.com", "acct1", f.dir} {
		if strings.Contains(string(m), raw) {
			t.Fatalf("manifest leaks %q", raw)
		}
	}
}

func TestConvertPseudonymsJoinFindingStreams(t *testing.T) {
	logs, gz := defaultLogs()
	recs, _, _ := convertOK(t, newFixture(t, logs, gz))
	// The same salt maps these names to these pseudonyms in scripts/finding-stream.
	if recs[0].Site != "dom-a01dff.example" || recs[0].Account != "acct-7044eb" {
		t.Fatalf("site/account pseudonyms %s %s do not match finding-stream", recs[0].Site, recs[0].Account)
	}
	if recs[len(recs)-1].Site != "dom-dcef08.example" {
		t.Fatalf("second site pseudonym %s", recs[len(recs)-1].Site)
	}
}

func TestConvertRecordsKeepEqualityHierarchyAndAttribution(t *testing.T) {
	logs, gz := defaultLogs()
	recs, _, m := convertOK(t, newFixture(t, logs, gz))
	if len(recs) != 9 {
		t.Fatalf("records = %d, want 8 for the first site and 1 for the second", len(recs))
	}
	red, size, proxied, lost, bot, infra, static, blue := recs[0], recs[1], recs[2], recs[3], recs[4], recs[5], recs[6], recs[7]
	if red.Binding == "" || red.Binding != size.Binding || red.Binding != blue.Binding {
		t.Fatal("one client must keep one binding across lines and files")
	}
	if red.L2 != size.L2 || red.L2 != blue.L2 || red.L1 == size.L1 || red.L1 != blue.L1 {
		t.Fatalf("hierarchy lost: %+v %+v %+v", red, size, blue)
	}
	if red.Class != crawlreplay.ClassExpensive || static.Class != crawlreplay.ClassOther || static.L1 != "" {
		t.Fatal("classes wrong")
	}
	if size.Referer != crawlreplay.RefSameSite || red.Referer != crawlreplay.RefNone {
		t.Fatal("Referer classes wrong")
	}
	if proxied.Binding == "" || proxied.Binding == red.Binding || lost.Binding != "" {
		t.Fatalf("trusted proxy attribution wrong: %+v %+v", proxied, lost)
	}
	if bot.Bot != "googlebot" || bot.BotProof != crawlreplay.BotProofRange || !infra.Infra || red.Bot != "" {
		t.Fatalf("bot/infrastructure labels wrong: %+v %+v", bot, infra)
	}
	if red.Label != crawlreplay.LabelAttack || red.Episode != "e-f4120e75fd2f006b" || proxied.Label != crawlreplay.LabelHealthy {
		t.Fatalf("labels wrong: %+v %+v", red, proxied)
	}
	if blue.File != 1 || blue.Seq != 11 || red.Seq != 1 {
		t.Fatalf("logged order lost: file %d seq %d/%d", blue.File, blue.Seq, red.Seq)
	}
	s := m.Sites[0]
	if s.Lines != 11 || s.Oversized != 1 || s.Rejected != 1 || s.TimeInvalid != 1 || s.AttributionLoss != 1 ||
		s.Infrastructure != 1 || s.Records != 8 || s.Labels["attack"] != 3 {
		t.Fatalf("site counts = %+v", s)
	}
	if s.Extent == nil || s.Extent.To-s.Extent.From != 1 {
		t.Fatalf("observed extent = %+v", s.Extent)
	}
}

func TestConvertManifestMatchesOutputs(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	_, vols, m := convertOK(t, f)
	for _, o := range m.Outputs {
		path := map[string]string{"records": f.out, "volume": f.volume}[o.Kind]
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != o.SHA256 || int64(len(raw)) != o.Bytes {
			t.Fatalf("%s digest mismatch", o.Kind)
		}
	}
	if len(m.Inputs) != 3 || m.Inputs[1].Ordinal != 1 || m.StreamVersion != crawlreplay.StreamVersion {
		t.Fatalf("inputs = %+v", m.Inputs)
	}
	var lines int64
	for _, v := range vols {
		lines += v.Lines
	}
	if lines != 9 {
		t.Fatalf("volume lines = %d, want every timed line (9)", lines)
	}
}

func TestConvertIsDeterministic(t *testing.T) {
	logs, gz := defaultLogs()
	a, b := newFixture(t, logs, gz), newFixture(t, logs, gz)
	recA, _, _ := convertOK(t, a)
	recB, _, _ := convertOK(t, b)
	if len(recA) != len(recB) {
		t.Fatal("record counts differ")
	}
	for i := range recA {
		if recA[i] != recB[i] {
			t.Fatalf("record %d differs between runs with one salt", i)
		}
	}
}

func TestConvertRefusalsWriteNothing(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	if err := os.WriteFile(f.volume, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(f.args(), io.Discard, testEnv()); !errors.Is(err, errOutputs) {
		t.Fatalf("existing output: %v", err)
	}
	_ = os.Remove(f.volume)
	dirty := testEnv()
	dirty.revision = func() crawlreplay.ToolRevision { return crawlreplay.ToolRevision{Dirty: true} }
	if err := run(f.args(), io.Discard, dirty); !errors.Is(err, errDirtyBuild) {
		t.Fatalf("dirty build: %v", err)
	}
	_ = os.Remove(filepath.Join(f.dir, "shop.example"))
	if err := run(f.args(), io.Discard, testEnv()); !errors.Is(err, errInput) {
		t.Fatalf("missing log: %v", err)
	}
	assertNoOutputs(t, f)
}

func TestConvertEnforcesLimits(t *testing.T) {
	logs, gz := defaultLogs()
	if len(logs) != 3 || logs["shop.example"] == "" {
		t.Fatal("want three inputs for two inventory sites")
	}
	logs["shop.example"], gz["shop.example"] = strings.Repeat(logs["shop.example"], 2_000), true // compresses far below its size
	control := newFixture(t, logs, gz)
	if int64(len(logs["shop.example"])) <= largestOnDisk(t, control)+1 {
		t.Fatal("inflated test would not cross cap")
	}
	if err := run(control.args(), io.Discard, testEnv()); err != nil {
		t.Fatal(err)
	}
	// Only the inflated shop log crosses the per-file cap of "inflated".
	shop := filepath.Join(control.dir, "shop.example")
	for path, size := range inputSizes(t, control) {
		if path != shop && size[1] > largestOnDisk(t, control)+1 {
			t.Fatalf("%s would cross the inflated cap too", filepath.Base(path))
		}
	}
	for name, edit := range map[string]func(f fixture, m map[string]any){
		"inflated": func(f fixture, m map[string]any) { m["max_input_bytes"] = largestOnDisk(t, f) + 1 },
		"total":    func(f fixture, m map[string]any) { m["max_total_input_bytes"] = largestInflated(t, f) },
		"rows":     func(_ fixture, m map[string]any) { m["max_rows"] = 1 },
		"records":  func(_ fixture, m map[string]any) { m["max_site_records"] = 1 },
		"sites":    func(_ fixture, m map[string]any) { m["max_sites"] = 1 },
		"entries":  func(_ fixture, m map[string]any) { m["max_entries"] = 1 },
		"coverage": func(_ fixture, m map[string]any) { m["max_coverage_minutes"] = 60 }, // the period is one day
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, logs, gz)
			if err := run(f.argsWithLimits(t, edit), io.Discard, testEnv()); !errors.Is(err, errLimits) {
				t.Fatalf("err = %v, want errLimits", err)
			}
			assertNoOutputs(t, f) // the check TestConvertRefusalsWriteNothing ends with, extracted
		})
	}

	// A cap that fails while logs are read, with a new episode pending,
	// leaves the registry an earlier bundle saved byte for byte.
	before := mustRead(t, control.registry)
	late := control
	late.out, late.volume, late.manifest, late.labels = control.out+".late", control.volume+".late", control.manifest+".late", control.labels+".late"
	if err := os.WriteFile(late.labels, bytes.ReplaceAll(mustRead(t, control.labels), []byte(`"e1"`), []byte(`"e2"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(late.argsWithLimits(t, func(_ fixture, m map[string]any) { m["max_site_records"] = 1 }), io.Discard, testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("late cap: err = %v, want errLimits", err)
	}
	if !bytes.Equal(before, mustRead(t, control.registry)) {
		t.Fatal("a late cap failure changed the existing registry")
	}
	assertUnpublished(t, late)
}

// TestConvertLimitBoundaries holds each cap the fixture can meet exactly,
// with a saved registry among the inputs: the need passes and one less is
// refused. A total one byte short of each input, in read order, is a limits
// refusal whichever helper reads that input.
func TestConvertLimitBoundaries(t *testing.T) {
	logs, gz := defaultLogs()
	control := newFixture(t, logs, gz)
	_, _, m := convertOK(t, control)
	sizes := inputSizes(t, control)
	var total, rows, records int64
	for _, size := range sizes {
		total += size[1]
	}
	for _, o := range m.Outputs {
		rows += o.Rows
	}
	for _, s := range m.Sites {
		records = max(records, s.Records)
	}
	try := func(name string, limit int64) error {
		f, suffix := control, fmt.Sprintf(".%s-%d", name, limit)
		f.out, f.volume, f.manifest = control.out+suffix, control.volume+suffix, control.manifest+suffix
		return run(f.argsWithLimits(t, func(_ fixture, m map[string]any) { m[name] = limit }), io.Discard, testEnv())
	}
	for name, need := range map[string]int64{
		"max_input_bytes": largestInflated(t, control), "max_total_input_bytes": total, "max_rows": rows,
		"max_site_records": records, "max_sites": int64(len(m.Sites)), "max_coverage_minutes": m.Period.To - m.Period.From + 1,
	} {
		if err := try(name, need); err != nil {
			t.Errorf("%s = %d, the need: %v", name, need, err)
		}
		if err := try(name, need-1); !errors.Is(err, errLimits) {
			t.Errorf("%s = %d, one less than needed: err = %v, want errLimits", name, need-1, err)
		}
	}
	inv, err := parseInventory(mustRead(t, control.inventory))
	if err != nil {
		t.Fatal(err)
	}
	order := []string{control.salt, control.registry, control.inventory, control.labels, control.evidence}
	for _, s := range inv.Sites {
		order = append(order, s.Logs...)
	}
	if len(order) != len(sizes) {
		t.Fatalf("read order names %d inputs, fixture has %d", len(order), len(sizes))
	}
	var read int64
	for _, p := range order {
		read += sizes[p][1]
		if err := try("max_total_input_bytes", read-1); !errors.Is(err, errLimits) {
			t.Errorf("total one byte short of %s: err = %v, want errLimits", filepath.Base(p), err)
		}
	}
}

// TestEntriesChargedBeforeGrowth refuses a collision-set entry, untimed
// ranges and registry additions past max_entries without keeping them.
func TestEntriesChargedBeforeGrowth(t *testing.T) {
	l := testLimits(t)
	l.MaxEntries = 1
	tight := func() *ledger {
		g, err := newLedger(l)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	ps := newPseudonyms(nil, nil, tight())
	for _, v := range []string{"a", "a"} {
		if _, _, err := ps.name("crawl-key", []byte(v), 8); err != nil {
			t.Fatalf("one pseudonym, issued again: %v", err)
		}
	}
	if _, _, err := ps.name("crawl-key", []byte("b"), 8); !errors.Is(err, errLimits) || len(ps.seen["crawl-key"]) != 1 {
		t.Fatalf("second pseudonym: err = %v, kept %d", err, len(ps.seen["crawl-key"]))
	}
	u := &untimedRun{g: tight(), counts: [lostCategories]int64{lostRejected: 1, lostIncomplete: 1}}
	var sm crawlreplay.SiteManifest
	if err := u.close(&sm, 0); !errors.Is(err, errLimits) || len(sm.Untimed) != 0 {
		t.Fatalf("two untimed ranges: err = %v, kept %d", err, len(sm.Untimed))
	}
	r, err := openRegistry(osFS{}, testRegistryPath(t.TempDir()), "0123456789ab", tight())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	err = r.add(map[string]string{"acct-aaaaaa": strings.Repeat("a", 64), "acct-bbbbbb": strings.Repeat("b", 64)})
	if !errors.Is(err, errLimits) || len(r.Names) != 0 {
		t.Fatalf("two registry additions: err = %v, kept %d", err, len(r.Names))
	}
}

func TestConvertRequiresLimits(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	if err := run(withoutFlag(f.args(), "--limits"), io.Discard, testEnv()); !errors.Is(err, errUsage) {
		t.Fatalf("err = %v, want errUsage", err)
	}
	if err := run(f.argsWithLimits(t, func(_ fixture, m map[string]any) { m["max_rows"] = 0 }), io.Discard, testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("zero limit: err = %v, want errLimits", err)
	}
}

// period opens a synthetic inventory with a valid recording period.
const period = `{"period":{"from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z"},`

func TestInventoryAndLabelValidation(t *testing.T) {
	for name, inv := range map[string]string{
		"no sites":       period + `"sites":[]}`,
		"upper name":     period + `"sites":[{"name":"Example.com","account":"a","aliases":["Example.com"],"logs":["x"]}]}`,
		"alias missing":  period + `"sites":[{"name":"example.com","account":"a","aliases":["www.example.com"],"logs":["x"]}]}`,
		"duplicate log":  period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]},{"name":"b.example","account":"b","aliases":["b.example"],"logs":["x"]}]}`,
		"bad proxy":      period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}],"trusted_proxies":["not-an-ip"]}`,
		"unknown field":  period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"],"path":"/home"}]}`,
		"bot list":       period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}],"bot_ranges":{"googlebot":["203.0.113.0/24"]}}`,
		"zoned infra ip": period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}],"infrastructure":["2001:db8::1%eth0"]}`,
		"no period":      `{"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}]}`,
		"reversed period": `{"period":{"from":"2026-09-27T00:00:00Z","to":"2026-09-26T00:00:00Z"},` +
			`"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}]}`,
		"unaligned period": `{"period":{"from":"2026-09-26T00:00:30Z","to":"2026-09-27T00:00:00Z"},` +
			`"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}]}`,
	} {
		if _, err := parseInventory([]byte(inv)); !errors.Is(err, errInventory) {
			t.Errorf("%s: %v, want errInventory", name, err)
		}
	}
	inv, err := parseInventory([]byte(period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, lf := range map[string]string{
		"unknown site":    `{"labels":[{"site":"b.example","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z","label":"healthy"}]}`,
		"reversed range":  `{"labels":[{"site":"a.example","from":"2026-09-27T00:00:00Z","to":"2026-09-26T00:00:00Z","label":"healthy"}]}`,
		"attack no ep":    `{"labels":[{"site":"a.example","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z","label":"attack"}]}`,
		"healthy with ep": `{"labels":[{"site":"a.example","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z","label":"healthy","episode":"x"}]}`,
		"upper prefix":    `{"labels":[{"site":"a.example","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z","label":"healthy","name_prefixes":["Filter_"]}]}`,
		"bad label":       `{"labels":[{"site":"a.example","from":"2026-09-26T00:00:00Z","to":"2026-09-27T00:00:00Z","label":"bot"}]}`,
	} {
		if _, err := parseLabels([]byte(lf), inv); !errors.Is(err, errLabels) {
			t.Errorf("%s: %v, want errLabels", name, err)
		}
	}
}

func TestSaltMustBePrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "salt")
	if err := os.WriteFile(path, bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateSalt(osFS{}, path, testLedger(t)); !errors.Is(err, errSaltUnsafe) {
		t.Fatalf("world-readable salt: %v", err)
	}
	created := filepath.Join(dir, "new", "salt")
	salt, isNew, err := loadOrCreateSalt(osFS{}, created, testLedger(t))
	if err != nil || len(salt) != 32 || !isNew {
		t.Fatalf("create: new %v, %v", isNew, err)
	}
	again, isNew, err := loadOrCreateSalt(osFS{}, created, testLedger(t))
	if err != nil || isNew || !bytes.Equal(again, salt) {
		t.Fatalf("reload: new %v, %v", isNew, err)
	}
	info, err := os.Stat(created)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("created salt mode %v %v", info.Mode(), err)
	}
}

func TestConvertEpisodeNamesArePseudonyms(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	labels, err := os.ReadFile(f.labels)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.labels, bytes.ReplaceAll(labels, []byte(`"e1"`), []byte(`"acct1"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err = run(f.args(), &stdout, testEnv()); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{readGz(t, f.out), readGz(t, f.volume), manifest, stdout.Bytes()} {
		for _, raw := range []string{"acct1", "example.com", "shop.example", f.dir, "filter_", "Mozilla", "192.0.2.10"} {
			if bytes.Contains(body, []byte(raw)) {
				t.Fatalf("output leaks synthetic marker %q", raw)
			}
		}
	}
	var episodes []string
	if err = crawlreplay.ReadRecords(bytes.NewReader(readGz(t, f.out)), func(r crawlreplay.Record) error {
		if r.Episode != "" {
			episodes = append(episodes, r.Episode)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(episodes) != 3 || episodes[0] != episodes[1] || episodes[0] != episodes[2] {
		t.Fatalf("episode equality lost: %v", episodes)
	}
}

type failingPrivateWriter struct{}

func (failingPrivateWriter) Write([]byte) (int, error) {
	return 0, &os.PathError{Op: "write", Path: "/private/example.com/acct1", Err: os.ErrPermission}
}

func TestConvertWriteFailureDoesNotLeak(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	data, err := os.ReadFile(f.inventory)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := parseInventory(data)
	if err != nil {
		t.Fatal(err)
	}
	c := newConverter(osFS{}, inv, nil, newPseudonyms(bytes.Repeat([]byte{0x42}, 32), nil, testLedger(t)), testNow)
	_, _, _, err = c.convertSite(inv.Sites[0], failingPrivateWriter{})
	if !errors.Is(err, errOutputs) || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("write refusal = %v, want fixed output error", err)
	}
}

func TestManifestCountsVolumeRows(t *testing.T) {
	logs, gz := defaultLogs()
	recs, vols, m := convertOK(t, newFixture(t, logs, gz))
	for _, o := range m.Outputs {
		want := len(recs)
		if o.Kind == "volume" {
			want = len(vols)
		}
		if o.Rows != int64(want) {
			t.Fatalf("%s rows = %d, want %d", o.Kind, o.Rows, want)
		}
	}
}

func TestConvertRefusesUnfinishedPeriod(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	e := testEnv()
	e.now = func() time.Time { return time.Date(2026, 9, 26, 23, 59, 0, 0, time.UTC) }
	if err := run(f.args(), io.Discard, e); !errors.Is(err, errInventory) {
		t.Fatalf("period ending after the conversion clock: %v, want errInventory", err)
	}
}

func TestInventoryRejectsTrailingJSON(t *testing.T) {
	valid := period + `"sites":[{"name":"a.example","account":"a","aliases":["a.example"],"logs":["x"]}]}`
	for _, suffix := range []string{"]", "}", "null", "{}"} {
		if _, err := parseInventory([]byte(valid + suffix)); !errors.Is(err, errInventory) {
			t.Fatalf("trailing JSON %q accepted: %v", suffix, err)
		}
	}
}

func TestPublishFailureClosesAllStages(t *testing.T) {
	dir := t.TempDir()
	a, err := newStaged(osFS{}, filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := newStaged(osFS{}, filepath.Join(dir, "b"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := newStaged(osFS{}, filepath.Join(dir, "c"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(b.final, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = publish(osFS{}, a, b, c); !errors.Is(err, errOutputs) {
		t.Fatalf("publish = %v", err)
	}
	for _, s := range []*staged{a, b, c} {
		if _, err = s.file.Write([]byte("x")); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("stage remains open: %v", err)
		}
		if _, err = os.Stat(s.file.Name()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temporary remains: %v", err)
		}
	}
	data, err := os.ReadFile(b.final)
	if err != nil || string(data) != "existing" {
		t.Fatal("existing output changed")
	}
	if _, err = os.Stat(a.final); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial publication remains")
	}
}
