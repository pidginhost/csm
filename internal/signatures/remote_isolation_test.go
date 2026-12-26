package signatures

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/remotedata"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

// readerFunc stands in for the worker.
type readerFunc func(remotedata.Request, io.Reader, func([]byte) error) error

func (f readerFunc) Read(_ context.Context, req remotedata.Request, body io.Reader, accept func([]byte) error) error {
	return f(req, body, accept)
}

func useReader(t *testing.T, r remotedata.Reader) {
	t.Helper()
	remotedata.SetReader(r)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
}

const isolationForgeURL = "https://mirror.example/yara-forge-rules-{tier}.zip"

// updateBoth runs both rule updates over a directory that holds rules of each
// kind, and fails if either changed them.
func updateBoth(t *testing.T, rules, archive []byte, tamper bool) (rulesErr, forgeErr error) {
	t.Helper()
	dir := t.TempDir()
	current, tier := rulesYAML(2, 3), []byte("rule old_tier { condition: true }\n")
	installRules(t, dir, current)
	tierPath := filepath.Join(dir, "yara-forge-core.yar")
	if err := os.WriteFile(tierPath, tier, 0o600); err != nil {
		t.Fatal(err)
	}
	pub := serveSignedRules(t, rules)
	if tamper {
		pub, _ = genSigningKey(t)
	}
	_, rulesErr = Update(dir, "https://rules.example/rules.yml", pub, UpdateOptions{})
	pub, priv := genSigningKey(t)
	swapDefaultTransport(t, &forgeRoundTripper{releases: []byte(`{"tag_name":"v2"}`), zipBody: archive, sigBody: sign(priv, archive)})
	if tamper {
		pub, _ = genSigningKey(t)
	}
	_, _, forgeErr = ForgeUpdateFromURL(dir, "core", "v1", pub, isolationForgeURL, nil, func(string) error { return nil })
	if rulesErr != nil && !bytes.Equal(installedRules(t, dir), current) {
		t.Error("a refused update changed the installed rules")
	}
	if got, err := os.ReadFile(tierPath); forgeErr != nil && (err != nil || !bytes.Equal(got, tier)) {
		t.Errorf("a refused update changed the installed tier: %q, %v", got, err)
	}
	return rulesErr, forgeErr
}

// Without a worker no downloaded rule is parsed or installed.
func TestRuleUpdatesAreRefusedWithoutAWorker(t *testing.T) {
	useReader(t, nil)
	rulesErr, forgeErr := updateBoth(t, rulesYAML(3, 4), buildForgeZip(t), false)
	if !errors.Is(rulesErr, remotedata.ErrNoReader) || !errors.Is(forgeErr, remotedata.ErrNoReader) {
		t.Errorf("err = %v and %v, want ErrNoReader", rulesErr, forgeErr)
	}
}

// Only the release tag may reach a worker before a signature was checked.
func TestUnsignedRulesNeverReachTheWorker(t *testing.T) {
	useReader(t, readerFunc(func(req remotedata.Request, body io.Reader, accept func([]byte) error) error {
		if req.Kind != remotedata.KindRelease {
			t.Errorf("a worker got unsigned %s", req.Kind)
		}
		return remotedata.InProcess{}.Read(t.Context(), req, body, accept)
	}))
	rulesErr, forgeErr := updateBoth(t, rulesYAML(3, 4), buildForgeZip(t), true)
	for _, err := range []error{rulesErr, forgeErr} {
		if err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("err = %v, want a signature error", err)
		}
	}
}

// encodedTransport labels every reply as packed and records what was asked.
type encodedTransport struct {
	base  http.RoundTripper
	asked map[string]string
}

func (e encodedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	e.asked[req.URL.Path] = req.Header.Get("Accept-Encoding")
	resp, err := e.base.RoundTrip(req)
	if resp != nil {
		resp.Header = http.Header{"Content-Encoding": {"gzip"}}
	}
	return resp, err
}

// net/http must not unpack a download in this process before its signature
// was checked.
func TestEncodedDownloadsAreRefused(t *testing.T) {
	asked := map[string]string{}
	for name, get := range map[string]func() error{
		"/rules.yml": func() error {
			_, err := Update(t.TempDir(), "https://rules.example/rules.yml", "00", UpdateOptions{})
			return err
		},
		"/x.sig": func() error { _, err := fetchSignature("https://rules.example/x.sig"); return err },
		"/x.zip": func() error { _, err := forgeDownload("https://rules.example/x.zip"); return err },
		"/latest": func() error {
			_, err := forgeLatestTagFromMirror("https://m.example/{version}/x.zip", "core")
			return err
		},
		"/feed": func() error { _, err := advisoryDownload(t.Context(), "https://m.example/feed", 10); return err },
		"/repos/YARAHQ/yara-forge/releases/latest": func() error { _, err := forgeLatestTag(); return err },
	} {
		body := httpTestResponse{body: []byte("20260705")}
		swapDefaultTransport(t, encodedTransport{routeRoundTripper{routes: map[string]httpTestResponse{name: body}}, asked})
		if err := get(); err == nil || !strings.Contains(err.Error(), "encoded") {
			t.Errorf("%s: err = %v, want a refused encoding", name, err)
		}
		if asked[name] != "identity" {
			t.Errorf("%s asked for encoding %q", name, asked[name])
		}
	}
}

// The rules loader runs as root, so the installed file is this process's own
// encoding of the checked records and not the downloaded text.
func TestInstalledRulesAreNotTheDownloadedText(t *testing.T) {
	payload := append([]byte("# a comment\n"), rulesYAML(3, 4)...)
	dir := t.TempDir()
	if n, err := Update(dir, "https://rules.example/rules.yml", serveSignedRules(t, payload), UpdateOptions{}); err != nil || n != 4 {
		t.Fatalf("%d rules, %v", n, err)
	}
	installed := installedRules(t, dir)
	if bytes.Contains(installed, []byte("comment")) {
		t.Error("the downloaded text was installed")
	}
	var got, want RuleFile
	if err := yaml.Unmarshal(installed, &got); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(payload, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("installed %+v, want %+v", got, want)
	}
}

// The YAML library cannot read back some text it writes itself, such as text
// that starts with a line break. Such a rule must install unchanged.
func TestAnyRuleTextSurvivesAnUpdate(t *testing.T) {
	texts := []string{"\n<?php", "\t\nyes", "\n", " \r\n ", "<?php & >", "yes", "a: b # c", `\d"'`, "\u0085", "\u2028x", "\ufeff", "\x00\x1b\x7f", "\u00e9\U0001f600"}
	rules := remotedata.RuleFile{Version: 3}
	for _, text := range texts {
		rules.Rules = append(rules.Rules, remotedata.Rule{Name: text, Patterns: texts})
	}
	data, rf, err := encodeRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range rf.Rules {
		if r.Name != texts[i] || !reflect.DeepEqual(r.Patterns, texts) {
			t.Errorf("rule %q came back as %q with %q", texts[i], r.Name, r.Patterns)
		}
	}
	if !sameRules(data, data) || len(rf.Rules) != len(texts) {
		t.Errorf("%d rules, or an installed file that differs from itself", len(rf.Rules))
	}
}

// The shipped rules must survive an update: same rules, same meaning.
func TestShippedRulesSurviveAnUpdate(t *testing.T) {
	shipped, err := os.ReadFile("../../configs/malware.yml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err = Update(dir, "https://rules.example/rules.yml", serveSignedRules(t, shipped), UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// Leaving a list out and giving an empty one mean the same.
	if !sameRules(shipped, installedRules(t, dir)) {
		t.Error("the installed rules differ from the shipped ones")
	}
	var want RuleFile
	if err = yaml.Unmarshal(shipped, &want); err != nil {
		t.Fatal(err)
	}
	if s := NewScanner(dir); s.LoadError() != nil || s.RuleCount() != len(want.Rules) {
		t.Errorf("loaded %d of %d rules, %v", s.RuleCount(), len(want.Rules), s.LoadError())
	}
}

// A field missing from the worker's records would be dropped from every
// downloaded rule without an error.
func TestWorkerRulesHaveEveryField(t *testing.T) {
	for _, pair := range [][2]reflect.Type{
		{reflect.TypeFor[RuleFile](), reflect.TypeFor[remotedata.RuleFile]()},
		{reflect.TypeFor[Rule](), reflect.TypeFor[remotedata.Rule]()},
		{reflect.TypeFor[RegexPair](), reflect.TypeFor[remotedata.RegexPair]()},
	} {
		fields := func(typ reflect.Type) map[string]string {
			out := map[string]string{}
			for i := range typ.NumField() {
				f := typ.Field(i)
				if !f.IsExported() {
					continue
				}
				name := strings.TrimSuffix(f.Tag.Get("yaml"), ",omitempty")
				if json, ok := f.Tag.Lookup("json"); ok && json != name+",omitempty" {
					t.Errorf("%s.%s: json tag %q", typ, f.Name, json)
				}
				out[name] = f.Name + " " + strings.ReplaceAll(f.Type.String(), "remotedata.", "signatures.")
			}
			return out
		}
		if got, want := fields(pair[1]), fields(pair[0]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s has %v, want %v", pair[1], got, want)
		}
	}
}

func TestUpdateRejectsSignedPrefixOfLargerDownload(t *testing.T) {
	prefix := rulesYAML(3, 1)
	prefix = append(prefix, bytes.Repeat([]byte(" "), int(remotedata.MaxBody(remotedata.KindRules))-len(prefix))...)
	pub, priv := genSigningKey(t)
	swapDefaultTransport(t, routeRoundTripper{routes: map[string]httpTestResponse{
		"/rules.yml":     {body: append(prefix, 'x')},
		"/rules.yml.sig": {body: sign(priv, prefix)},
	}})
	useReader(t, readerFunc(func(_ remotedata.Request, _ io.Reader, _ func([]byte) error) error {
		t.Error("worker received truncated download")
		return nil
	}))
	if _, err := Update(t.TempDir(), "https://rules.example/rules.yml", pub, UpdateOptions{}); !errors.Is(err, remotedata.ErrTooLarge) {
		t.Fatalf("expected size refusal, got %v", err)
	}
}

func TestSameRulesDistinguishesInvalidText(t *testing.T) {
	data, _, err := encodeRules(remotedata.RuleFile{Rules: []remotedata.Rule{{Patterns: []string{"\ufffd"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if sameRules([]byte("rules: [{patterns: [!!binary /w==]}]\n"), data) {
		t.Fatal("invalid binary pattern compared equal to replacement character")
	}
}

func TestRuleScalarRoundTrip(t *testing.T) {
	const maxInt = int(^uint(0) >> 1)
	texts := []string{"\ufffe", "\uffff", "\U0010ffff", "\u0000", "\b\f\n\r\t", "\\u000a", "<<", "01", "null", "-.inf", "9223372036854775807"}
	for _, text := range texts {
		file := remotedata.RuleFile{Version: maxInt, Updated: text, Rules: []remotedata.Rule{{
			Patterns: []string{text}, MaxFileBytes: maxInt, MinMatch: maxInt,
			RegexPairs: []remotedata.RegexPair{{First: text, Second: text, MaxDistance: maxInt}},
		}}}
		data, rf, err := encodeRules(file)
		if err != nil || !sameRules(data, data) || rf.Version != maxInt || rf.Updated != text || len(rf.Rules) != 1 {
			t.Fatalf("%q: round trip failed: %v", text, err)
		}
		r := rf.Rules[0]
		if !reflect.DeepEqual(r.Patterns, []string{text}) || r.MinMatch != maxInt || r.MaxFileBytes != maxInt ||
			!reflect.DeepEqual(r.RegexPairs, []RegexPair{{First: text, Second: text, MaxDistance: maxInt}}) {
			t.Fatalf("%q: loader read %+v", text, r)
		}
	}
}

// A small source can compile into a large program. The budget must cover
// every group, including exclusions, exemptions and proximity pairs.
func TestUpdateBoundsCompiledRules(t *testing.T) {
	large := "(?:" + strings.Repeat("a", 600) + "){1000}"
	for _, field := range []string{"regexes", "exclude_regexes", "max_file_bytes_exempt_regexes", "regex_pairs"} {
		t.Run(field, func(t *testing.T) {
			value := large
			if field == "regex_pairs" {
				value = "{first: 'a', second: '" + large + "'}"
			} else {
				value = "'" + value + "'"
			}
			payload := []byte("version: 3\nrules:\n  - name: a\n    " + field + ": [" + value + "]\n")
			dir := t.TempDir()
			installed := rulesYAML(2, 1)
			installRules(t, dir, installed)
			if _, err := Update(dir, "https://rules.example/rules.yml", serveSignedRules(t, payload), UpdateOptions{}); err == nil || !bytes.Equal(installedRules(t, dir), installed) {
				t.Fatal("oversized compiled rule replaced installed rules")
			}
		})
	}
}

func TestUpdateChargesSharedExpressionsOnce(t *testing.T) {
	pattern := "(?:" + strings.Repeat("a", 64) + "){1000}"
	var rule Rule
	for range 64 {
		rule.RegexPairs = append(rule.RegexPairs, RegexPair{First: pattern, Second: "end"})
	}
	rule.Regexes = []string{pattern}
	if err := validateUpdate(RuleFile{Rules: []Rule{rule}}); err != nil {
		t.Fatalf("repeated references to one compiled expression were refused: %v", err)
	}
}

func TestPublishedRulesWithEmptyListsKeepTheirFile(t *testing.T) {
	const published = `# published form
version: 7
updated: 2026-01-02
rules:
  - name: example
    description: "line\nbreak"
    severity: high
    category: test
    file_types: [.php]
    patterns: [yes, "01"]
    regexes: [first]
    regex_pairs: [{first: first, second: second, max_distance: 12}]
    exclude_patterns: []
    exclude_regexes: [excluded]
    min_match: 2
    require_regex: true
    max_file_bytes: 4096
    max_file_bytes_exempt_regexes: [exempt]
`
	dir := t.TempDir()
	installRules(t, dir, []byte(published))
	path := filepath.Join(dir, "malware.yml")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	download := strings.Replace(published, "    exclude_patterns: []\n", "", 1)
	n, err := Update(dir, "https://rules.example/rules.yml", serveSignedRules(t, []byte(download)), UpdateOptions{})
	if err != nil || n != 1 {
		t.Fatalf("update returned %d, %v", n, err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || string(installedRules(t, dir)) != published {
		t.Fatalf("equivalent published rules replaced: %v", err)
	}
	var want RuleFile
	if err := yaml.Unmarshal([]byte(download), &want); err != nil {
		t.Fatal(err)
	}
	var got RuleFile
	if err := yaml.Unmarshal(encodedRules(t, []byte(download)), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("loader read %+v, want %+v, error %v", got, want, err)
	}
}
