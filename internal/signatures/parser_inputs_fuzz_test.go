package signatures

import (
	"archive/zip"
	"bytes"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func FuzzForgeRelease(f *testing.F) {
	f.Add([]byte(`{"tag_name":"20260705","name":"x"}`))
	f.Add([]byte(`{"tag_name":"../../other"}`))
	f.Add([]byte(`{"tag_name":"v1?a=b"}`))
	f.Add([]byte(`{"tag_name":" 20260705\n"}`))
	f.Add([]byte(`{"tag_name":""}`))
	f.Add([]byte(`{"tag_name":"2026`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		swapDefaultTransport(t, &forgeRoundTripper{releases: body})
		tag, err := forgeResolveLatestTag("https://mirror.example/{version}/rules.zip", "core")
		if err != nil {
			if tag != "" {
				t.Fatalf("tag %q with error %v", tag, err)
			}
			return
		}
		// A tag names one directory of the mirror and nothing else.
		u, err := url.Parse(forgeDownloadURL("https://mirror.example/{version}/rules.zip", "core", tag))
		if err != nil || tag == "" || u.String() != "https://mirror.example/"+tag+"/rules.zip" || u.RawQuery != "" || strings.Count(u.Path, "/") != 2 {
			t.Fatalf("tag %q gives %v: %v", tag, u, err)
		}
	})
}

func FuzzForgeArchive(f *testing.F) {
	asset := forgeTierAsset["core"]
	pack := func(tb testing.TB, name string, content []byte) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(name)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			tb.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			tb.Fatal(err)
		}
		return buf.Bytes()
	}
	rules := []byte("rule a {\n  condition: true\n}\n")
	valid := pack(f, asset, rules)
	f.Add(valid, rules)
	f.Add(valid[:len(valid)-8], []byte{})
	f.Add(bytes.Replace(valid, []byte("rule"), []byte("RULE"), 1), rules)
	f.Add(pack(f, "../"+asset, rules), rules)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, raw, content []byte) {
		if data, err := forgeExtractYar(raw, asset); err != nil && data != nil || len(data) > forgeMaxYarSize {
			t.Fatalf("%d bytes with error %v", len(data), err)
		}
		if data, err := forgeExtractYar(pack(t, asset, content), asset); err != nil || !bytes.Equal(data, content) {
			t.Fatalf("%q came back as %q: %v", content, data, err)
		}
	})
}

func FuzzForgeRuleName(f *testing.F) {
	f.Add("rule webshell_a : tag {")
	f.Add("private rule b{")
	f.Add("rule ")
	f.Add("rules are here")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		name := extractRuleName(line)
		if name != "" && !strings.Contains(line, "rule "+name) || strings.ContainsAny(name, " \t:{") {
			t.Fatalf("name %q from %q", name, line)
		}
		if line == "" || strings.ContainsAny(line, " \t:{") {
			return
		}
		for _, declared := range []string{"rule " + line, "private rule " + line + " : tag {", "rule " + line + "{"} {
			if got := extractRuleName(declared); got != line {
				t.Fatalf("name %q from %q", got, declared)
			}
		}
	})
}

func FuzzRulesDownload(f *testing.F) {
	f.Add(rulesYAML(2, 3))
	f.Add(rulesYAML(3, 4))
	f.Add(rulesYAML(1, 9))
	f.Add(rulesYAML(3, 1))
	f.Add(rulesYAML(3, 4)[:150])
	f.Add([]byte("version: 9\nrules:\n  - name: a\n    severity: high\n    regexes: [\"(\"]\n"))
	f.Add([]byte("a: &a [1]\nrules: [*a, *a]\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		parsed, ok := parseInstalledRules(payload)
		if ok != (len(parsed.Rules) > 0) || !ok && !reflect.DeepEqual(parsed, RuleFile{}) {
			t.Fatalf("parsed %+v (%v)", parsed, ok)
		}
		dir, current := t.TempDir(), rulesYAML(2, 3)
		installRules(t, dir, current)
		n, err := Update(dir, "https://updates.example/rules.yml", serveSignedRules(t, payload), UpdateOptions{})
		installed := installedRules(t, dir)
		if err != nil {
			if n != 0 || !bytes.Equal(installed, current) {
				t.Fatalf("refused update left %d rules and %q: %v", n, installed, err)
			}
			return
		}
		if !bytes.Equal(installed, payload) || !ok || n != len(parsed.Rules) || n < 2 || parsed.Version < 2 {
			t.Fatalf("installed %d rules of version %d from %q", n, parsed.Version, payload)
		}
	})
}
