package signatures

import (
	"bytes"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/yara"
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

func FuzzForgeRuleName(f *testing.F) {
	f.Add("rule webshell_a : tag {")
	f.Add("private rule b{")
	f.Add("rule ")
	f.Add("rules are here")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		name := yara.RuleNameFromLine(line)
		if name != "" && !strings.Contains(line, "rule "+name) || strings.ContainsAny(name, " \t:{") {
			t.Fatalf("name %q from %q", name, line)
		}
		if line == "" || strings.ContainsAny(line, " \t:{") {
			return
		}
		for _, declared := range []string{"rule " + line, "private rule " + line + " : tag {", "rule " + line + "{"} {
			if got := yara.RuleNameFromLine(declared); got != line {
				t.Fatalf("name %q from %q", got, declared)
			}
		}
	})
}

// encodedRules is the installed form of the rules in file.
func encodedRules(t *testing.T, file []byte) []byte {
	t.Helper()
	var rules remotedata.RuleFile
	if err := yaml.Unmarshal(file, &rules); err != nil {
		t.Fatal(err)
	}
	data, _, err := encodeRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	return data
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
		if !sameRules(payload, encodedRules(t, installed)) || !ok || n != len(parsed.Rules) || n < 2 || parsed.Version < 2 {
			t.Fatalf("installed %d rules of version %d from %q", n, parsed.Version, payload)
		}
	})
}
