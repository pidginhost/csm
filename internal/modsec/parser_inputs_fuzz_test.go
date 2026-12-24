package modsec

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func FuzzRulesFile(f *testing.F) {
	for _, text := range []string{
		"SecDefaultAction \"phase:1,log,deny\"\nSecRule ARGS \"@rx a\" \\\n  \"id:10,phase:1,block,msg:'a, b'\"\n",
		"SecRule ARGS \"@rx a\" \"id:11,phase:2,deny,chain\"\nSecRule ARGS \"@rx b\" \"t:none\"\n",
		"SecDefaultAction \"unclosed\nSecRule ARGS",
		"  \"id:12,pass,status:200\"\n\tid:13,allow\nmsg:'x'\\",
		"",
	} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		const first = "SecRule ARGS \"@rx x\" \"id:9,phase:1,deny\"\n"
		rules, defaults, err := parseRules(strings.NewReader(first + text))
		// What follows a rule in the file must not change what the rule does.
		if len(rules) == 0 || rules[0].ID != 9 || rules[0].Phase != 1 || rules[0].Action != "deny" {
			t.Fatalf("first rule became %+v (%v)", rules, err)
		}
		for _, r := range rules {
			if r.ID <= 0 || r.Phase < 0 || r.Phase > 5 || r.Action != "" && !slices.Contains(dispositionPriority, r.Action) {
				t.Fatalf("rule %+v", r)
			}
		}
		for phase, action := range defaults {
			if phase < 1 || phase > 5 || action == "block" || !slices.Contains(dispositionPriority, action) {
				t.Fatalf("phase %d defaults to %q", phase, action)
			}
		}

		path := filepath.Join(t.TempDir(), "rules.conf")
		if writeErr := os.WriteFile(path, []byte(first+text), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		fromFile, fileErr := ParseRulesFileAll(path)
		if !reflect.DeepEqual(fromFile, rules) || (fileErr == nil) != (err == nil) {
			t.Fatalf("file gave %+v (%v), text gave %+v (%v)", fromFile, fileErr, rules, err)
		}
	})
}
