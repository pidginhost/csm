package modsec

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestCanonicalRuleID(t *testing.T) {
	for in, want := range map[int]int{
		900112:  9900112, // written by CSM up to 4.23
		9900112: 9900112,
		900000:  9900000,
		900999:  9900999,
		899999:  899999,
		901100:  901100, // OWASP CRS
		942100:  942100,
		210710:  210710,
		0:       0,
	} {
		if got := CanonicalRuleID(in); got != want {
			t.Errorf("CanonicalRuleID(%d) = %d, want %d", in, got, want)
		}
	}
	for id, want := range map[int]bool{900112: true, 9900112: true, 9901000: false, 942100: false, 901100: false, 0: false} {
		if got := IsCSMRule(id); got != want {
			t.Errorf("IsCSMRule(%d) = %v, want %v", id, got, want)
		}
	}
	if got := RuleIDForms(900134); !reflect.DeepEqual(got, []int{9900134, 900134}) {
		t.Errorf("RuleIDForms(900134) = %v", got)
	}
	if got := RuleIDForms(942100); !reflect.DeepEqual(got, []int{942100}) {
		t.Errorf("RuleIDForms(942100) = %v", got)
	}
}

// OWASP CRS owns 900000-999999. Two rules with one ID stop the web server.
func TestShippedRulesStayOutOfOtherRanges(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "configs", "csm_modsec_custom.conf"))
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`\bid:'?(\d+)`).FindAllStringSubmatch(string(data), -1)
	if len(ids) < 40 {
		t.Fatalf("found %d rules, the parser of this test is broken", len(ids))
	}
	for _, m := range ids {
		id, _ := strconv.Atoi(m[1])
		if id < 9900000 || id > 9900999 {
			t.Errorf("rule %d is outside CSM's range", id)
		}
	}
}

func TestParseRulesFileReportsCanonicalAndLoadedID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.conf")
	body := `SecRule REQUEST_URI "/a" "id:900112,phase:1,deny,status:403,msg:'old'"
SecRule REQUEST_URI "/b" "id:9900115,phase:1,deny,status:403,msg:'new'"
SecRule REQUEST_URI "/c" "id:942100,phase:1,deny,status:403,msg:'vendor'"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := ParseRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || rules[0].ID != 9900112 || rules[0].LoadedID != 900112 || rules[1].ID != 9900115 || rules[1].LoadedID != 9900115 {
		t.Fatalf("rules = %+v", rules)
	}
}

// A disabled rule must stay off whichever numbering the web server has
// loaded: the one before a reload, after it, or after a rollback.
func TestOverrideIDs(t *testing.T) {
	loaded := []Rule{{ID: 9900112, LoadedID: 9900112}, {ID: 9900110, LoadedID: 9900110}, {ID: 9900115, LoadedID: 900115}}
	got := OverrideIDs(loaded, []int{9900112, 9900110, 9900115})
	// 900110 is a CRS setup rule: removing it would change the operator's CRS.
	want := []int{900112, 900115, 9900110, 9900112, 9900115}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("OverrideIDs = %v, want %v", got, want)
	}
}

func TestReadOverridesFoldsBothForms(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.conf")
	if err := WriteOverrides(path, []int{900112, 9900112, 900003}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadOverrides(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []int{9900003, 9900112}) {
		t.Fatalf("ReadOverrides = %v", got)
	}
}

func TestUpgradeOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.conf")
	next := []Rule{{ID: 9900112, LoadedID: 9900112}, {ID: 9900110, LoadedID: 9900110}}
	if err := UpgradeOverrides(path, next); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a missing overrides file must stay missing")
	}
	operator := "# kept\nSecRuleRemoveById 942100\n"
	if err := os.WriteFile(path, []byte(overridesHeader+"SecRuleRemoveById 900110\nSecRuleRemoveById 900112\n"+operator), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := UpgradeOverrides(path, next); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"SecRuleRemoveById 9900110\n", "SecRuleRemoveById 9900112\n", "SecRuleRemoveById 900112\n", operator} {
		if strings.Count(string(data), line) != 1 {
			t.Errorf("want %q once in:\n%s", line, data)
		}
	}
	if strings.Contains(string(data), "ById 900110\n") {
		t.Errorf("CRS setup rule still removed:\n%s", data)
	}
}
