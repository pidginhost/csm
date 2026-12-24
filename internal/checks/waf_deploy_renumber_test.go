package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const renumberSrc = `# CSM Custom ModSecurity Rules
SecRule REQUEST_URI "/users" "id:9900112,phase:1,deny,status:403"
SecRule REQUEST_URI "/env" "id:9900115,phase:1,deny,status:403"
`

func renumberTree(t *testing.T, files map[string]string) (root, dest string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "conf.d")
	dest = filepath.Join(root, "modsec", "modsec2.user.conf")
	files["modsec/.keep"] = ""
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, dest
}

func readString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDeployModSecUserConfRenumbers(t *testing.T) {
	oldSection := vpTestSection(strings.ReplaceAll(renumberSrc, "id:9900", "id:900"))
	root, dest := renumberTree(t, map[string]string{
		"modsec/modsec2.user.conf":          vpTestOperator + oldSection,
		"modsec/modsec2.csm-overrides.conf": "SecRuleRemoveById 900115\n",
		// Vendor packs name their own setup rules, never CSM's.
		"modsec_vendor_configs/OWASP3/x.conf": "SecRuleRemoveById 900112\n",
		"userdata/std/2_4/a/b.conf":           "# SecRuleRemoveById 900112\n",
	})
	if got := DeployModSecUserConf([]string{dest}, []byte(renumberSrc)); got != dest {
		t.Fatalf("deployed to %q", got)
	}
	got := readString(t, dest)
	if !strings.HasPrefix(got, vpTestOperator) || !strings.Contains(got, "id:9900112,") || !strings.Contains(got, "id:9900115,") || strings.Contains(got, "id:900") {
		t.Errorf("section not renumbered:\n%s", got)
	}
	overrides := readString(t, filepath.Join(root, "modsec", "modsec2.csm-overrides.conf"))
	if !strings.Contains(overrides, "SecRuleRemoveById 9900115\n") {
		t.Errorf("disabled rule is on again after the upgrade:\n%s", overrides)
	}
	if DeployModSecUserConf([]string{dest}, []byte(renumberSrc)) != "" || readString(t, dest) != got {
		t.Error("second run changed the file")
	}
}

// An exclusion an operator wrote for one site must not stop working because
// CSM renumbered: that would block the site's visitors with no warning.
func TestDeployModSecUserConfKeepsNumbersOperatorsExclude(t *testing.T) {
	for name, exclusion := range map[string]string{
		"site directive": "SecRuleRemoveById 900112\n",
		"quoted list":    "secruleremovebyid \"100001 900112\"\n",
		"range":          "SecRuleRemoveById 900100-900114\n",
		"ctl":            "SecRule REQUEST_HEADERS:Host \"@streq shop.example.com\" \"id:100001,phase:1,pass,nolog,ctl:ruleRemoveById=900112\"\n",
		"target":         "SecRuleUpdateTargetById 900112 \"!ARGS:q\"\n",
		"ctl target":     "SecAction \"id:100002,phase:1,pass,nolog,\\\n  ctl:ruleRemoveTargetById=900112;ARGS:q\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			root, dest := renumberTree(t, map[string]string{"userdata/std/2_4/shop/shop.example.com/x.conf": exclusion})
			DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
			got := readString(t, dest)
			if !strings.Contains(got, "id:900112,") || !strings.Contains(got, "id:9900115,") {
				t.Fatalf("want 900112 kept and 9900115 renumbered:\n%s", got)
			}
			refs, err := OldRuleNumberExclusions(root)
			reported := slices.ContainsFunc(refs, func(r RuleExclusion) bool {
				return r.Rule == 900112 && strings.HasSuffix(r.Path, "x.conf")
			})
			if err != nil || !reported || (name != "range" && len(refs) != 1) {
				t.Fatalf("refs = %+v, %v", refs, err)
			}
			// Naming the new number too lets CSM move on without a gap.
			path := filepath.Join(root, "userdata/std/2_4/shop/shop.example.com/x.conf")
			if err := os.WriteFile(path, []byte(exclusion+"SecRuleRemoveById 9900112\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
			if got := readString(t, dest); strings.Contains(got, "id:900112,") {
				t.Errorf("old number kept although the exclusion names the new one:\n%s", got)
			}
		})
	}
}

func TestDeployModSecUserConfKeepsAllNumbersWhenUnsure(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{"site.conf": "SecRuleRemoveById 900112\n"})
	// A dangling link is a file that exists and cannot be read.
	if err := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "other.conf")); err != nil {
		t.Fatal(err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	got := readString(t, dest)
	if strings.Contains(got, "id:9900") || !strings.Contains(got, "id:900115,") {
		t.Fatalf("renumbered without having read every exclusion:\n%s", got)
	}
}
