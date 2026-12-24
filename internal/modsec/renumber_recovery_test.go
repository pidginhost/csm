package modsec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

func TestModSecOverrideLists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides")
	const other = "# operator\nSecRuleRemoveById 942100\n"
	if err := os.WriteFile(path, []byte(overridesHeader+"secRULEremovebyid\t'900112 900114-900115'\n"+other), 0600); err != nil {
		t.Fatal(err)
	}
	ids, err := ReadOverrides(path)
	if err != nil || !slices.Equal(ids, []int{9900112, 9900114, 9900115}) {
		t.Errorf("disabled=%v, %v", ids, err)
	}
	if err := UpgradeOverrides(path, []Rule{{ID: 9900115, LoadedID: 9900115}}); err != nil {
		t.Fatal(err)
	}
	got := string(ReadOverridesRaw(path))
	if !strings.Contains(got, other) || !strings.Contains(got, "ById 9900115\n") {
		t.Fatalf("upgrade = %q", got)
	}
}

func TestModSecRegistryAcrossReload(t *testing.T) {
	for _, id := range []string{"900006", "9900006"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "rules.conf"), []byte("SecRule REQUEST_URI x \"id:"+id+",phase:1,pass,nolog\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := BuildRegistry([]string{dir})
		if err != nil {
			t.Fatal(err)
		}
		for _, logged := range []int{900006, 9900006} {
			if action, ok := r.Action(logged); !ok || action != "pass" {
				t.Errorf("registry %s logged %d: %s %t", id, logged, action, ok)
			}
		}
	}
}

func TestModSecTmpSiblingUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides")
	if err := os.WriteFile(path+".tmp", []byte("operator"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteOverrides(path, []int{9900112}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path + ".tmp"); err != nil || string(data) != "operator" {
		t.Fatal("unrelated sibling overwritten")
	}
}

func TestOverrideIDsTransitionTowardLegacy(t *testing.T) {
	rules := []Rule{{ID: 9900115, LoadedID: 900115}, {ID: 9900115, LoadedID: 9900115}}
	if got := OverrideIDs(rules, []int{9900115}); !slices.Equal(got, []int{900115, 9900115}) {
		t.Fatalf("transition dropped removal: %v", got)
	}
}

func TestModSecResolveMismatchedOverrides(t *testing.T) {
	info := platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx}
	own, _ := DefaultPaths(info)
	if p := Resolve(info, own.Rules, "/operator/overrides", ""); p.Rules != "" && p.Overrides != "" {
		t.Fatal("offered to edit an overrides file the installed rules do not read")
	}
}
