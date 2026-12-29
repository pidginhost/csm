package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
)

func TestOldExclusionsSecLang(t *testing.T) {
	for name, directive := range map[string]string{
		"spanning range":            "SecRuleRemoveById 899999-901001",
		"continued list":            "SecRuleRemoveById 123 \\\r\n 900112",
		"escaped quotes":            "SecAction \"id:12,pass,ctl:ruleRemoveById=\\\"900112\\\"\"",
		"quoted action value":       "SecAction \"id:12,pass,ctl:'ruleRemoveById=+900112'\"",
		"quoted directive argument": "SecRuleRemoveById '+900112'",
		"split id":                  "SecRuleRemoveById 9\\\n00112",
		"target chain":              "SecRuleUpdateTargetById 900112:2 !ARGS:field",
		"second site":               "<Location /a>\nSecRuleRemoveById 900112\n</Location>\n<Location /b>\nSecRuleRemoveById 9900112\n</Location>",
		"different hosts":           "SecRule REQUEST_HEADERS:Host a \"id:1,pass,ctl:ruleRemoveById=900112\"\nSecRule REQUEST_HEADERS:Host b \"id:2,pass,ctl:ruleRemoveById=9900112\"",
		"different targets":         "SecRuleUpdateTargetById 900112 !ARGS:a\nSecRuleUpdateTargetById 9900112 !ARGS:b",
	} {
		t.Run(name, func(t *testing.T) {
			_, dest := renumberTree(t, map[string]string{"operator.conf": directive + "\n"})
			DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
			if !strings.Contains(readString(t, dest), "id:900112,") {
				t.Fatal("lost old exclusion")
			}
		})
	}
}

func TestOldExclusionsLinkedAndAddedLater(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{})
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	linked := t.TempDir()
	if err := os.Symlink(linked, filepath.Join(root, "userdata")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(linked, "site.CONF"), []byte("SecRuleRemoveById 900112\n"), 0600); err != nil {
		t.Fatal(err)
	}
	refs, err := OldRuleNumberExclusions(root)
	if err != nil || len(refs) != 1 || refs[0].Rule != 900112 {
		t.Errorf("refs=%v, err=%v", refs, err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	if !strings.Contains(readString(t, dest), "id:900112,") {
		t.Fatal("ignored site added after first install")
	}
}

func TestOldExclusionsPartialReadKeepsCurrentAssignments(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{"operator.conf": "SecRuleRemoveById 900112\n"})
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	before := readString(t, dest)
	if err := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "bad.conf")); err != nil {
		t.Fatal(err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	if readString(t, dest) != before {
		t.Fatal("a read failure reverted an already renumbered rule")
	}
}

func TestUserConfRepairAfterRollback(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{})
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	path := filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")
	if err := os.WriteFile(path, []byte("secruleremovebyid\t'900115'\nSecRuleRemoveById 900112\n"), 0600); err != nil {
		t.Fatal(err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	lines := strings.Split(readString(t, path), "\n")
	for _, id := range []string{"9900112", "9900115"} {
		if !slices.Contains(lines, "SecRuleRemoveById "+id) {
			t.Errorf("missing override for %s: %v", id, lines)
		}
	}
}

func TestUserConfPublication(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{})
	path := filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")
	operator := "# Include " + path + " is managed by CSM\r\n"
	if err := os.WriteFile(dest, []byte(operator), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	after, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) || after.Mode().Perm() != 0600 {
		t.Error("not an atomic replacement preserving permissions")
	}
	got := readString(t, dest)
	if !strings.HasPrefix(got, operator) || !strings.Contains(got, "\nInclude "+path+"\n") {
		t.Fatal("operator comment mistaken for the include")
	}
}

func TestUserConfNoMissingOverrideInclude(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{"modsec/modsec2.user.conf": vpTestOperator})
	if err := os.Symlink(filepath.Join(root, "gone"), filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")); err != nil {
		t.Fatal(err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	if got := readString(t, dest); got != vpTestOperator {
		t.Fatal("published rules with a missing override target")
	}
}

func TestUserConfPreservesUnmarkedOperatorTail(t *testing.T) {
	for _, prefix := range []string{vpTestSrcV1, vpTestBegin + "\n" + vpTestSrcV1} {
		_, dest := renumberTree(t, map[string]string{"modsec/modsec2.user.conf": prefix + vpTestOperator})
		DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
		if !strings.Contains(readString(t, dest), vpTestOperator) {
			t.Fatal("lost operator tail after undelimited rules")
		}
	}
}

func TestUserConfMigrationWithChains(t *testing.T) {
	setUserConfPlatform(t, platform.WSApache)
	src, err := os.ReadFile("../../configs/csm_modsec_custom.conf")
	if err != nil {
		t.Fatal(err)
	}
	_, dest := renumberTree(t, map[string]string{"modsec/modsec2.user.conf": vpTestOperator + strings.ReplaceAll(string(src), "id:9900", "id:900")})
	DeployModSecUserConf([]string{dest}, src)
	got := readString(t, dest)
	if !strings.HasPrefix(got, vpTestOperator+vpTestSection(string(src))) {
		t.Fatal("failed to migrate legacy chains")
	}
}

func TestUserConfIncludeAfterRules(t *testing.T) {
	_, dest := renumberTree(t, map[string]string{})
	overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
	prefix := vpOverridesIncludeMarker + "\nInclude " + overrides + "\n"
	if err := os.WriteFile(dest, []byte(prefix+vpTestOperator), 0600); err != nil {
		t.Fatal(err)
	}
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	got := readString(t, dest)
	if !strings.Contains(got, vpTestOperator) || strings.Count(got, "Include "+overrides) != 1 || strings.Index(got, "Include "+overrides) < strings.Index(got, vpTestEnd) {
		t.Fatal("disabled rules included before the rules they remove")
	}
}

func TestUserConfRefusesAmbiguousMarkers(t *testing.T) {
	for _, source := range []string{vpTestSrcV1, vpTestBegin + "\n" + vpTestSrcV1} {
		original := source + "# Operator note without a final newline"
		_, dest := renumberTree(t, map[string]string{"modsec/modsec2.user.conf": original})
		DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
		if !strings.HasSuffix(readString(t, dest), "# Operator note without a final newline") {
			t.Fatal("discarded text after unmarked section")
		}
	}
}

func TestOldExclusionsBothNumbersInOneActionList(t *testing.T) {
	line := []byte(`SecAction "id:1,pass,ctl:ruleRemoveById=900112,ctl:ruleRemoveById=9900112"`)
	if got := oldRuleNumbersExcluded(line); len(got) != 0 {
		t.Errorf("kept both numbers: %v", got)
	}
}

func TestReconcileModSecDisabledRules(t *testing.T) {
	withReconcileStore(t)
	r := &ModSecReloadReconciler{}
	dest := vpTestSection(vpTestSrcV2) + vpTestInclude
	fs := setupVPTestFS(t, vpTestSrcV2, &dest)
	rec := withReloadRecorder(t, nil)
	if err := r.Reconcile("apachectl graceful"); err != nil {
		t.Fatal(err)
	}
	fs.files[vpTestOverrides] += "SecRuleRemoveById 9900200\n"
	for range 2 {
		if err := r.Reconcile("apachectl graceful"); err != nil {
			t.Fatal(err)
		}
	}
	if len(rec.commands) != 2 {
		t.Fatalf("reloads = %d, want one per installed state", len(rec.commands))
	}
}

func TestOldExclusionsIgnoreOnlyOwnedOverrides(t *testing.T) {
	_, dest := renumberTree(t, map[string]string{"userdata/modsec2.csm-overrides.conf": "SecRuleRemoveById 900112\n"})
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	if !strings.Contains(readString(t, dest), "id:900112,") {
		t.Fatal("ignored a site-specific file with the same base name")
	}
}

func TestUserConfRollbackWithSharedCRSNumber(t *testing.T) {
	old := strings.ReplaceAll(renumberSrc, "id:9900", "id:900")
	root, dest := renumberTree(t, map[string]string{
		"modsec/modsec2.user.conf":          vpTestOperator + vpTestSection(old),
		"modsec/modsec2.csm-overrides.conf": "SecRuleRemoveById 900115\n",
	})
	overrides := filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")
	for range 2 {
		DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
		current := readString(t, dest)
		disabled := readString(t, overrides)
		active := strings.ReplaceAll(current, "Include "+overrides, disabled)
		if !strings.HasPrefix(active, vpTestOperator) || !strings.Contains(active, "SecRuleRemoveById 9900115\n") || strings.Contains(active, "SecRuleRemoveById 900115\n") {
			t.Fatal("wrong rule removed on upgrade")
		}
		// Earlier CSM replaces the section at startup and includes the
		// original overrides file. It understands only the old number.
		if !strings.Contains(disabled, "SecRuleRemoveById 900115\n") {
			t.Fatal("rollback would enable a disabled rule")
		}
		rolledBack, changed := MergeModSecUserConfSection([]byte(current), []byte(old))
		if !changed || strings.Contains(string(rolledBack), "SecRuleRemoveById 9900115") {
			t.Fatal("active overrides outlived their rules")
		}
	}
}

func TestUserConfSharedNumberWithOtherOverrides(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{
		"modsec/modsec2.csm-overrides.conf": "# operator note\nSecRuleRemoveById 900115\nSecRuleRemoveById 942100\n",
	})
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	got := readString(t, dest)
	if strings.Contains(got, "# operator note") || !strings.Contains(got, "SecRuleRemoveById 942100\n") || !strings.Contains(got, "SecRuleRemoveById 9900115\n") {
		t.Fatal("moved comments or lost an active exclusion")
	}
	if !strings.Contains(readString(t, filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")), "# operator note\n") {
		t.Fatal("lost operator bytes")
	}
}

func TestUserConfRollbackAfterRuleToggle(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{"modsec/modsec2.user.conf": vpTestOperator})
	DeployModSecUserConf([]string{dest}, []byte(renumberSrc))
	overrides := filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")
	original, settings := readString(t, dest), readString(t, overrides)
	apply := func(disabled []int) func() error {
		t.Helper()
		o, err := modsec.ReadOverrideFile(overrides)
		if err != nil {
			t.Fatal(err)
		}
		undo, err := ApplyUserConfOverrides(dest, o, disabled)
		if err != nil {
			t.Fatal(err)
		}
		return undo
	}
	undo := apply([]int{9900115})
	if got := readString(t, dest); !strings.Contains(got, "SecRuleRemoveById 9900115\n") || strings.Contains(got, "Include "+overrides) {
		t.Fatal("current rules reference a legacy CRS removal")
	}
	if err := undo(); err != nil || readString(t, dest) != original || readString(t, overrides) != settings {
		t.Fatalf("failed to restore both files: %v", err)
	}
	apply([]int{9900115})
	apply(nil)
	if got := readString(t, dest); strings.Contains(got, "SecRuleRemoveById") || !strings.Contains(got, "Include "+overrides) {
		t.Fatal("rule did not turn back on")
	}
	if readString(t, overrides) != settings {
		t.Fatal("stale rollback settings")
	}
	if readString(t, dest) != original {
		t.Fatal("repeated toggles changed unrelated bytes")
	}
}

func TestUserConfDoesNotReinterpretOperatorIncludes(t *testing.T) {
	root, dest := renumberTree(t, map[string]string{"modsec/modsec2.csm-overrides.conf": "SecRuleRemoveById 900115\n"})
	path := filepath.Join(root, "modsec", "modsec2.csm-overrides.conf")
	for _, directive := range []string{"IncludeOptional ", "INCLUDE "} {
		before := vpTestOperator + directive + path + "\n"
		if err := os.WriteFile(dest, []byte(before), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := deployUserConf(dest, []byte(renumberSrc), nil); err == nil || readString(t, dest) != before {
			t.Fatalf("unsafe change with %s", directive)
		}
	}
}
