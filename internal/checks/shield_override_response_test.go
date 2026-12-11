package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
)

// shieldResponseFixture is a site with Wordfence installed whose .user.ini
// switches the Shield off, plus the config and chain list the response uses.
func shieldResponseFixture(t *testing.T, settings string) (cfg *config.Config, ini, list string, finding alert.Finding) {
	t.Helper()
	site, wordfence := shieldOverrideSite(t)
	state := filepath.Join(t.TempDir(), "state")
	var err error
	cfg, err = config.LoadBytes([]byte("state_path: " + state + "\nauto_response:\n  enabled: true\nphp_shield:\n  enabled: true\n" + settings))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.StatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	list = filepath.Join(t.TempDir(), "shield", "preludes.php")
	prevPath, prevOwner := shieldPreludeListPath, shieldPreludeListOwner
	t.Cleanup(func() { shieldPreludeListPath, shieldPreludeListOwner = prevPath, prevOwner })
	shieldPreludeListPath, shieldPreludeListOwner = list, os.Geteuid()

	ini = filepath.Join(site, ".user.ini")
	body := "auto_prepend_file = '" + wordfence + "'\n"
	if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := ShieldOverrideFindings(ini, []byte(body))
	if len(findings) != 1 {
		t.Fatalf("fixture findings = %+v", findings)
	}
	return cfg, ini, list, findings[0]
}

func TestAutoNeutralizeShieldOverridesGate(t *testing.T) {
	for name, settings := range map[string]string{
		"auto response off": "",
		"shield off":        "",
		"observe mode":      "",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, ini, _, f := shieldResponseFixture(t, settings)
			switch name {
			case "auto response off":
				cfg.AutoResponse.Enabled = false
			case "shield off":
				cfg.PHPShield.Enabled = false
			case "observe mode":
				// Load refuses observe mode beside enabled responses; a
				// hot-reloaded or hand-built config can still carry both.
				cfg.Mode = config.ModeObserve
			}
			before, _ := os.ReadFile(ini)
			actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
			after, _ := os.ReadFile(ini)
			if actions != nil || fixed != nil || string(after) != string(before) {
				t.Fatalf("gated response acted: %+v %v %q", actions, fixed, after)
			}
		})
	}
}

func TestAutoNeutralizeShieldOverrides(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if !slices.Equal(fixed, []string{f.Key()}) {
		t.Fatalf("fixed = %v, want the finding's key", fixed)
	}
	if len(actions) != 1 || actions[0].Check != "auto_response" || !strings.Contains(actions[0].Message, "PHP Shield restored") {
		t.Fatalf("actions = %+v", actions)
	}
	if got, _ := os.ReadFile(ini); !strings.HasPrefix(string(got), "; csm-shield-off: auto_prepend_file") {
		t.Fatalf("override still active: %q", got)
	}
	entries := phpshield.ReadPreludeList(list, os.Geteuid())
	if len(entries) != 1 || entries[0].Dir != filepath.Dir(ini) || entries[0].Kind != phpshield.PreludeKindUserINI {
		t.Fatalf("chain list = %+v", entries)
	}

	// The same finding seen again (realtime then scheduled) finds nothing
	// left to change and spends no response.
	actions, fixed = AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if actions != nil || fixed != nil {
		t.Fatalf("second pass acted: %+v %v", actions, fixed)
	}
}

// The chain entry is written before the file: when it cannot be written, the
// override stays and the failure is reported.
func TestAutoNeutralizeShieldOverridesKeepsFileWhenListFails(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(list)), 0o755); err != nil {
		t.Fatal(err)
	}
	// A regular file where the list directory belongs.
	if err := os.WriteFile(filepath.Dir(list), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(ini)
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if after, _ := os.ReadFile(ini); string(after) != string(before) {
		t.Fatalf("file rewritten without its chain entry: %q", after)
	}
	if fixed != nil || len(actions) != 1 || !strings.Contains(actions[0].Message, "failed") {
		t.Fatalf("failure not reported: %+v %v", actions, fixed)
	}
}

func TestPrunePreludeList(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture response did not apply")
	}
	if err := PrunePreludeList(); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 {
		t.Fatalf("live entry pruned: %+v", got)
	}
	prelude := phpshield.ReadPreludeList(list, os.Geteuid())[0].Prelude
	if err := os.Remove(prelude); err != nil {
		t.Fatal(err)
	}
	if err := PrunePreludeList(); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("entry for a deleted prelude kept: %+v", got)
	}
	_ = ini
}

// Uninstall puts back every setting CSM switched off, including files only
// the realtime monitor reached, then drops its own lists.
func TestRestoreAllShieldOverrides(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	before, _ := os.ReadFile(ini)
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture response did not apply")
	}
	if !ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatal("switched-off file not recorded")
	}
	n, err := RestoreAllShieldOverrides(context.Background(), cfg.StatePath)
	if err != nil || n != 1 {
		t.Fatalf("restore all = %d, %v", n, err)
	}
	if got, _ := os.ReadFile(ini); string(got) != string(before) {
		t.Fatalf("file = %q, want %q", got, before)
	}
	if ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatal("record kept after a full restore")
	}
	if _, err := os.Lstat(list); !os.IsNotExist(err) {
		t.Fatalf("chain list kept: %v", err)
	}
}
