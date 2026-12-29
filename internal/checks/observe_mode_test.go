package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func TestObserveModeWAFReportsWithoutUpdatingHost(t *testing.T) {
	for _, tc := range []struct {
		name, suppress          string
		writes, updates, pauses int
	}{
		{name: config.ModeObserve},
		{name: config.ModeEnforce, writes: 1, updates: 1},
		{name: "preview"},
		{name: "unreadable", pauses: 1},
		{name: "suppress vendor update", suppress: "waf_rules_stale", writes: 1},
		{name: "suppress deployment", suppress: "waf_status", updates: 1},
		{name: "mute detection", suppress: "waf_detection_only", writes: 1, updates: 1},
		{name: "suppress second vendor during update", writes: 1, updates: 1},
		{name: "suppress during deployment", updates: 1},
		{name: "suppress before reload", updates: 1, writes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Mode: config.ModeEnforce, StatePath: t.TempDir()}
			if tc.name == config.ModeObserve {
				cfg.Mode = config.ModeObserve
			}
			st, err := state.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			suppress := func(check string) {
				if err := st.SaveSuppressions([]state.SuppressionRule{{Check: check}}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.suppress != "" {
				suppress(tc.suppress)
			}
			if tc.name == "unreadable" {
				if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			platform.ResetForTest()
			t.Cleanup(platform.ResetForTest)
			platform.SetOverrides(platform.Overrides{Panel: ptrPanel(platform.PanelCPanel), WebServer: ptrWebServer(platform.WSApache), ApacheConfigDir: "/etc/apache2"})
			dest := vpTestOperator
			fs := setupVPTestFS(t, vpTestSrcV1, &dest)
			fs.files["/etc/apache2/conf.d/modsec2.conf"] = "SecRuleEngine DetectionOnly\n"
			vendorDir := wafVendorDir(t, t.TempDir(), "vendor", 60*24*time.Hour)
			mock := osFS.(*mockOS)
			readFile := mock.readFile
			mock.readFile = func(name string) ([]byte, error) {
				if name == vpTestOverrides && tc.name == "suppress during deployment" ||
					name == vpTestDest && fs.writes > 0 && tc.name == "suppress before reload" {
					suppress("waf_status")
				}
				return readFile(name)
			}
			mock.readDir = func(path string) ([]os.DirEntry, error) {
				if path == vendorDir {
					return os.ReadDir(path)
				}
				return nil, os.ErrNotExist
			}
			enginePath := filepath.Join(t.TempDir(), "engine.conf")
			if err := os.WriteFile(enginePath, []byte("SecRuleEngine DetectionOnly\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			mock.open = func(path string) (*os.File, error) {
				if path == "/etc/apache2/conf.d/modsec2.conf" {
					return os.Open(enginePath)
				}
				return nil, os.ErrNotExist
			}
			updates := 0
			withMockCmd(t, &mockCmd{run: func(name string, args ...string) ([]byte, error) {
				if name != "whmapi1" || len(args) == 0 {
					return nil, os.ErrNotExist
				}
				switch args[0] {
				case "modsec_get_configs":
					return []byte(`{"metadata":{"result":1},"data":{"configs":[{"active":1,"vendor_id":"vendor"}]}}`), nil
				case "modsec_get_vendors":
					if len(args) == 1 {
						if tc.name == "suppress second vendor during update" {
							return []byte("vendor_id: vendor\nvendor_id: another\n"), nil
						}
						return []byte("vendor_id: vendor\n"), nil
					}
					return []byte(fmt.Sprintf(`{"metadata":{"result":1},"data":{"vendors":[{"vendor_id":"vendor","path":%q}]}}`, vendorDir)), nil
				case "modsec_update_vendor":
					updates++
					if tc.name == "suppress second vendor during update" {
						suppress("waf_rules_stale")
					}
					return []byte("result: 1\n"), nil
				}
				return nil, os.ErrNotExist
			}})
			ctx := context.WithValue(t.Context(), scanDryRunKey{}, tc.name == "preview")
			rec := withReloadRecorder(t, nil)
			if tc.name == "suppress before reload" || tc.name == "suppress during deployment" {
				withReconcileStore(t)
				cfg.ModSec.ReloadCommand = "apachectl graceful"
				ctx = WithModSecReload(ctx, &ModSecReloadReconciler{})
			}
			findings := CheckWAFStatus(ctx, cfg, st)
			if len(rec.commands) != 0 {
				t.Errorf("reloaded a suppressed configuration: %q", rec.commands)
			}
			seen := map[string]int{}
			for _, f := range findings {
				seen[f.Check]++
			}
			if seen["waf_detection_only"] != 1 || seen["waf_rules_stale"] != 1 {
				t.Fatalf("detection lost: %+v", findings)
			}
			if fs.writes != tc.writes || updates != tc.updates || seen["auto_response_paused"] != tc.pauses {
				t.Fatalf("writes/updates/pauses = %d/%d/%d, want %d/%d/%d", fs.writes, updates, seen["auto_response_paused"], tc.writes, tc.updates, tc.pauses)
			}
			if tc.writes == 0 && fs.files[vpTestDest] != dest {
				t.Fatal("operator WAF config changed")
			}
		})
	}
}

// The AF_ALG mitigation re-applies itself by unloading kernel modules, which
// is a host change. Observe mode stops it at the call site rather than through
// a config conflict: enforcement is a no-op until an operator opts in with
// `csm harden --copy-fail`, so demanding every observe host also set
// auto_response.disable_enforce_af_alg would make the posture two settings
// instead of one, keyed on an inverted name.
func TestObserveModeSkipsAFAlgEnforcement(t *testing.T) {
	calls := 0
	orig := enforceAFAlgBlockedFn
	t.Cleanup(func() { enforceAFAlgBlockedFn = orig })
	enforceAFAlgBlockedFn = func(func() bool) (EnforceResult, error) {
		calls++
		return EnforceResult{Action: EnforceActionNoop}, nil
	}

	if findings := CheckAFAlgEnforcement(context.Background(), &config.Config{Mode: config.ModeObserve}, nil); findings != nil {
		t.Fatalf("observe mode emitted enforcement findings: %+v", findings)
	}
	if calls != 0 {
		t.Fatalf("observe mode ran AF_ALG enforcement %d times", calls)
	}

	CheckAFAlgEnforcement(context.Background(), &config.Config{Mode: config.ModeEnforce}, nil)
	if calls != 1 {
		t.Fatalf("enforce mode ran AF_ALG enforcement %d times, want 1", calls)
	}
}
