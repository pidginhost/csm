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
		name string
		want int
	}{
		{config.ModeObserve, 0},
		{config.ModeEnforce, 1},
		{"preview", 0},
		{"muted", 1},
		{"unreadable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platform.ResetForTest()
			t.Cleanup(platform.ResetForTest)
			platform.SetOverrides(platform.Overrides{Panel: ptrPanel(platform.PanelCPanel), WebServer: ptrWebServer(platform.WSApache), ApacheConfigDir: "/etc/apache2"})
			dest := vpTestOperator
			fs := setupVPTestFS(t, vpTestSrcV1, &dest)
			fs.files["/etc/apache2/conf.d/modsec2.conf"] = "SecRuleEngine DetectionOnly\n"
			vendorDir := wafVendorDir(t, t.TempDir(), "vendor", 60*24*time.Hour)
			mock := osFS.(*mockOS)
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
						return []byte("vendor_id: vendor\n"), nil
					}
					return []byte(fmt.Sprintf(`{"metadata":{"result":1},"data":{"vendors":[{"vendor_id":"vendor","path":%q}]}}`, vendorDir)), nil
				case "modsec_update_vendor":
					updates++
					return []byte("result: 1\n"), nil
				}
				return nil, os.ErrNotExist
			}})
			st := newTestStore(t)
			cfg := &config.Config{Mode: config.ModeEnforce, StatePath: st.Directory()}
			cfg.ModSec.ReloadCommand = "apachectl graceful"
			switch tc.name {
			case config.ModeObserve:
				cfg.Mode = config.ModeObserve
			case "muted":
				if err := st.SaveSuppressions([]state.SuppressionRule{{Check: "waf_status"}, {Check: "waf_rules_stale"}}); err != nil {
					t.Fatal(err)
				}
			case "unreadable":
				if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			withReconcileStore(t)
			rec := withReloadRecorder(t, nil)
			ctx := context.WithValue(t.Context(), scanDryRunKey{}, tc.name == "preview")
			findings := CheckWAFStatus(WithModSecReload(ctx, &ModSecReloadReconciler{}), cfg, st)
			seen := map[string]int{}
			for _, f := range findings {
				seen[f.Check]++
			}
			if seen["waf_detection_only"] != 1 || seen["waf_rules_stale"] != 1 {
				t.Fatalf("detection lost: %+v", findings)
			}
			if seen["auto_response_paused"] != 0 {
				t.Errorf("WAF maintenance reported a pause: %+v", findings)
			}
			if fs.writes != tc.want || updates != tc.want || len(rec.commands) != tc.want {
				t.Fatalf("writes = %d, vendor updates = %d, reloads = %v, want %d each", fs.writes, updates, rec.commands, tc.want)
			}
			if tc.want == 0 && fs.files[vpTestDest] != dest {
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
	enforceAFAlgBlockedFn = func(bool) (EnforceResult, error) {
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
