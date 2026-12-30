//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func TestManagedModSecScanIgnoresAlertSuppression(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), _, _ bool) {
		withReconcileStore(t)
		f := &fakeManagedModSec{status: "no-op", digest: "pending"}
		withManagedModSec(t, f)
		platform.ResetForTest()
		t.Cleanup(platform.ResetForTest)
		platform.SetOverrides(platform.Overrides{Panel: ptrPanel(platform.PanelNone), WebServer: ptrWebServer(platform.WSNginx)})
		ctx := WithModSecReload(t.Context(), &ModSecReloadReconciler{})
		rule(alert.Finding{Check: "waf_status"})
		CheckWAFStatus(context.WithValue(ctx, scanDryRunKey{}, true), cfg, st)
		if f.installs != 0 || f.reloads != 0 {
			t.Fatalf("preview attempted %d installs and %d reloads", f.installs, f.reloads)
		}
		got := CheckWAFStatus(ctx, cfg, st)
		assertPauses(t, got, false)
		if f.installs != 1 || f.reloads != 1 {
			t.Fatalf("installs = %d, reloads = %d, want one each", f.installs, f.reloads)
		}
	})
}

// Scans build their own summaries before dispatch, and rebuild them again
// from the active set. Only the summaries exclude muted sources.
func TestScanCorrelationHonorsSourceSuppression(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	st := storeForConfig(t, cfg)
	const check = "webshell"
	detect := namedCheck{"webshells", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		var rows []alert.Finding
		for _, user := range []string{"alice", "bob", "carol"} {
			rows = append(rows, alert.Finding{
				Check: check, Severity: alert.Critical, TenantID: user,
				FilePath: "/home/" + user + "/example.php", Message: "Detection for " + user,
			})
		}
		return rows
	}}
	for _, mode := range []string{"unreadable", "one path", "all", "repaired"} {
		t.Run(mode, func(t *testing.T) {
			var rules []state.SuppressionRule
			want := []string{"Accounts: alice, bob, carol", "Affected accounts: alice, bob, carol"}
			switch mode {
			case "one path":
				rules = []state.SuppressionRule{{Check: check, PathPattern: "/home/alice/*"}}
				want = []string{"Accounts: bob, carol"}
			case "all":
				rules = []state.SuppressionRule{{Check: check}}
				want = nil
			}
			if mode == "unreadable" {
				if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := st.SaveSuppressions(rules); err != nil {
				t.Fatal(err)
			}
			got, purge := runParallel(cfg, st, []namedCheck{detect}, "test", false)
			StoreLatestScanFindings(st, purge, got)
			for view, rows := range map[string][]alert.Finding{"batch": got, "active": st.LatestFindings()} {
				var accounts, summaries []string
				for _, f := range rows {
					switch f.Check {
					case check:
						accounts = append(accounts, f.TenantID)
					case "coordinated_attack", "cross_account_malware":
						summaries = append(summaries, f.Details)
					}
				}
				slices.Sort(accounts)
				slices.Sort(summaries)
				if !slices.Equal(accounts, []string{"alice", "bob", "carol"}) || !slices.Equal(summaries, want) {
					t.Errorf("%s sources = %v, summaries = %v, want summaries %v", view, accounts, summaries, want)
				}
			}
		})
	}
}

func TestScanCorrelationKeepsYARAPauseSilent(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)
	st := storeForConfig(t, cfg)
	if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	detect := namedCheck{"yara_deep", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return []alert.Finding{
			stamped("yara_match_scheduled", "alice", alert.Critical),
			stamped("yara_match_scheduled", "bob", alert.Critical),
			stamped("yara_match_scheduled", "carol", alert.Critical),
		}
	}}
	batch, _ := runParallel(cfg, st, []namedCheck{detect}, "test", false)
	if len(batch) != 4 || checksIn(batch)["yara_match_scheduled"] != 3 || batch[3].Check != "coordinated_attack" {
		t.Fatalf("want three YARA matches and a summary, got %+v", batch)
	}
	_, err := st.SuppressionsForResponse()
	// Dispatch can receive a summary with its sources or in the next batch.
	for _, rows := range [][]alert.Finding{batch, batch[3:]} {
		if paused := SuppressionsPause(cfg, err, rows); paused != nil {
			t.Errorf("YARA summary raised a pause: %+v", paused)
		}
	}
	if paused := SuppressionsPause(cfg, err, append(batch, alert.Finding{Check: "webshell"})); paused == nil {
		t.Fatal("the first non-YARA response lost its pause notice")
	}
}

func TestScanSuppressionPauseSurvivesDiscardedResults(t *testing.T) {
	for _, mode := range []string{"cancelled", "timeout", "late return"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := &config.Config{StatePath: t.TempDir()}
				st := storeForConfig(t, cfg)
				if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
				_, rulesErr := st.SuppressionsForResponse()
				if rulesErr == nil {
					t.Fatal("wanted a suppression read error")
				}
				timeout := timeoutForFunc
				defer func() { timeoutForFunc = timeout }()
				timeoutForFunc = func(string) time.Duration { return time.Second }
				blocked := func(ctx context.Context) (out []alert.Finding) {
					if paused := scanSuppressionPause(ctx, st.Directory(), rulesErr); paused != nil {
						out = append(out, *paused)
					}
					return out
				}
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				release := make(chan struct{})
				check := namedCheck{hardeningAuditCheck, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
					if mode == "late return" {
						<-release
					}
					results := blocked(ctx)
					switch mode {
					case "cancelled":
						cancel()
					case "timeout":
						<-release
					}
					return results
				}}
				got, _ := runParallelWithContext(parent, cfg, st, []namedCheck{check}, "test", false)
				close(release)
				synctest.Wait()
				if mode == "cancelled" && len(got) != 0 || mode != "cancelled" && !containsFindingCheck(got, "check_timeout") {
					t.Fatalf("unexpected scan outcome: %+v", got)
				}
				// Only the timed-out check reported the problem before a
				// publishable batch left the runner.
				assertPauses(t, got, mode == "timeout")
				assertPauses(t, blocked(t.Context()), mode != "timeout")
				assertPauses(t, blocked(t.Context()), false)
			})
		})
	}
}
