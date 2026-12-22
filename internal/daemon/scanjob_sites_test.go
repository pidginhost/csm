package daemon

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// Only a scan an operator started with quarantine gets authority over found
// sites, and a long scan renews it with every stored batch.
func TestScanJobSiteAuthorityPerBatch(t *testing.T) {
	const findings = scanJobFindingFlushBatch + 1
	for _, tc := range []struct {
		name                  string
		quarantine, automatic bool
		want                  int
	}{
		{"manual quarantine", true, false, 2},
		{"report only", false, false, 0},
		{"automatic", true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := openTestScanJobStores(t)
			cfg := &config.Config{}
			m, err := NewScanJobManager(st, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			made := map[*checks.SiteActions]int{}
			unbound := 0
			m.siteActions = func(ctx context.Context, got *config.Config) *checks.SiteActions {
				if ctx.Err() != nil || got == nil {
					t.Errorf("authority with %v, %v", ctx.Err(), got)
				}
				actions := checks.NewSiteActions(ctx, got)
				made[actions] = 0
				return actions
			}
			binding := &alert.SiteBinding{Root: "/srv/site", Dev: 1, Ino: 2, UID: 3}
			m.quarantineFile = func(target checks.SiteTarget, f alert.Finding) (checks.RemediationResult, bool) {
				if target.Binding != f.Site {
					unbound++
				}
				made[target.Actions]++
				return checks.RemediationResult{}, false
			}
			m.runAccountScan = func(context.Context, *config.Config, *state.Store, string, checks.AccountScanOptions) []alert.Finding {
				out := make([]alert.Finding, findings)
				for i := range out {
					out[i] = alert.Finding{Severity: alert.Critical, Check: "webshell", FilePath: fmt.Sprintf("/srv/site/%d.php", i), Site: binding}
				}
				return out
			}
			id, err := m.enqueue("account", "acct", checks.AccountScanOptions{}, tc.quarantine, tc.automatic)
			if err != nil {
				t.Fatal(err)
			}
			waitForState(t, m, id, "done", 30*time.Second)
			if unbound != 0 {
				t.Errorf("%d findings lost their site", unbound)
			}
			total := 0
			for actions, used := range made {
				if actions == nil || used == 0 {
					t.Errorf("authority %p used %d times", actions, used)
				}
				total += used
			}
			if len(made) != tc.want || tc.want != 0 && total != findings {
				t.Errorf("%d authorities for %d findings, want %d", len(made), total, tc.want)
			}
		})
	}
}
