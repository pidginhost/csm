package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestAllScopeUnconfirmedDBObject(t *testing.T) {
	st, db := openTestScanJobStores(t)
	m, err := NewScanJobManager(st, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	m.enumerateAccounts = func(context.Context, *config.Config) ([]string, error) { return []string{"alice"}, nil }
	m.runAccountScan = func(context.Context, *config.Config, *state.Store, string, checks.AccountScanOptions) []alert.Finding {
		return []alert.Finding{{Check: "db_malicious_event", Details: "Schema: shop\nKind: event\nName: x"}}
	}
	id, err := m.Enqueue("all", "", checks.AccountScanOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	waitForState(t, m, id, "done", 5*time.Second)
	findings, _, err := db.ListScanJobFindings(id, 0, 0)
	if err != nil || len(findings) != 1 || findings[0].TenantID != "" {
		t.Fatalf("unconfirmed event gained a tenant: %v, %v", findings, err)
	}
}
