package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
)

func TestPendingScriptHostStaysPendingAcrossAliases(t *testing.T) {
	const site = "site"
	useEarlierScriptInventory(t, site)
	for _, delivered := range []bool{false, true} {
		ctx, claims := withCheckClaims(t.Context())
		first := storeFirstSeen(ctx, site)
		alias := storeFirstSeen(ctx, site)
		if !first("widget", "cdn.example.com", true) {
			t.Fatal("first observation was lost")
		}
		if alias("widget", "cdn.example.com", true) {
			t.Error("reported the same host twice")
		}
		// An inventory-only observation must not commit an earlier warning.
		alias("widget", "cdn.example.com", false)
		if store.Global().ExternalScriptSeen(site, "widget", "cdn.example.com") {
			t.Error("a repeated host was recorded before delivery")
		}
		claims.settle(delivered)
		if store.Global().ExternalScriptSeen(site, "widget", "cdn.example.com") != delivered {
			t.Fatalf("wrong reference after delivered=%t", delivered)
		}
	}
}

func TestWPAdminBaselineRejectsPartialRows(t *testing.T) {
	for _, row := range []string{"", "2\tshort", "\t2\tuser\t2020-01-01 00:00:00"} {
		t.Run(row, func(t *testing.T) {
			s := newWPAdminSite(t, newCrontabTestStore(t))
			ctx, gaps := withIncompleteCheckCollector(s.creds.queryCtx)
			s.creds.queryCtx = ctx
			s.admins = []string{wpOldAdmin, row}
			s.scan()
			if !gaps.contains("db_content") {
				t.Error("incomplete administrator list counted as complete")
			}
			s.admins = []string{wpOldAdmin, wpBackdated}
			if got := s.scan(); len(got) != 0 {
				t.Errorf("partial list became a baseline: %+v", got)
			}
		})
	}
}

func TestWPAdminListTimeoutKeepsEmailCheck(t *testing.T) {
	creds := wpDBCreds{queryCtx: context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t)), queryState: new(dbQueryState)}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		switch {
		case wpAdminListQuery(query):
			return nil, context.DeadlineExceeded
		case strings.HasPrefix(query, "SELECT u.user_login, u.user_email"):
			return []string{"staff\tstaff@mailinator.example"}, nil
		}
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	got := checkWPUsers("alice", creds, "wp_")
	if !creds.queryState.halted || len(got) != 1 || got[0].Check != "db_suspicious_admin_email" || got[0].Severity != alert.High {
		t.Fatalf("want the disposable email and a stopped scan, got %+v, halted=%v", got, creds.queryState.halted)
	}
}

func TestNetworkAdminBlankRowCannotSeedBaseline(t *testing.T) {
	s := newWPAdminSite(t, newCrontabTestStore(t))
	rows := []string{""}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
		return rows, nil
	})
	creds := s.creds.withQueryStage("super_admins")
	creds.queryState = new(dbQueryState)
	checkWPSuperAdmins("alice", creds, "wp_")
	if !creds.queryState.failed {
		t.Error("empty network administrator row counted as a complete list")
	}
	rows = []string{wpOldAdmin + wpFirstUser + "\t0\t1"}
	creds.queryState = new(dbQueryState)
	if got := checkWPSuperAdmins("alice", creds, "wp_"); len(got) != 0 {
		t.Errorf("blank row became a baseline: %+v", got)
	}
}

func TestPendingWPAdminAcrossAliases(t *testing.T) {
	s := newWPAdminSite(t, newCrontabTestStore(t))
	s.scan()
	s.admins = append(s.admins, wpBackdated)
	for _, delivered := range []bool{false, true} {
		ctx, claims := withCheckClaims(s.creds.queryCtx)
		first, second := *s, *s
		first.creds.queryCtx, second.creds.queryCtx = ctx, ctx
		second.creds.dbUser = "second"
		if got := first.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "57" {
			t.Fatalf("first login reported %+v", got)
		}
		if got := second.scan(); len(got) != 0 {
			t.Errorf("second login repeated %+v", got)
		}
		claims.settle(delivered)
	}
	if got := s.scan(); len(got) != 0 {
		t.Errorf("already delivered: %+v", got)
	}
}

func TestPendingEmployeeStillReportsHigherRole(t *testing.T) {
	h := newPSEmployeeHarness(t)
	h.scan(psBaselineRows...)
	ctx, claims := withCheckClaims(t.Context())
	creds := psScanCreds("ps_")
	creds.ctx = ctx
	for _, tc := range []struct {
		profile string
		want    alert.Severity
	}{{"4", alert.High}, {"1", alert.Critical}} {
		h.rows = append(append([]string(nil), psBaselineRows...), "3\t"+tc.profile+"\tnew@example.com")
		got := scanPrestaShopEmployees(h.store, "alice", creds)
		if len(got) != 1 || got[0].Severity != tc.want {
			t.Fatalf("profile %s, want severity %v, got %+v", tc.profile, tc.want, got)
		}
	}
	claims.settle(true)
	if again := h.scan(h.rows...); len(again) != 0 {
		t.Errorf("delivered employee reported again: %+v", again)
	}
}

func TestWPAdminMainAndNetworkAliasesReportOnce(t *testing.T) {
	s := newWPAdminSite(t, newCrontabTestStore(t))
	var network []string
	withCapturedQueries(t, func(query string) []string {
		switch {
		case strings.Contains(query, "site_admins"):
			return network
		case wpAdminListQuery(query):
			return s.admins
		}
		return nil
	})
	s.scan()
	checkWPSuperAdmins("alice", s.creds, "wp_")
	s.admins = append(s.admins, wpBackdated)
	network = []string{wpBackdated + wpFirstUser + "\t0\t1"}
	ctx, claims := withCheckClaims(s.creds.queryCtx)
	s.creds.queryCtx = ctx
	if got := s.scan(); len(got) != 1 || got[0].Severity != alert.High {
		t.Fatalf("missing main administrator: %+v", got)
	}
	s.creds.multisite = true
	s.creds.queryState = new(dbQueryState)
	for _, f := range scanWPInstall(ctx, "alice", s.creds, "wp_") {
		if f.Check == "db_rogue_admin" {
			t.Errorf("network alias repeated the administrator: %+v", f)
		}
	}
	claims.settle(true)
}

func TestPendingPromotionAcrossAliases(t *testing.T) {
	h := newPSEmployeeHarness(t)
	h.scan(psBaselineRows...)
	h.rows = []string{psBaselineRows[0], "2\t1\tstaff@example.test"}
	for _, delivered := range []bool{false, true} {
		ctx, claims := withCheckClaims(t.Context())
		creds := psScanCreds("ps_")
		creds.ctx = ctx
		if got := scanPrestaShopEmployees(h.store, "alice", creds); len(got) != 1 || got[0].Severity != alert.Critical {
			t.Fatalf("want one promotion, got %+v", got)
		}
		if got := scanPrestaShopEmployees(h.store, "alice", creds); len(got) != 0 {
			t.Errorf("alias repeated the promotion: %+v", got)
		}
		claims.settle(delivered)
	}
	if got := h.scan(h.rows...); len(got) != 0 {
		t.Errorf("delivered promotion repeated: %+v", got)
	}
}
