package checks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestMultisiteUserScanReadsSuperAdmins(t *testing.T) {
	for _, multisite := range []bool{true, false} {
		qs := withCapturedQueries(t, func(string) []string { return nil })
		scanWPInstall(context.Background(), "alice", wpDBCreds{dbName: "n", dbHost: "localhost", multisite: multisite, queryState: new(dbQueryState)}, "wp_")
		if got := strings.Contains(strings.Join(*qs, "\n"), "site_admins"); got != multisite {
			t.Errorf("multisite=%v: super admin query issued = %v", multisite, got)
		}
	}
}

func TestMultisiteSuperAdminFindings(t *testing.T) {
	const first = "\t2019-03-02 08:11:05\t"
	scan := func(rows ...string) (map[string]int, wpDBCreds) {
		t.Helper()
		withCapturedQueries(t, func(query string) []string {
			if strings.Contains(query, "site_admins") {
				network := make([]string, len(rows))
				for i, row := range rows {
					network[i] = row + "\t0" // no main site role
				}
				return network
			}
			return nil
		})
		creds := wpDBCreds{dbName: "n", dbHost: "localhost", multisite: true, queryState: new(dbQueryState)}
		got := map[string]int{}
		for _, f := range scanWPInstall(context.Background(), "alice", creds, "wp_") {
			got[f.Check]++
			if dbFindingAccount(f.Message, f.Details) != "alice" || detailField(f.Details, "Table prefix") != "wp_" {
				t.Errorf("the re-check cannot locate %+v", f)
			}
		}
		return got, creds
	}
	for name, tc := range map[string]struct {
		row          string
		rogue, email int
	}{
		"recent":               {"9\tnetadmin\tx@example.com\t2026-07-16 09:00:00" + first + "1", 1, 0},
		"recent, disposable":   {"9\tnetadmin\tx@Mailinator.example\t2026-07-16 09:00:00" + first + "1", 1, 1},
		"old":                  {"9\tnetadmin\tx@example.com\t2020-07-16 09:00:00" + first + "0", 0, 0},
		"old, disposable":      {"9\tnetadmin\tx@mailinator.example\t2020-07-16 09:00:00" + first + "0", 0, 1},
		"no registration":      {"9\tnetadmin\tx@example.com\tNULL" + first + "1", 1, 0},
		"created by installer": {"1\tadmin\tx@example.com\t2026-07-16 09:00:00\t2026-07-16 09:00:00\t1", 0, 0},
	} {
		got, creds := scan(tc.row)
		if got["db_rogue_admin"] != tc.rogue || got["db_suspicious_admin_email"] != tc.email || creds.queryState.failed {
			t.Errorf("%s: findings %v (failed=%t), want %d and %d", name, got, creds.queryState.failed, tc.rogue, tc.email)
		}
	}

	rows := make([]string, maxWPSuperAdmins+1)
	for i := range rows {
		rows[i] = "9\tnetadmin\tx@example.com\t2020-07-16 09:00:00" + first + "0"
	}
	if _, creds := scan(rows...); !creds.queryState.failed {
		t.Error("a list that was not read to its end counts as complete")
	}
}

// Without this the re-check clears a super admin finding at once.
func TestVerifyMultisiteSuperAdmin(t *testing.T) {
	details := "Database: alice_wp\nTable prefix: wp_\nUser ID: 9\nLogin: netadmin\nEmail: x@mailinator.example"
	single := wpVerifySite{account: "alice", path: "/home/alice/public_html/wp-config.php", dbName: "alice_wp"}
	network := wpVerifySite{account: "alice", path: "/home/alice/public_html/net/wp-config.php", dbName: "alice_wp", multisite: true}
	for _, tc := range []struct {
		name     string
		sites    []wpVerifySite
		listed   bool
		err      error
		checked  bool
		resolved bool
	}{
		{"listed", []wpVerifySite{network}, true, nil, true, false},
		{"removed", []wpVerifySite{network}, false, nil, true, true},
		{"unreadable", []wpVerifySite{network}, false, errors.New("denied"), false, false},
		{"single site", []wpVerifySite{single}, true, nil, true, true},
		{"two configurations of one database", []wpVerifySite{single, network}, true, nil, true, false},
	} {
		withMultiWPVerifyDiscovery(t, tc.sites)
		withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
			if !strings.Contains(query, "site_admins") {
				return nil, nil
			}
			if tc.listed {
				return []string{"9"}, tc.err
			}
			return nil, tc.err
		})
		for check, verify := range map[string]func(string, string) VerifyResult{
			"account": verifyDBRogueAdmin, "email": verifyDBSuspiciousAdminEmail,
		} {
			if res := verify("(account: alice)", details); res.Checked != tc.checked || res.Resolved != tc.resolved {
				t.Errorf("%s, %s: %+v", tc.name, check, res)
			}
		}
	}
}

func TestCrossAccountChecksReadSuperAdmins(t *testing.T) {
	for _, multisite := range []bool{true, false} {
		for _, broken := range []bool{false, true} {
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
				if strings.Contains(query, "site_admins") {
					if broken {
						return nil, errors.New("denied")
					}
					return []string{"super"}, nil
				}
				return []string{"main"}, nil
			})
			creds := wpDBCreds{dbName: "alice_wp", dbUser: "u", dbPass: "p", multisite: multisite}
			want := 1
			if multisite && !broken {
				want = 2
			}
			for name, read := range map[string]func(context.Context, wpDBCreds, string) ([]string, error){
				"password": adminPasswordFingerprintsForSite, "email": adminEmailsForSite,
			} {
				// An unread list must not hide the administrators that were read.
				got, err := read(t.Context(), creds, "wp_")
				if len(got) != want || (err != nil) != (multisite && broken) {
					t.Errorf("%s, multisite=%t, broken=%t: %v, %v", name, multisite, broken, got, err)
				}
			}
		}
	}
	mysqlclient.SetPerAccountQueryForTest(nil)
}

func TestDBRevokeUserReportsSuperAdmin(t *testing.T) {
	for _, multisite := range []bool{true, false} {
		config := "<?php define('DB_NAME','alice_wp'); define('DB_USER','site'); define('DB_PASSWORD','p'); $table_prefix='wp_';"
		if multisite {
			config += " define('MULTISITE', true);"
		}
		withMockOS(t, wpConfigFixture(t, "alice", config))
		withSiteLogin(t, nil)
		mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
			switch {
			case strings.HasPrefix(query, "SELECT user_login"):
				return []string{"netadmin\tx@example.com"}, nil
			case strings.HasPrefix(query, "SELECT meta_key"):
				return []string{"wp_capabilities"}, nil
			case strings.Contains(query, "site_admins"):
				return []string{"9"}, nil
			}
			return nil, nil
		})
		old := execSiteWrite
		writes := 0
		execSiteWrite = func(context.Context, mysqlclient.Creds, string, ...any) (int64, error) {
			writes++
			return 1, nil
		}
		t.Cleanup(func() { execSiteWrite = old })
		for _, preview := range []bool{true, false} {
			res := DBRevokeUser("alice", 9, true, preview)
			told := strings.Contains(res.Message+strings.Join(res.Details, "\n"), "network super admin")
			if told != multisite || res.Success != (preview || !multisite) {
				t.Errorf("multisite=%t, preview=%t: %+v", multisite, preview, res)
			}
		}
		if writes != 2 {
			t.Errorf("multisite=%t: %d writes, want sessions and role", multisite, writes)
		}
		if res := DBRevokeUser("alice", 9, false, false); !res.Success {
			t.Errorf("multisite=%t: sessions only: %+v", multisite, res)
		}
	}
	mysqlclient.SetPerAccountQueryForTest(nil)
}

func TestNetworkAdminBaseline(t *testing.T) {
	const old = wpBackdated + wpFirstUser + "\t0"
	const recent = wpFreshAdmin + wpFirstUser + "\t1"
	var rows []string
	withCapturedQueries(t, func(query string) []string {
		if strings.Contains(query, "site_admins") {
			return rows
		}
		return nil
	})
	ctx := context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
	scan := func(state *dbQueryState, preview bool) []alert.Finding {
		creds := wpDBCreds{dbName: "network", multisite: true, queryCtx: ctx, queryState: state}
		if preview {
			creds.queryCtx = context.WithValue(ctx, scanDryRunKey{}, true)
		}
		return checkWPSuperAdmins("alice", creds, "wp_")
	}
	scan(&dbQueryState{halted: true, failed: true}, false)
	rows = []string{wpOldAdmin + wpFirstUser + "\t0\t1"}
	if got := scan(&dbQueryState{failed: true}, false); len(got) != 0 {
		t.Fatalf("first readable list reported %+v", got)
	}
	// The owner has lost the main site's role but is still a super admin.
	rows = []string{wpOldAdmin + wpFirstUser + "\t0\t0", old + "\t0", recent + "\t0"}
	for _, preview := range []bool{true, false} {
		got := scan(&dbQueryState{}, preview)
		if len(got) != 2 || got[0].Severity != alert.Critical || detailField(got[0].Details, "User ID") != "58" ||
			got[1].Check != "db_rogue_admin" || got[1].Severity != alert.High || got[1].DedupKey == "" ||
			detailField(got[1].Details, "User ID") != "57" || detailField(got[1].Details, "Table prefix") != "wp_" ||
			dbFindingAccount(got[1].Message, got[1].Details) != "alice" {
			t.Fatalf("preview %t: want one recent and one newly observed network administrator, got %+v", preview, got)
		}
	}
	rows[2] = wpFreshAdmin + wpFirstUser + "\t0\t0"
	if got := scan(&dbQueryState{}, false); len(got) != 0 {
		t.Fatalf("reported known network admins again: %+v", got)
	}
}

func TestNetworkAdminBaselineRejectsPartialLists(t *testing.T) {
	var rows []string
	withCapturedQueries(t, func(string) []string { return rows })
	ctx := context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
	scan := func(wantFailed bool) []alert.Finding {
		state := new(dbQueryState)
		got := checkWPSuperAdmins("alice", wpDBCreds{queryCtx: ctx, queryState: state}, "wp_")
		if state.failed != wantFailed {
			t.Errorf("query failed = %t, want %t", state.failed, wantFailed)
		}
		return got
	}
	rows = []string{"1\tincomplete"}
	scan(true)
	rows = []string{wpOldAdmin + wpFirstUser + "\t0\t0"}
	if got := scan(false); len(got) != 0 {
		t.Fatalf("partial result became a baseline: %+v", got)
	}
	rows = append(rows, wpBackdated+wpFirstUser+"\t0\t0")
	for len(rows) <= maxWPSuperAdmins {
		rows = append(rows, rows[0])
	}
	for _, partial := range []bool{true, false} {
		if got := scan(partial); len(got) != 1 || detailField(got[0].Details, "User ID") != "57" {
			t.Fatalf("partial %t: expected the new network administrator, got %+v", partial, got)
		}
		rows = rows[:2]
	}
}

func TestNetworkAdminPromotionAndDuplicateReports(t *testing.T) {
	ctx := context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
	var network []string
	main := []string{wpOldAdmin}
	withCapturedQueries(t, func(query string) []string {
		switch {
		case strings.Contains(query, "site_admins"):
			return network
		case wpAdminListQuery(query):
			return main
		}
		return nil
	})
	scan := func() []alert.Finding {
		creds := wpDBCreds{dbName: "network", multisite: true, queryCtx: ctx, queryState: new(dbQueryState)}
		var admins []alert.Finding
		for _, f := range scanWPInstall(ctx, "alice", creds, "wp_") {
			if f.Check == "db_rogue_admin" {
				admins = append(admins, f)
			}
		}
		return admins
	}
	if got := scan(); len(got) != 0 {
		t.Fatalf("first scan: %+v", got)
	}
	network = []string{wpOldAdmin + wpFirstUser + "\t0\t1", wpBackdated + wpFirstUser + "\t0\t1"}
	main = append(main, wpBackdated)
	got := scan()
	if len(got) != 2 || detailField(got[0].Details, "User ID") != "57" || detailField(got[1].Details, "User ID") != "1" || detailField(got[1].Details, "Role") != "network super admin" {
		t.Fatalf("want one new administrator and one promotion, got %+v", got)
	}
}

func TestNetworkAdminOverlapCountsEachAddressOnce(t *testing.T) {
	main := make([]string, maxAdminEmailsPerSite)
	for i := range main {
		main[i] = fmt.Sprintf("admin%d@example.com", i)
	}
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "site_admins") {
			return []string{main[0]}, nil
		}
		return main, nil
	})
	got, err := adminEmailsForSite(t.Context(), wpDBCreds{multisite: true, dbUser: "site"}, "wp_")
	if err != nil || len(got) != len(main) || got[len(main)-1] != main[len(main)-1] {
		t.Fatalf("shared address displaced a main site administrator: %d addresses, %v", len(got), err)
	}
}

func TestNetworkAdminRecheckUsesStoredEmail(t *testing.T) {
	withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
	const email = `site\name@mailinator.example`
	for _, network := range []bool{false, true} {
		withSiteQuery(t, func(_, query string, args ...any) ([]string, error) {
			if strings.Contains(query, "site_admins") == network {
				for _, arg := range args {
					if arg == email {
						return []string{"9"}, nil
					}
				}
			}
			return nil, nil
		})
		res := verifyDBSuspiciousAdminEmail("(account: alice)", "Database: alice_wp\nTable prefix: wp_\nEmail: "+`site\\name@mailinator.example`)
		if !res.Checked || res.Resolved {
			t.Errorf("network %t: re-check cleared the live address: %+v", network, res)
		}
	}
}
