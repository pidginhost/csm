package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

func TestCMSAdminHistoryAcrossHostSpellings(t *testing.T) {
	for _, adapter := range cmsAdminScanners() {
		t.Run(adapter.name, func(t *testing.T) {
			st := newCrontabTestStore(t)
			creds := wpDBCreds{dbHost: "LOCALHOST:3307", dbName: "site", tablePrefix: "cms_"}
			rows := []string{"1\t4\towner@example.test"}
			withCapturedQueries(t, func(string) []string { return rows })
			if got := adapter.scan(st, "alice", creds); len(got) != 0 {
				t.Fatalf("first scan = %+v", got)
			}
			creds.dbHost = "localhost"
			rows = append(rows, "2\t4\tstaff@example.test")
			got := adapter.scan(st, "alice", creds)
			if len(got) != 1 || got[0].Severity != alert.High || !strings.Contains(got[0].Details, "Row: 2\t") {
				t.Fatalf("want only the new administrator, got %+v", got)
			}
			creds.dbHost = "LOCALHOST:3307"
			if got := adapter.scan(st, "alice", creds); len(got) != 0 {
				t.Fatalf("changing back repeated the finding: %+v", got)
			}
		})
	}
}

func TestWPAdminHistoryAcrossHostSpellings(t *testing.T) {
	for _, tc := range []struct{ first, second string }{
		{"localhost", "LocalHost:3306"},
		{"[localhost]:3306", "[LOCALHOST]:03306"},
		{"db.example.test", "DB.Example.Test:3306"},
		{"Db.example.test:3307", "db.example.test:03307"},
		{"192.0.2.1:3306", "192.0.2.1"},
		{"2001:db8::1", "[2001:0DB8:0:0::1]:3306"},
		{"[2001:0db8::1]:3307", "[2001:db8::1]:3307"},
		{"localhost:/run/mysql/site.sock", "unix:/run//mysql/./site.sock"},
		{"localhost:3307:/run/mysql/site.sock", "/run/mysql/site.sock"},
	} {
		t.Run(tc.first, func(t *testing.T) {
			s := newWPAdminSite(t, newCrontabTestStore(t))
			s.creds.dbHost = tc.first
			if got := s.scan(); len(got) != 0 {
				t.Fatalf("first scan = %+v", got)
			}
			s.admins = append(s.admins, wpBackdated)
			s.creds.dbHost = tc.second
			got := s.scan()
			if len(got) != 1 || got[0].Severity != alert.High || detailField(got[0].Details, "User ID") != "57" ||
				detailField(got[0].Details, "Database host") != tc.second {
				t.Fatalf("want the backdated administrator with the configured host, got %+v", got)
			}
			s.creds.dbHost = tc.first
			if got := s.scan(); len(got) != 0 {
				t.Fatalf("reported the new administrator twice: %+v", got)
			}
		})
	}
}

func TestWPAdminDistinctServersKeepSeparateHistory(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "other", "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other/dir", filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ first, second string }{
		{"db.example.test", "other.example.test"},
		{"db.example.test", "db.example.test:3307"},
		{"localhost", "localhost:/run/mysql/other.sock"},
		{"localhost", "[localhost]:3306"},
		{"localhost:/run/mysql/shop.sock", "localhost:/run/mysql/Shop.sock"},
		{"localhost:" + root + "/site.sock", "localhost:" + root + "/linked/../site.sock"},
		{"[2001:db8::1]:3307", "[2001:db8::2]:3307"},
	} {
		t.Run(tc.first, func(t *testing.T) {
			s := newWPAdminSite(t, newCrontabTestStore(t))
			s.creds.dbHost = tc.first
			s.admins = append(s.admins, wpBackdated)
			if got := s.scan(); len(got) != 0 {
				t.Fatalf("first baseline = %+v", got)
			}
			s.creds.dbHost = tc.second
			s.admins = []string{wpOldAdmin}
			if got := s.scan(); len(got) != 0 {
				t.Fatalf("second baseline = %+v", got)
			}
			s.admins = append(s.admins, wpBackdated)
			if got := s.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "57" {
				t.Fatalf("the other server hid a new administrator: %+v", got)
			}
		})
	}
}

// Use exactly the pre-upgrade keys. Creating the old list with today's
// scanner would hide a silent reset at the upgrade.
func seedAdminHistory(st *state.Store, c wpDBCreds, cms, marker string, ids ...string) {
	key := func(lines ...string) string {
		return dbContentDedupKey("alice", c, c.tablePrefix, append([]string{"cms-admin=" + cms}, lines...)...)
	}
	st.SetRaw("_cmsadmin_baseline:v2:"+key(), marker)
	if marker == "1" {
		marker = "seen"
	}
	for _, id := range ids {
		st.SetRaw("_cmsadmin:v2:"+key("id="+id), marker)
	}
}

func TestCMSAdminConflictingHostHistory(t *testing.T) {
	for _, tc := range []struct{ active, other string }{
		{"DB.EXAMPLE.TEST:3306", "db.example.test"},
		{"db.example.test", "DB.EXAMPLE.TEST:3306"},
	} {
		t.Run(tc.active, func(t *testing.T) {
			checkAdminHostUpgrade(t, tc.active, tc.active, tc.other, "1", true)
		})
	}
}

func TestCMSAdminBaselineDuringHostUpgrade(t *testing.T) {
	st := newCrontabTestStore(t)
	s := newWPAdminSite(t, st)
	s.creds.dbHost = "db.example.test"
	seedAdminHistory(st, s.creds, "wordpress", "1", "1")
	s.creds.dbHost = "DB.EXAMPLE.TEST:3306"
	seedAdminHistory(st, s.creds, "wordpress", "1", "1", "58")
	replacement := st.BeginBaseline()
	live := s.creds.queryCtx
	s.creds.queryCtx = context.WithValue(t.Context(), wpAdminStoreKey{}, replacement)
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("replacement baseline = %+v", got)
	}
	// A live scan selects the old spelling after the snapshot, before
	// the baseline commits its new generation.
	s.creds.queryCtx = live
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("live scan = %+v", got)
	}
	if err := replacement.CommitBaseline(nil); err != nil {
		t.Fatal(err)
	}
	s.admins = append(s.admins, wpFreshAdmin)
	if got := s.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "58" {
		t.Fatalf("old choice overrode a concurrent baseline: %+v", got)
	}
}

func TestCMSAdminHostUpgradePreservesKnownIDs(t *testing.T) {
	for _, tc := range []struct{ old, first, next, marker string }{
		{"localhost", "LOCALHOST:3307", "localhost", "1"},
		{"LOCALHOST:3306", "localhost", "localhost:3306", "generation"},
		// PHP ignores the port on a local socket. It need not be UTF-8.
		{"localhost:\xff", "localhost:\xff", "localhost", "1"},
		{"DB.EXAMPLE.TEST:3306", "db.example.test", "Db.Example.Test", "1"},
		{"[2001:DB8::1]:3306", "2001:db8::1", "[2001:0db8::1]", "1"},
		{"Db.Example.Test:03307", "Db.Example.Test:03307", "db.example.test:3307", "generation"},
		{"unix:/run/mysql/site.sock", "localhost:/run/mysql/site.sock", "/run/mysql/site.sock", "1"},
	} {
		t.Run(tc.old, func(t *testing.T) {
			checkAdminHostUpgrade(t, tc.old, tc.first, tc.next, tc.marker, false)
		})
	}
}

func checkAdminHostUpgrade(t *testing.T, old, first, next, marker string, conflict bool) {
	t.Helper()
	dir := t.TempDir()
	open := func() *state.Store {
		st, err := state.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	st := open()
	s := newWPAdminSite(t, st)
	if conflict {
		// In the other list the new administrator was already known,
		// while a returning administrator had never appeared.
		s.creds.dbHost = next
		seedAdminHistory(st, s.creds, "wordpress", marker, "1", "57")
	}
	s.creds.dbHost = old
	seedAdminHistory(st, s.creds, "wordpress", marker, "1", "58")
	s.creds.dbHost = first
	s.admins = append(s.admins, wpBackdated)
	if got := s.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "57" {
		t.Fatalf("first scan after upgrade = %+v, want only the new administrator", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = open()
	s.creds.queryCtx = context.WithValue(t.Context(), wpAdminStoreKey{}, st)
	s.creds.dbHost = next
	// Even an ID absent at upgrade is still known until the operator
	// takes a new baseline.
	s.admins = append(s.admins, wpFreshAdmin, "59\tstaff\tstaff@example.test\t2019-03-02 09:00:00")
	if got := s.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "59" {
		t.Fatalf("want only the new ID after restart, got %+v", got)
	}
	replacement := st.BeginBaseline()
	s.creds.queryCtx = context.WithValue(t.Context(), wpAdminStoreKey{}, replacement)
	s.admins = []string{wpOldAdmin}
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("replacement baseline = %+v", got)
	}
	if err := replacement.CommitBaseline(nil); err != nil {
		t.Fatal(err)
	}
	s.creds.queryCtx = context.WithValue(t.Context(), wpAdminStoreKey{}, st)
	s.creds.dbHost = old
	s.admins = append(s.admins, wpFreshAdmin)
	if got := s.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "58" {
		t.Fatalf("previous inventory hid a returning administrator: %+v", got)
	}
}

func TestWPAdminHostAliasWaitsForDelivery(t *testing.T) {
	st := newCrontabTestStore(t)
	s := newWPAdminSite(t, st)
	s.creds.dbHost = "db.example.test"
	s.scan()
	s.admins = append(s.admins, wpBackdated)
	ctx := s.creds.queryCtx
	var key string
	for _, delivered := range []bool{false, true} {
		scan, claims := withCheckClaims(ctx)
		s.creds.queryCtx = scan
		s.creds.dbHost = "DB.EXAMPLE.TEST:3306"
		got := s.scan()
		if len(got) != 1 || got[0].DedupKey == "" || key != "" && got[0].DedupKey != key {
			t.Fatalf("pending findings = %+v", got)
		}
		key = got[0].DedupKey
		s.creds.dbHost = "db.example.test"
		if got := s.scan(); len(got) != 0 {
			t.Fatalf("alias repeated the pending finding: %+v", got)
		}
		claims.settle(delivered)
	}
	s.creds.queryCtx = ctx
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("delivered finding repeated: %+v", got)
	}
}

func TestNetworkAdminHostAliasKeepsItsOwnHistory(t *testing.T) {
	st := newCrontabTestStore(t)
	c := wpDBCreds{dbHost: "localhost", dbName: "site", tablePrefix: "wp_", multisite: true,
		queryCtx: context.WithValue(t.Context(), wpAdminStoreKey{}, st)}
	seedAdminHistory(st, c, "wordpress", "1", "1", "57")
	seedAdminHistory(st, c, "wordpress-network", "1", "1")
	rows := []string{wpOldAdmin + wpFirstUser + "\t0\t0", wpBackdated + wpFirstUser + "\t0\t0"}
	withCapturedQueries(t, func(string) []string { return rows })
	c.dbHost = "LOCALHOST:3307"
	if got := checkWPSuperAdmins("alice", c, "wp_"); len(got) != 1 || detailField(got[0].Details, "User ID") != "57" {
		t.Fatalf("network promotion = %+v", got)
	}
	c.dbHost = "localhost"
	if got := checkWPSuperAdmins("alice", c, "wp_"); len(got) != 0 {
		t.Fatalf("network promotion repeated: %+v", got)
	}
}

func TestPrestaShopHostAliasPreservesPromotions(t *testing.T) {
	h := newPSEmployeeHarness(t)
	creds := psScanCreds("ps_")
	creds.dbHost = "DB.EXAMPLE.TEST:3306"
	old := creds.asWPDBCreds()
	seedAdminHistory(h.store, old, "prestashop", "generation", "1", "2")
	h.store.SetRaw("_pssuperadmin:v1:"+dbContentDedupKey("alice", old, "ps_", "cms-admin=prestashop", "superadmins"), "1")
	h.rows = []string{"1\t1\towner@example.test", "2\t1\tstaff@example.test", "3\t1\tnew@example.test"}
	creds.dbHost = "db.example.test"
	got := scanPrestaShopEmployees(h.store, "alice", creds)
	if len(got) != 2 || got[0].Severity != alert.Critical || got[1].Severity != alert.Critical ||
		detailField(got[0].Details, "Event") != "promoted to SuperAdmin" || detailField(got[0].Details, "Employee id") != "2" ||
		detailField(got[1].Details, "Event") != "new SuperAdmin" || detailField(got[1].Details, "Employee id") != "3" {
		t.Fatalf("want a promotion and a new SuperAdmin, got %+v", got)
	}
	creds.dbHost = old.dbHost
	if got := scanPrestaShopEmployees(h.store, "alice", creds); len(got) != 0 {
		t.Fatalf("promotions repeated: %+v", got)
	}
}

// The two scans can overlap between reading the list and recording it.
func TestCMSAdminOverlappingHostAliases(t *testing.T) {
	st := newCrontabTestStore(t)
	s := newWPAdminSite(t, st)
	s.creds.dbHost = "db.example.test"
	first := loadCMSAdminInventory(st, "alice", s.creds, "wordpress")
	s.creds.dbHost = "DB.EXAMPLE.TEST:3306"
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("first completed scan = %+v", got)
	}
	s.admins = append(s.admins, wpBackdated)
	got := first.findings("db_rogue_admin", s.admins, true, func(fields []string) (string, string) {
		return fields[0], ""
	}, nil)
	if len(got) != 1 || got[0].Message != "New 57" {
		t.Fatalf("overlapping scan silently accepted a new administrator: %+v", got)
	}
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("the new administrator was reported twice: %+v", got)
	}
}
