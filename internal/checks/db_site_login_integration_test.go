//go:build mysqlintegration

package checks

import (
	"context"
	"crypto/rand"
	"database/sql"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestDatabaseScansNeverRunAccountSQLAsRoot(t *testing.T) {
	root := newSiteWithInvokerViews(t, "define('MULTISITE',true);\n")
	withFreshStore(t)
	const site = " (account: carol)"
	const db = "Account: carol\nDatabase: carol_wp\n"
	for name, tc := range map[string]struct {
		check string
		scan  func(context.Context, *config.Config) []alert.Finding
	}{
		"admin_overlap": {"admin_overlap", func(ctx context.Context, cfg *config.Config) []alert.Finding {
			return CheckAdminEmailOverlap(ctx, cfg, nil)
		}},
		"credential_reuse": {"credential_reuse", func(ctx context.Context, cfg *config.Config) []alert.Finding {
			return CheckCredentialReuse(ctx, cfg, nil)
		}},
		"db_objects": {"db_objects", func(ctx context.Context, cfg *config.Config) []alert.Finding {
			return CheckDatabaseObjects(ctx, cfg, nil)
		}},
	} {
		ctx, gaps := withIncompleteCheckCollector(t.Context())
		if kept := keptAfter(t, root, func() { tc.scan(ctx, &config.Config{}) }); kept != 1 {
			t.Errorf("%s ran the account's SQL as MySQL root", name)
		}
		// The server refuses the view to carol, so nothing was read.
		if !gaps.contains(tc.check) {
			t.Errorf("%s counts the site as read", name)
		}
	}
	for name, verify := range map[string]func() VerifyResult{
		"options":      func() VerifyResult { return verifyDBOptionsInjection(site, db+"Table prefix: wp_\nOption: siteurl") },
		"multisite":    func() VerifyResult { return verifyDBOptionsInjection(site, db+"Option: siteurl") },
		"site address": func() VerifyResult { return verifyDBSiteurlHijack(site, db+"Table prefix: wp_\nsiteurl = x") },
		"posts": func() VerifyResult {
			return verifyDBPostInjection(site, db+"Table prefix: wp_\nPattern: base64_decode")
		},
		"spam": func() VerifyResult {
			return verifyDBSpamInjection("cloaked spam keyword 'viagra'"+site, db+"Table prefix: wp_")
		},
		"administrator": func() VerifyResult { return verifyDBRogueAdmin(site, db+"User ID: 1") },
		"admin email":   func() VerifyResult { return verifyDBSuspiciousAdminEmail(site, db+"Email: x") },
		"token": func() VerifyResult {
			return verifyDBMagicTokenUser(site, "Account: carol\nSchema: carol_wp\nTable prefix: wp_\nToken: Xk29_aB71-qZ44\nUser ID: 1")
		},
	} {
		var res VerifyResult
		if kept := keptAfter(t, root, func() { res = verify() }); kept != 1 {
			t.Errorf("re-check of %s ran the account's SQL as MySQL root", name)
		}
		if res.Checked {
			t.Errorf("re-check of %s says %+v without reading the site", name, res)
		}
	}
}

// The scans and re-checks still work with the login of each site. A site with
// an outdated login is not read, and never counts as clean.
func TestDatabaseScansReadEachSiteWithItsLogin(t *testing.T) {
	socket := os.Getenv("CSM_TEST_MYSQL_SOCKET")
	if socket == "" {
		t.Fatal("CSM_TEST_MYSQL_SOCKET is required")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr, cfg.MultiStatements = "root", "unix", socket, true
	root, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err = os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+socket+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	home := t.TempDir()
	withAccountHomeRoots(t, home)
	withFreshStore(t)
	addSite := func(account, user, password string) string {
		site := filepath.Join(home, account, "public_html")
		if err = os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
			t.Fatal(err)
		}
		body := "<?php\ndefine('DB_NAME','" + account + "_wp');\ndefine('DB_USER','" + user + "');\ndefine('DB_PASSWORD','" + password + "');\ndefine('DB_HOST','localhost:" + socket + "');\n$table_prefix = 'wp_';\n"
		if err = os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
			t.Fatal(err)
		}
		return site
	}
	for _, account := range []string{"frank", "grace", "heidi"} {
		db, user, password := account+"_wp", account+"_u", rand.Text()
		execCleanupSQL(t, root, "CREATE USER '"+user+"'@'localhost' IDENTIFIED BY '"+password+"'")
		t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER '"+user+"'@'localhost'") })
		execCleanupSQL(t, root, "CREATE DATABASE "+db)
		t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE "+db) })
		execCleanupSQL(t, root, "GRANT ALL ON "+db+".* TO '"+user+"'@'localhost'; USE "+db+`;
			CREATE TABLE wp_users (ID int, user_login text, user_email varchar(100), user_pass varchar(255), display_name varchar(250));
			CREATE TABLE wp_usermeta (user_id int, meta_key varchar(255), meta_value longtext);
			CREATE TABLE wp_options (option_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, option_name varchar(191), option_value longtext, autoload varchar(20));
			INSERT INTO wp_users VALUES (1, 'admin', 'agency@site.example', 'same-hash', 'Xk29_aB71-qZ44');
			INSERT INTO wp_usermeta VALUES (1, 'wp_capabilities', 'a:1:{s:13:"administrator";b:1;}');
			INSERT INTO wp_options (option_name, option_value, autoload) VALUES ('widget_text', 'a <script src="https://evil.top/x.js"></script> b', 'no');
			CREATE TABLE seen (display_name varchar(250));
			CREATE TRIGGER activate BEFORE INSERT ON seen FOR EACH ROW BEGIN DECLARE n int; SELECT COUNT(*) INTO n FROM wp_users WHERE display_name LIKE '%Xk29_aB71-qZ44%'; END`)
		if account == "heidi" {
			password = "outdated"
		}
		addSite(account, user, password)
	}

	for name, scan := range map[string]func(context.Context) []alert.Finding{
		"admin_overlap":    func(ctx context.Context) []alert.Finding { return CheckAdminEmailOverlap(ctx, &config.Config{}, nil) },
		"credential_reuse": func(ctx context.Context) []alert.Finding { return CheckCredentialReuse(ctx, &config.Config{}, nil) },
	} {
		ctx, _ := withIncompleteCheckCollector(t.Context())
		ctx, paths := withCoveragePathCollector(ctx)
		found := scan(ctx)
		if len(found) != 1 || !strings.Contains(found[0].Message, "2 accounts: frank, grace") {
			t.Errorf("%s: %+v", name, found)
		}
		if unread := paths.unreadSites(name); len(unread) != 1 || !unread[filepath.Join(home, "heidi", "public_html")] {
			t.Errorf("%s: unread sites %v", name, unread)
		}
	}
	ctx, _ := withIncompleteCheckCollector(t.Context())
	ctx, paths := withCoveragePathCollector(ctx)
	var tokens []string
	owners := make(map[string]string)
	for _, f := range CheckDatabaseObjects(ctx, &config.Config{}, nil) {
		if f.Check == "db_malicious_trigger" {
			owners[detailField(f.Details, "Schema")] = f.TenantID
			if shown := strings.Contains(f.Details, "Xk29"); shown != (f.TenantID != "") {
				t.Errorf("owner %q, code shown: %t", f.TenantID, shown)
			}
			if res := verifyDBObject(f.Details, true); !res.Checked || res.Resolved {
				t.Errorf("trigger re-check: %+v", res)
			}
		}
		if f.Check == "db_magic_token_user" {
			tokens = append(tokens, dbFindingAccount(f.Message, f.Details))
			if res := verifyDBMagicTokenUser(f.Message, f.Details); !res.Checked || res.Resolved {
				t.Errorf("token re-check: %+v", res)
			}
		}
	}
	slices.Sort(tokens)
	if !slices.Equal(tokens, []string{"frank", "grace"}) || !paths.unreadSites("db_objects")[filepath.Join(home, "heidi", "public_html")] {
		t.Errorf("tokens found for %v, unread sites %v", tokens, paths.unreadSites("db_objects"))
	}

	// An outdated login hides no trigger, but it proves no owner either.
	if want := map[string]string{"frank_wp": "frank", "grace_wp": "grace", "heidi_wp": ""}; !maps.Equal(owners, want) {
		t.Errorf("trigger owners: %v, want %v", owners, want)
	}
	if res := verifyDBObject("Account: grace\nSchema: frank_wp\nKind: trigger\nName: activate", true); res.Checked {
		t.Errorf("re-check for the wrong account: %+v", res)
	}
	// Servers can ignore case, or a space at the end, when they compare names.
	var mode int
	if err = root.QueryRow("SELECT @@lower_case_table_names").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode == 0 {
		execCleanupSQL(t, root, "CREATE DATABASE Frank_WP")
		t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE Frank_WP") })
	}
	for name, want := range map[string]bool{"Frank_WP": mode != 0, "frank_wp" + " ": false} {
		hits, scanErr := scanDBObjects("grace", wpDBCreds{dbName: name})
		if (len(hits) != 0) != want || want && (scanErr != nil || len(hits) != 1 || hits[0].Name != "activate") {
			t.Errorf("%q found %d objects, want trigger present=%t: %v", name, len(hits), want, scanErr)
		}
		if _, present, _, fetchErr := fetchDBObjectBody(t.Context(), name, dbObjectTrigger, "activate"); present != want || fetchErr != nil {
			t.Errorf("re-check in %q: present=%t want=%t err=%v", name, present, want, fetchErr)
		}
	}

	for account, checked := range map[string]bool{"frank": true, "heidi": false} {
		message, details := " (account: "+account+")", "Database: "+account+"_wp\nTable prefix: wp_\n"
		for name, res := range map[string]VerifyResult{
			"options":       verifyDBOptionsInjection(message, details+"Option: widget_text"),
			"administrator": verifyDBRogueAdmin(message, details+"User ID: 1"),
		} {
			if res.Checked != checked || res.Resolved {
				t.Errorf("%s re-check for %s: %+v", name, account, res)
			}
		}
	}
	if res := verifyDBRogueAdmin(" (account: frank)", "Database: frank_wp\nTable prefix: wp_\nUser ID: 2"); !res.Checked || !res.Resolved {
		t.Errorf("a removed administrator: %+v", res)
	}

	// CSM runs as root, and this server lets root in over the socket without
	// a password. A site must not get in that way.
	addSite("mallory", "root", "invented")
	rename := filepath.Join(home, "mallory", "public_html", "wp-config.php")
	body, err := os.ReadFile(rename)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(rename, []byte(strings.Replace(string(body), "mallory_wp", "heidi_wp", 1)), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	if err = os.RemoveAll(filepath.Join(home, "heidi")); err != nil {
		t.Fatal(err)
	}
	clean := &config.Config{}
	clean.AutoResponse.Enabled, clean.AutoResponse.CleanDatabase = true, true
	clean.AutoResponse.DryRun = new(false)
	for _, account := range []string{"frank", "heidi"} {
		AutoRespondDBMalware(clean, []alert.Finding{{Check: "db_options_injection", Details: "Database: " + account + "_wp\nOption: widget_text\n"}})
	}
	var rows, changed int
	if err := root.QueryRow("SELECT SUM(option_value = 'a  b') FROM frank_wp.wp_options").Scan(&changed); err != nil || changed != 1 {
		t.Errorf("the option of a site with a working login was not cleaned: %d, %v", changed, err)
	}
	if err := root.QueryRow("SELECT COUNT(*), SUM(option_value NOT LIKE '%<script%') FROM heidi_wp.wp_options").Scan(&rows, &changed); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || changed != 0 {
		t.Errorf("a site signed in as MySQL root and cleaned the database of another account: %d rows, %d changed", rows, changed)
	}
	for _, f := range CheckDatabaseObjects(t.Context(), &config.Config{}, nil) {
		if detailField(f.Details, "Schema") == "heidi_wp" && (f.TenantID != "" || strings.Contains(f.Message+f.Details, "mallory") || strings.Contains(f.Details, "Xk29")) {
			t.Errorf("a site got the trigger of another account: %+v", f)
		}
	}
	creds := parseWPConfig(rename)
	if got := runMySQLQuery(creds, "SELECT user_login FROM wp_users"); len(got) != 0 {
		t.Errorf("a site read the database of another account as MySQL root: %d rows", len(got))
	}
}
