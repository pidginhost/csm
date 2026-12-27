//go:build mysqlintegration

package checks

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

// newCMSServerSite creates a database with a login of its own. Same server
// setup as TestDatabaseCleanupStaysInsideTheAccount.
func newCMSServerSite(t *testing.T, schema string) (wpDBCreds, *sql.DB) {
	t.Helper()
	return newCMSServerSiteFor(t, "olga", schema)
}

func newCMSServerSiteFor(t *testing.T, account, schema string) (wpDBCreds, *sql.DB) {
	t.Helper()
	user, db := account+"_u", account+"_cms"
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
	root.SetMaxOpenConns(1) // keeps USE in effect
	password := rand.Text()
	execCleanupSQL(t, root, "CREATE USER '"+user+"'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER '"+user+"'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE "+db+" DEFAULT CHARACTER SET utf8mb4")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE "+db) })
	execCleanupSQL(t, root, "GRANT ALL ON "+db+".* TO '"+user+"'@'localhost'; USE "+db+"; "+schema)
	return wpDBCreds{
		dbHost: "localhost:" + socket, dbName: db, dbUser: user, dbPass: password,
		queryCtx: t.Context(), queryState: new(dbQueryState),
	}, root
}

// scanFindsMalicious scans the site's database as the check does and reports
// whether the object of that name is malicious.
func scanFindsMalicious(t *testing.T, creds wpDBCreds, name string) bool {
	t.Helper()
	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err := os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+os.Getenv("CSM_TEST_MYSQL_SOCKET")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	hits, err := scanDBObjects("olga", creds)
	i := slices.IndexFunc(hits, func(h dbObjectFinding) bool { return h.Name == name })
	if err != nil || i < 0 {
		t.Fatalf("%s: %v in %+v", name, err, hits)
	}
	return hits[i].IsMalw
}

// Only a real server shows which rows a finding's name selects.
func TestFindingNameMatchOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		CREATE TABLE wp_options (option_name varchar(191) UNIQUE, option_value longtext);
		CREATE TABLE config (name varchar(255) CHARACTER SET ascii, data longblob);`)
	for _, table := range []string{"wp_options", "config"} {
		column := "option_name"
		names := []string{`Vendor\Plugin`, "tab\tname", "line\nname", "lead", " lead", "leader", "lead_er", "misleading", "leadlead", "lead lead", " lead_%", ` Vendor\Setting`}
		padded := "\u00fcber"
		if table == "config" {
			column = "name"
			padded = "uber" // The config column accepts only ASCII.
		} else {
			names = append(names, "\u00a0lead\u2003", "\u2603lead")
		}
		names = append(names, " "+padded)
		for _, name := range names {
			if _, err := root.Exec("INSERT INTO "+table+" VALUES (?, ?)", name, "value"); err != nil {
				t.Fatal(err)
			}
		}
		for finding, want := range map[string][]string{
			`Vendor\\Plugin`:  {`Vendor\Plugin`},
			`tab\tname`:       {"tab\tname"},
			`line\nname`:      {"line\nname"},
			"lead":            {" lead", "lead", "\u00a0lead\u2003"},
			"lead_%":          {" lead_%"},
			`Vendor\\Setting`: {` Vendor\Setting`},
			padded:            {" " + padded},
			"gone":            nil,
		} {
			match, args := findingNameMatch(column, finding)
			rows, err := runDBVerifyQueryAs(creds, "SELECT "+column+" FROM "+table+" WHERE "+match, args...)
			if err != nil {
				t.Fatalf("%s %q: %v", table, finding, err)
			}
			var got []string
			for _, row := range rows {
				got = append(got, mysqlclient.BatchUnescape(row))
			}
			slices.Sort(got)
			want = slices.DeleteFunc(want, func(name string) bool { return !slices.Contains(names, name) })
			if !slices.Equal(got, want) {
				t.Errorf("%s %q selected %q, want %q", table, finding, got, want)
			}
		}
	}
}

// Servers rewrite the code of a trigger in their catalog: MySQL drops the
// backslash of an escaped quote and MariaDB doubles the quote.
func TestAdministratorGrantTriggersOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		CREATE TABLE wp_usermeta (umeta_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, user_id bigint unsigned, meta_key varchar(255), meta_value longtext);
		CREATE TABLE seen (id bigint unsigned);`)
	single, escaped := `'a:1:{s:13:"administrator";b:1;}'`, `"a:1:{s:13:\"administrator\";b:1;}"`
	for statement, want := range map[string]bool{
		"INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (NEW.id, 'wp_capabilities', " + single + ")":  true,
		"INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (NEW.id, 'wp_capabilities', " + escaped + ")": true,
		"UPDATE wp_usermeta SET meta_key = 'wp_capabilities', meta_value = " + escaped + " WHERE user_id = NEW.id":    true,
		"/*!50000 REPLACE/**/INTO wp_usermeta VALUES (9, NEW.id, 'wp_capabilities', " + single + ") */":               true,
		"UPDATE wp_usermeta SET meta_value = 'a:0:{}' WHERE user_id = NEW.id AND meta_value = " + single:              false,
		"UPDATE wp_usermeta SET meta_value = 'a:0:{}' WHERE user_id = NEW.id AND meta_value = " + escaped:             false,
	} {
		if _, err := root.Exec("CREATE TRIGGER grant_role AFTER INSERT ON seen FOR EACH ROW " + statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		if got := scanFindsMalicious(t, creds, "grant_role"); got != want {
			t.Errorf("malicious = %t, want %t: %s", got, want, statement)
		}
		execCleanupSQL(t, root, "DROP TRIGGER grant_role")
	}
}

// The same bodies as in the unit tests, but as the server stores them.
func TestRoleTriggersOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		CREATE TABLE wp_usermeta (umeta_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, user_id bigint unsigned, meta_key varchar(255), meta_value longtext);`)
	check := func(statement string, want bool) {
		if _, err := root.Exec("CREATE TRIGGER role BEFORE UPDATE ON wp_usermeta FOR EACH ROW " + statement); err != nil {
			t.Errorf("%s: %v", statement, err)
			return
		}
		if got := scanFindsMalicious(t, creds, "role"); got != want {
			t.Errorf("malicious = %t, want %t: %s", got, want, statement)
		}
		execCleanupSQL(t, root, "DROP TRIGGER role")
	}
	for _, statement := range roleCheckBodies() {
		check(statement, false)
	}
	for _, statement := range append(disguisedGrantBodies(), escapedQuoteGrantBodies()...) {
		check(statement, true)
	}
	execCleanupSQL(t, root, "SET sql_mode = 'ANSI_QUOTES'")
	for _, statement := range ansiGrantBodies() {
		check(statement, true)
	}
	execCleanupSQL(t, root, "SET sql_mode = 'NO_BACKSLASH_ESCAPES'")
	check(`BEGIN DECLARE v TEXT DEFAULT 'a:1:{s:13:"administrator";b:1;}'; SET @a = 'x\'; SET NEW.meta_value = v; SET @b = '\'; END`, true)
}

// Each of these bodies really makes a user an administrator.
func TestAdministratorGrantsRunOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		CREATE TABLE wp_users (ID bigint unsigned, user_url text);
		CREATE TABLE wp_postmeta (post_id bigint unsigned, meta_key varchar(255), meta_value longtext);
		CREATE TABLE profile_fields (user_id bigint unsigned, meta_value longtext);
		CREATE TABLE wp_usermeta (umeta_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, user_id bigint unsigned, meta_key varchar(255), meta_value longtext);
		CREATE TABLE seen (id int);
		INSERT INTO wp_users VALUES (5, '');`)
	var version string
	if err := root.QueryRow("SELECT VERSION()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	const role = `a:1:{s:13:"administrator";b:1;}`
	check := func(kind, create, body, fire string) {
		t.Helper()
		execCleanupSQL(t, root, "DELETE FROM wp_usermeta; INSERT INTO wp_usermeta VALUES (1, 5, 'wp_capabilities', '')")
		if _, err := root.Exec(create + body); err != nil {
			t.Errorf("%s: %v", body, err)
			return
		}
		defer execCleanupSQL(t, root, "DROP "+kind+" grant_role")
		if _, err := root.Exec(fire); err != nil {
			t.Errorf("%s: %v", body, err)
		}
		var rows int
		if err := root.QueryRow("SELECT COUNT(*) FROM wp_usermeta WHERE meta_value = ?", role).Scan(&rows); err != nil || rows != 1 {
			t.Errorf("%d administrators, %v: %s", rows, err, body)
		}
		if !scanFindsMalicious(t, creds, "grant_role") {
			t.Errorf("not malicious: %s", body)
		}
		if res := verifyDBObject("Schema: olga_cms\nKind: "+strings.ToLower(kind)+"\nName: grant_role", true); !res.Checked || res.Resolved {
			t.Errorf("re-check %+v: %s", res, body)
		}
	}
	trigger := func(table string) string {
		return "CREATE TRIGGER grant_role AFTER INSERT ON " + table + " FOR EACH ROW "
	}
	for _, body := range foreignRowGrantBodies() {
		if strings.Contains(body, "NEW.user_url") {
			check("TRIGGER", trigger("wp_users"), body, "INSERT INTO wp_users VALUES (5, '"+role+"')")
		} else {
			check("TRIGGER", trigger("wp_postmeta"), body, "INSERT INTO wp_postmeta VALUES (1, 'k', '"+role+"')")
		}
	}
	check("TRIGGER", trigger("profile_fields"), profileRoleCopy, "INSERT INTO profile_fields VALUES (5, '"+role+"')")
	anywhere := append(anywhereGrantBodies(), gluedGrantBodies()...)
	if strings.Contains(version, "MariaDB") {
		anywhere = append(anywhere, mariaDBGrantBodies()...)
	} else {
		anywhere = append(anywhere, mySQLGrantBodies()...)
	}
	for _, body := range anywhere {
		check("TRIGGER", trigger("seen"), body, "INSERT INTO seen VALUES (1)")
		check("PROCEDURE", "CREATE PROCEDURE grant_role() ", body, "CALL grant_role()")
	}
	execCleanupSQL(t, root, "CREATE FUNCTION \u017fysdate() RETURNS TEXT DETERMINISTIC RETURN '"+role+"'")
	check("PROCEDURE", "CREATE PROCEDURE grant_role() ",
		"BEGIN SET @a = 'administrator'; UPDATE wp_usermeta SET meta_value = \u017fysdate(); END", "CALL grant_role()")
	for _, body := range preparedGrantBodies() {
		check("PROCEDURE", "CREATE PROCEDURE grant_role() ", body, "CALL grant_role()")
	}
	if strings.Contains(version, "MariaDB") {
		for _, name := range []string{"regexp_like", "substring ", `"f\x"`, `"f\"`, "`f\\x`", "[f``]]\\x]"} {
			mode := map[byte]string{'"': "ANSI_QUOTES", '`': "NO_BACKSLASH_ESCAPES", '[': "MSSQL"}[name[0]]
			execCleanupSQL(t, root, "SET sql_mode = '"+mode+"'")
			execCleanupSQL(t, root, "CREATE FUNCTION "+name+"(a TEXT, INOUT b TEXT) RETURNS INT DETERMINISTIC BEGIN SET b = a; RETURN 1; END")
			check("TRIGGER", "CREATE TRIGGER grant_role BEFORE UPDATE ON wp_usermeta FOR EACH ROW ",
				"SET @r = "+name+"('"+role+"', NEW.meta_value)", "UPDATE wp_usermeta SET meta_key = 'wp_capabilities', meta_value = 'x'")
			execCleanupSQL(t, root, "DROP FUNCTION "+name)
		}
		execCleanupSQL(t, root, "SET sql_mode = 'MSSQL'")
		check("TRIGGER", "CREATE TRIGGER grant_role BEFORE UPDATE ON wp_usermeta FOR EACH ROW ",
			"SET NEW.[meta_value] = '"+role+"'", "UPDATE wp_usermeta SET meta_key = 'wp_capabilities', meta_value = 'x'")
		for _, body := range mssqlGrantBodies() {
			check("PROCEDURE", "CREATE PROCEDURE grant_role() ", body, "CALL grant_role()")
		}
		for _, body := range mssqlQuietBodies() {
			execCleanupSQL(t, root, "CREATE PROCEDURE grant_role() "+body)
			if scanFindsMalicious(t, creds, "grant_role") {
				t.Errorf("harmless body malicious: %s", body)
			}
			execCleanupSQL(t, root, "DROP PROCEDURE grant_role")
		}
	}
}

func TestCMSContentFiltersOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		CREATE TABLE config (collection varchar(255) DEFAULT '', name varchar(255), data longblob);
		CREATE TABLE oc_product_description (product_id int, language_id int, description text);`)
	drupal := drupalCreds{ctx: creds.queryCtx, dbName: creds.dbName, dbUser: creds.dbUser, dbPass: creds.dbPass, dbHost: creds.dbHost, queryState: creds.queryState}
	for name, data := range map[string]string{
		"lower":  `<script src="http://198.51.100.7/a.js"></script>`,
		"upper":  `<SCRIPT SRC="http://198.51.100.7/a.js"></SCRIPT>`,
		"binary": "\x00\xff\xfe EVAL(atob('x'))",
		"clean":  "<b>Hello</b>",
	} {
		if _, err := root.Exec("INSERT INTO config (name, data) VALUES (?, ?)", name, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if got := scanDrupalConfig("olga", drupal); len(got) != 3 || creds.queryState.failed {
		t.Errorf("Drupal config findings (failed=%t): %+v", creds.queryState.failed, got)
	}

	shop := opencartCreds{ctx: creds.queryCtx, dbName: creds.dbName, dbUser: creds.dbUser, dbPass: creds.dbPass, dbHost: creds.dbHost, dbPrefix: "oc_", queryState: creds.queryState}
	for id, description := range map[int]string{
		1: openCartEncodedLoader,
		2: strings.Replace(openCartEncodedLoader, "script", "SCRIPT", 1),
		3: "&#X3C;Script src=&quot;http://198.51.100.7/a.js&quot;>&lt;/script&gt;",
		4: "A description with an apostrophe &#039; and a &lt;b&gt;subscription&lt;/b&gt;",
	} {
		if _, err := root.Exec("INSERT INTO oc_product_description VALUES (?, 2, ?)", id, description); err != nil {
			t.Fatal(err)
		}
	}
	if got := scanOpenCartContentTable("olga", shop, "product_description", "description"); len(got) != 3 || creds.queryState.failed {
		t.Errorf("OpenCart findings (failed=%t): %+v", creds.queryState.failed, got)
	}

	// More ordinary rows with references than the row limit, and rows that make
	// a careless regular expression fail the whole query.
	execCleanupSQL(t, root, "DELETE FROM oc_product_description; ALTER TABLE oc_product_description MODIFY description mediumtext")
	ordinary := `It&#039;s &#8217;new&#8217;, write to &#115;ales&#64;example.com &lt;b&gt;now&lt;/b&gt;`
	loader := ` src="http://198.51.100.7/a.js"></script>`
	bodies := slices.Repeat([]string{ordinary}, cmsScanRowLimit+50)
	hostile := []string{
		"&#101;&#" + strings.Repeat("0", 200000), "&#101;" + strings.Repeat("e", 29000), "&#101;" + strings.Repeat("e", 2000000),
		"&#101;" + strings.Repeat("&#0", 9000), "&#101;" + strings.Repeat("gist.githubusercontent.co", 1150),
		"&#101;" + strings.Repeat("&#00000000", 2900), "&#101;" + strings.Repeat("&#101;", 4900), "&#101;" + strings.Repeat("&lt;", 7400),
	}
	bodies = append(bodies, hostile...)
	encoded := []string{
		"&#0060;script" + loader, "&#000000000000000000060;script" + loader, "&#x0000000000000003C;script" + loader,
		"&lt;&#115;cript" + loader, "<s&#X43;ript" + loader, "&#101;val(1)", "https://pastebin&#46;com/raw/x",
		strings.Repeat("e", 100000) + "&#0060;script" + loader,
	}
	for i, body := range append(bodies, encoded...) {
		if _, err := root.Exec("INSERT INTO oc_product_description VALUES (?, 1, ?)", i, body); err != nil {
			t.Fatal(err)
		}
	}
	if got := scanOpenCartContentTable("olga", shop, "product_description", "description"); len(got) != len(encoded) || creds.queryState.failed {
		t.Errorf("OpenCart findings = %d, want %d (failures %v)", len(got), len(encoded), creds.queryState.failures)
	}

	// Long rows with an embedded image must not keep an injected row out of the
	// scan, not even when only CSM itself can judge them.
	image := `<img src="data:image/png;base64,` + strings.Repeat("iVBORw0KGgo", 3000) + `">`
	injected := []string{"<script" + loader, "&#0060;script" + loader}
	for cover, complete := range map[string]bool{"<p>It&#39;s &#x27;new&#x27; &#8217;</p>" + image: true, "<p>sales&#64;example.com</p>" + image: false} {
		execCleanupSQL(t, root, "DELETE FROM oc_product_description")
		for i, body := range append(slices.Repeat([]string{cover}, cmsScanRowLimit+1), injected...) {
			if _, err := root.Exec("INSERT INTO oc_product_description VALUES (?, 1, ?)", i, body); err != nil {
				t.Fatal(err)
			}
		}
		*creds.queryState = dbQueryState{}
		if got := scanOpenCartContentTable("olga", shop, "product_description", "description"); len(got) != len(injected) || creds.queryState.failed == complete {
			t.Errorf("OpenCart findings behind %.40q = %d, want %d (incomplete %t, failures %v)", cover, len(got), len(injected), creds.queryState.failed, creds.queryState.failures)
		}
	}
}

// The tables use different collations, as on networks upgraded over the years.
func TestSuperAdminQueriesOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		SET sql_mode = '';
		CREATE TABLE ms_users (ID bigint, user_login varchar(60), user_pass varchar(255), user_email varchar(100), user_registered datetime) COLLATE utf8mb4_unicode_ci;
		CREATE TABLE ms_usermeta (user_id bigint, meta_key varchar(255), meta_value longtext) COLLATE utf8mb4_unicode_ci;
		CREATE TABLE ms_sitemeta (site_id bigint, meta_key varchar(255), meta_value longtext) CHARACTER SET latin1;
		INSERT INTO ms_users VALUES
			(1, 'owner', 'h1', 'owner@example.com', '2019-01-01'),
			(2, 'netadmin', 'h2', 'net@mailinator.example', NOW()),
			(3, 'NetAdmin2', 'h3', 'three@example.com', NOW()),
			(4, 'both', 'h4', 'both@example.com', NOW()),
			(5, 'admin', 'h5', 'five@example.com', NOW()),
			(6, 'undated', 'h6', 'six@example.com', '0000-00-00'),
			(7, 'blogger', 'h7', 'seven@example.com', NOW());
		INSERT INTO ms_usermeta VALUES
			(1, 'ms_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(4, 'ms_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(2, 'ms_capabilities', 'a:1:{s:10:"subscriber";b:1;}'),
			(7, 'ms_2_capabilities', 'a:1:{s:13:"administrator";b:1;}');
		INSERT INTO ms_sitemeta VALUES
			(1, 'site_name', 's:5:"admin";'),
			(1, 'site_admins', 'a:5:{i:0;s:5:"owner";i:1;s:8:"netadmin";i:2;s:9:"netadmin2";i:3;s:4:"both";i:4;s:7:"undated";}');`)
	creds.tablePrefix, creds.multisite = "ms_", true
	var got []string
	for _, f := range checkWPUsers("olga", creds, "ms_") {
		got = append(got, "main "+f.Check+" "+detailField(f.Details, "Login"))
	}
	for _, f := range checkWPSuperAdmins("olga", creds, "ms_") {
		got = append(got, f.Check+" "+detailField(f.Details, "Login"))
	}
	want := []string{
		"main db_rogue_admin both", "db_rogue_admin undated",
		"db_rogue_admin netadmin", "db_suspicious_admin_email netadmin",
	}
	if !slices.Equal(got, want) || creds.queryState.failed {
		t.Errorf("findings (failures %v):\n%q\nwant\n%q", creds.queryState.failures, got, want)
	}
	for id, want := range map[string]bool{"2": true, "3": false, "4": true, "5": false, "7": false} {
		if listed, err := verifyWPSuperAdmin(creds, "u.ID", id); err != nil || listed != want {
			t.Errorf("user %s: super admin %t, %v", id, listed, err)
		}
	}
	if listed, err := verifyWPSuperAdmin(creds, "LOWER(u.user_email)", "net@mailinator.example"); err != nil || !listed {
		t.Errorf("email: super admin %t, %v", listed, err)
	}
	for column, want := range map[string][]string{
		"u.user_pass": {"h2", "h6"}, "LOWER(u.user_email)": {"net@mailinator.example", "six@example.com"},
	} {
		rows, err := mysqlclient.PerAccountQuery(t.Context(), creds.siteLogin(), wpSuperAdminQuery("ms_", column))
		slices.Sort(rows)
		if err != nil || !slices.Equal(rows, want) {
			t.Errorf("%s: %q, %v", column, rows, err)
		}
	}
	// Correcting the case of the third login gives an existing user network
	// rights. Losing a main site role does not change the first user's rights.
	creds.queryCtx = context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
	checkWPSuperAdmins("olga", creds, "ms_")
	execCleanupSQL(t, root, "UPDATE ms_users SET user_login = 'netadmin2', user_registered = '2019-01-01' WHERE ID = 3; DELETE FROM ms_usermeta WHERE user_id = 1")
	var added []string
	for _, f := range checkWPSuperAdmins("olga", creds, "ms_") {
		if f.Check == "db_rogue_admin" && f.DedupKey != "" {
			added = append(added, detailField(f.Details, "User ID"))
		}
	}
	if !slices.Equal(added, []string{"3"}) {
		t.Errorf("new network administrators = %v, want only user 3", added)
	}
	if _, err := root.Exec("DROP TABLE ms_sitemeta"); err != nil {
		t.Fatal(err)
	}
	checkWPSuperAdmins("olga", creds, "ms_")
	if !creds.queryState.failed || creds.queryState.halted {
		t.Errorf("missing table: %+v", creds.queryState)
	}
}

// Only a real server shows which roles the pattern selects, and how the
// sign-up setting reads back from the text column it is stored in.
func TestBlogAdminQueriesOnServer(t *testing.T) {
	creds, root := newCMSServerSiteFor(t, "nina", `
		SET sql_mode = '';
		CREATE TABLE ms_users (ID bigint, user_login varchar(60), user_pass varchar(255), user_email varchar(100), user_registered datetime) COLLATE utf8mb4_unicode_ci;
		CREATE TABLE ms_usermeta (user_id bigint, meta_key varchar(255), meta_value longtext, KEY meta_key (meta_key(191))) COLLATE utf8mb4_unicode_ci;
		CREATE TABLE ms_sitemeta (site_id bigint, meta_key varchar(255), meta_value longtext) CHARACTER SET latin1;
		INSERT INTO ms_users VALUES (1, 'owner', '', 'owner@example.com', '2019-01-01'), (2, 'editor', '', 'two@example.com', '2020-01-01');
		INSERT INTO ms_usermeta VALUES
			(1, 'ms_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(2, 'ms_2_capabilities', 'a:1:{s:13:"administrator";b:1;}');
		INSERT INTO ms_sitemeta VALUES (1, 'site_admins', 'a:2:{i:0;s:5:"owner";i:1;s:5:"super";}'), (1, 'registration', 'none');`)
	creds.multisite = true
	ctx := context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
	scan := func() (got []string, findings []alert.Finding) {
		scanCtx, gaps := withIncompleteCheckCollector(ctx)
		creds.queryCtx, creds.queryState = scanCtx, new(dbQueryState)
		for _, f := range checkWPBlogAdmins("nina", creds, "ms_") {
			got = append(got, fmt.Sprintf("%v %s", f.Severity, detailField(f.Details, "User ID")))
			findings = append(findings, f)
		}
		if gaps.contains("db_content") {
			got = append(got, "incomplete")
		}
		return got, findings
	}
	expect := func(name string, want ...string) []alert.Finding {
		t.Helper()
		got, findings := scan()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q (failures %v)", name, got, want, creds.queryState.failures)
		}
		return findings
	}
	expect("first run")
	execCleanupSQL(t, root, `
		INSERT INTO ms_users VALUES
			(3, 'recent', '', 'three@example.com', NOW()),
			(4, 'dated', '', 'four@example.com', '2019-01-01'),
			(5, 'super', '', 'five@example.com', NOW()),
			(6, 'shop', '', 'six@example.com', NOW()),
			(7, 'writer', '', 'seven@example.com', NOW()),
			(8, 'suffix', '', 'eight@example.com', NOW());
		INSERT INTO ms_usermeta VALUES
			(3, 'ms_3_capabilities', 'a:1:{s:13:"administrator";b:1;}'), (3, 'ms_12_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(4, 'ms_4500_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(5, 'ms_3_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(6, 'ms_shop_capabilities', 'a:1:{s:13:"administrator";b:1;}'), (6, 'msx3_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
			(7, 'ms_3_capabilities', 'a:1:{s:6:"author";b:1;}'),
			(8, 'ms_3_capabilities_old', 'a:1:{s:13:"administrator";b:1;}');`)
	findings := expect("new administrators", "CRITICAL 3", "HIGH 4")
	expect("again")
	// Blog 1 uses the unnumbered key. Padded numbers and keys for
	// differently cased prefixes do not name a blog of this install.
	execCleanupSQL(t, root, `INSERT INTO ms_usermeta VALUES
		(6, 'ms_1_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
		(7, 'ms_02_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
		(8, 'MS_2_capabilities', 'a:1:{s:13:"administrator";b:1;}')`)
	expect("unrelated role keys")
	execCleanupSQL(t, root, `INSERT INTO ms_usermeta VALUES
		(6, 'ms_3_capabilities', 'a:1:{s:18:"shop_administrator";b:1;}'),
		(7, 'ms_18446744073709551616_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
		(8, 'ms_100000000000000000000_capabilities', 'a:1:{s:13:"administrator";b:1;}')`)
	expect("custom role and out-of-range blog IDs")
	execCleanupSQL(t, root, `INSERT INTO ms_users VALUES (10, 'staff', '', 'staff@example.com', '2019-01-01');
		INSERT INTO ms_usermeta VALUES
		(10, 'ms_18446744073709551615_capabilities', 'a:2:{s:6:"editor";b:1;s:13:"administrator";b:1;}')`)
	expect("multiple roles on the largest blog ID", "HIGH 10")
	// The same server under another name.
	host := creds.dbHost
	creds.dbHost = strings.Replace(host, ":/", ":/./", 1)
	execCleanupSQL(t, root, `INSERT INTO ms_users VALUES (9, 'respelled', '', 'nine@example.com', NOW());
		INSERT INTO ms_usermeta VALUES (9, 'ms_2_capabilities', 'a:1:{s:13:"administrator";b:1;}')`)
	expect("host spelled differently", "CRITICAL 9")
	creds.dbHost = host
	expect("host changed back")
	site := creds
	site.tablePrefix = "ms_"
	for id, want := range map[string]bool{"3": true, "4": true, "6": false, "7": false, "8": false, "10": true} {
		if listed, err := verifyWPBlogAdmin(site, id); err != nil || listed != want {
			t.Errorf("user %s: blog administrator %t, %v", id, listed, err)
		}
	}
	if len(findings) == 2 && detailField(findings[0].Details, "Login") != "recent" {
		t.Errorf("details: %q", findings[0].Details)
	}

	add := "INSERT INTO ms_users VALUES (%d, 'late', '', 'late@example.com', '2019-01-01'); INSERT INTO ms_usermeta VALUES (%[1]d, 'ms_2_capabilities', 'a:1:{s:13:\"administrator\";b:1;}')"
	for i, tc := range []struct {
		name, sql string
		want      []string
	}{
		{"opened", "UPDATE ms_sitemeta SET meta_value = 'all' WHERE meta_key = 'registration'", []string{"HIGH 20", "WARNING "}},
		{"still open", "UPDATE ms_sitemeta SET meta_value = 'blog' WHERE meta_key = 'registration'", nil},
		{"closed again", "UPDATE ms_sitemeta SET meta_value = 'none' WHERE meta_key = 'registration'", nil},
		{"closed", "DO 1", []string{"HIGH 23"}},
		{"second network open", "INSERT INTO ms_sitemeta VALUES (2, 'registration', 'user')", []string{"HIGH 24", "WARNING "}},
		{"open and missing value", "UPDATE ms_sitemeta SET meta_value = NULL WHERE site_id = 1 AND meta_key = 'registration'", []string{"incomplete"}},
		{"both closed", "UPDATE ms_sitemeta SET meta_value = 'none' WHERE meta_key = 'registration'", nil},
		{"unknown value", "UPDATE ms_sitemeta SET meta_value = 'None' WHERE meta_key = 'registration'", []string{"HIGH 27", "WARNING ", "incomplete"}},
		{"no value", "UPDATE ms_sitemeta SET meta_value = NULL WHERE meta_key = 'registration'", []string{"incomplete"}},
		{"no row", "DELETE FROM ms_sitemeta WHERE meta_key = 'registration'", []string{"incomplete"}},
		{"no table", "DROP TABLE ms_sitemeta", []string{"incomplete"}},
	} {
		execCleanupSQL(t, root, tc.sql+"; "+fmt.Sprintf(add, 20+i))
		expect(tc.name, tc.want...)
	}
	if creds.queryState.halted {
		t.Errorf("a missing table stops the scan: %+v", creds.queryState)
	}
}
