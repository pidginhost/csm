//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// newCMSServerSite creates the database olga_cms with a login of its own. Same
// server setup as TestDatabaseCleanupStaysInsideTheAccount.
func newCMSServerSite(t *testing.T, schema string) (wpDBCreds, *sql.DB) {
	t.Helper()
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
	execCleanupSQL(t, root, "CREATE USER 'olga_u'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER 'olga_u'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE olga_cms DEFAULT CHARACTER SET utf8mb4")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE olga_cms") })
	execCleanupSQL(t, root, "GRANT ALL ON olga_cms.* TO 'olga_u'@'localhost'; USE olga_cms; "+schema)
	return wpDBCreds{
		dbHost: "localhost:" + socket, dbName: "olga_cms", dbUser: "olga_u", dbPass: password,
		queryCtx: t.Context(), queryState: new(dbQueryState),
	}, root
}

// Only a real server shows which rows a finding's name selects.
func TestFindingNameMatchOnServer(t *testing.T) {
	creds, root := newCMSServerSite(t, `
		CREATE TABLE wp_options (option_name varchar(191) UNIQUE, option_value longtext);
		CREATE TABLE config (name varchar(255) CHARACTER SET ascii, data longblob);`)
	for _, table := range []string{"wp_options", "config"} {
		column := "option_name"
		names := []string{`Vendor\Plugin`, "tab\tname", "line\nname", "lead", " lead", "leader", "lead_er", "misleading"}
		if table == "config" {
			column = "name"
		} else {
			names = append(names, "\u00a0lead\u2003")
		}
		for _, name := range names {
			if _, err := root.Exec("INSERT INTO "+table+" VALUES (?, ?)", name, "value"); err != nil {
				t.Fatal(err)
			}
		}
		for finding, want := range map[string][]string{
			`Vendor\\Plugin`: {`Vendor\Plugin`},
			`tab\tname`:      {"tab\tname"},
			`line\nname`:     {"line\nname"},
			"lead":           {" lead", "lead", "\u00a0lead\u2003"},
			"gone":           nil,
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

// Servers rewrite the text of a trigger before CSM reads it back: MySQL drops
// the backslash of an escaped quote and MariaDB doubles the quote.
func TestAdministratorGrantTriggersOnServer(t *testing.T) {
	_, root := newCMSServerSite(t, `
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
		var body string
		if err := root.QueryRow("SELECT ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = 'olga_cms'").Scan(&body); err != nil {
			t.Fatal(err)
		}
		if got := bodyHasMalwarePattern(body); got != want {
			t.Errorf("malicious = %t, want %t: %s", got, want, body)
		}
		execCleanupSQL(t, root, "DROP TRIGGER grant_role")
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
}
