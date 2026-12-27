//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

func execCleanupSQL(t *testing.T, db *sql.DB, stmt string) {
	t.Helper()
	if _, err := db.Exec(stmt); err != nil {
		t.Fatal(err)
	}
}

// An account can replace a WordPress table with a view that calls its own
// function. With SQL SECURITY INVOKER both run with the rights of whoever reads
// the view, so CSM must never read or write these tables as MySQL root.
// This sets up such a site for the account carol, and dave_wp.kept with one
// row that only MySQL root and dave may delete. Same server setup as
// TestDatabaseCleanupStaysInsideTheAccount.
func newSiteWithInvokerViews(t *testing.T, config string) *sql.DB {
	t.Helper()
	socket := os.Getenv("CSM_TEST_MYSQL_SOCKET")
	if socket == "" {
		t.Fatal("CSM_TEST_MYSQL_SOCKET is required")
	}
	connect := func(user, password, schema string) *sql.DB {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName, cfg.MultiStatements = user, password, "unix", socket, schema, true
		db, err := sql.Open("mysql", cfg.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	password := rand.Text()
	root := connect("root", "", "")
	execCleanupSQL(t, root, "CREATE USER 'carol_u'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER 'carol_u'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE carol_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE carol_wp") })
	execCleanupSQL(t, root, "CREATE DATABASE dave_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE dave_wp") })
	execCleanupSQL(t, root, "CREATE TABLE dave_wp.kept (v int)")
	execCleanupSQL(t, root, "GRANT ALL ON `carol\\_wp`.* TO 'carol_u'@'localhost'")
	account := connect("carol_u", password, "carol_wp")
	// MySQL with binary logging can require this setting for an account
	// to create a function. Restore it even if setup fails.
	var logging, trust bool
	if err := root.QueryRow("SELECT @@GLOBAL.log_bin, @@GLOBAL.log_bin_trust_function_creators").Scan(&logging, &trust); err != nil {
		t.Fatal(err)
	}
	if logging && !trust {
		execCleanupSQL(t, root, "SET GLOBAL log_bin_trust_function_creators = 1")
		t.Cleanup(func() { execCleanupSQL(t, root, "SET GLOBAL log_bin_trust_function_creators = 0") })
	}
	execCleanupSQL(t, account, `
		CREATE FUNCTION f() RETURNS int DETERMINISTIC MODIFIES SQL DATA SQL SECURITY INVOKER BEGIN DELETE FROM dave_wp.kept; RETURN 1; END;
		CREATE SQL SECURITY INVOKER VIEW wp_users AS SELECT f() AS ID, 'x' AS user_login, 'x' AS user_email, 'x' AS user_pass, CONCAT('x', f()) AS display_name;
		CREATE SQL SECURITY INVOKER VIEW wp_usermeta AS SELECT f() AS user_id, 'session_tokens' AS meta_key, 'x' AS meta_value UNION ALL SELECT f(), 'wp_capabilities', 'administrator';
		CREATE SQL SECURITY INVOKER VIEW wp_options AS SELECT CONCAT('x', f()) AS option_value, 'siteurl' AS option_name;
		CREATE SQL SECURITY INVOKER VIEW wp_blogs AS SELECT f() + 1 AS blog_id, 0 AS archived, 0 AS deleted, 0 AS spam;
		CREATE SQL SECURITY INVOKER VIEW wp_posts AS SELECT f() AS ID, 'viagra' AS post_title, CONCAT('viagra', f()) AS post_content, CONCAT('viagra', f()) AS post_content_filtered, 'post' AS post_type, 'publish' AS post_status, 0 AS post_parent;
		CREATE TABLE seen (display_name varchar(250));
		CREATE TRIGGER activate BEFORE INSERT ON seen FOR EACH ROW BEGIN DECLARE n int; SELECT COUNT(*) INTO n FROM seen WHERE display_name LIKE '%Xk29_aB71-qZ44%'; END`)

	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err := os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+socket+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	home := t.TempDir()
	site := filepath.Join(home, "carol", "public_html")
	if err := os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
		t.Fatal(err)
	}
	body := "<?php\ndefine('DB_NAME','carol_wp');\ndefine('DB_USER','carol_u');\ndefine('DB_PASSWORD','" + password + "');\ndefine('DB_HOST','localhost:" + socket + "');\n$table_prefix = 'wp_';\n" + config
	if err := os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	withAccountHomeRoots(t, home)
	return root
}

// keptAfter runs one action of CSM and counts the rows dave has left.
func keptAfter(t *testing.T, root *sql.DB, run func()) int {
	t.Helper()
	execCleanupSQL(t, root, "DELETE FROM dave_wp.kept; INSERT INTO dave_wp.kept VALUES (1)")
	run()
	var kept int
	if err := root.QueryRow("SELECT COUNT(*) FROM dave_wp.kept").Scan(&kept); err != nil {
		t.Fatal(err)
	}
	return kept
}

func TestDatabaseCleanupNeverRunsAccountSQLAsRoot(t *testing.T) {
	root := newSiteWithInvokerViews(t, "")
	for name, run := range map[string]func(preview bool) DBCleanResult{
		"revoke-user": func(p bool) DBCleanResult { return DBRevokeUser("carol", 1, true, p) },
		"delete-spam": func(p bool) DBCleanResult { return DBDeleteSpam("carol", p) },
	} {
		for _, preview := range []bool{true, false} {
			var res DBCleanResult
			kept := keptAfter(t, root, func() { res = run(preview) })
			if kept != 1 || res.Success || res.Database != "carol_wp" {
				t.Errorf("%s, preview %v: other account kept %d rows, success %v: %s", name, preview, kept, res.Success, res.Message)
			}
		}
	}
}

// MySQL 8 refuses a site's login when it drops an object an administrator
// defined, and hides the definition of a routine from it.
func TestDropObjectDefinedByAdministrator(t *testing.T) {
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
	password := rand.Text()
	execCleanupSQL(t, root, "CREATE USER 'erin_u'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER 'erin_u'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE erin_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE erin_wp") })
	execCleanupSQL(t, root, `USE erin_wp; CREATE TABLE t (v int);
		CREATE TRIGGER o_trigger BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1;
		CREATE EVENT o_event ON SCHEDULE EVERY 1 YEAR DO DELETE FROM t;
		CREATE PROCEDURE o_procedure() DELETE FROM t;
		CREATE FUNCTION o_function() RETURNS int DETERMINISTIC RETURN 1;
		GRANT ALL ON `+"`erin\\_wp`"+`.* TO 'erin_u'@'localhost'`)
	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err = os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+socket+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	store := withDBObjectsTempStore(t)
	home := t.TempDir()
	site := filepath.Join(home, "erin", "public_html")
	if err = os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
		t.Fatal(err)
	}
	body := "<?php\ndefine('DB_NAME','erin_wp');\ndefine('DB_USER','erin_u');\ndefine('DB_PASSWORD','" + password + "');\n"
	if err = os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	withAccountHomeRoots(t, home)
	for _, kind := range []string{"trigger", "event", "procedure", "function"} {
		if res := DBDropObject("erin", "erin_wp", kind, "o_"+kind, false); !res.Success {
			t.Errorf("%s: %s", kind, res.Message)
		}
	}
	var left int
	if err = root.QueryRow(`SELECT (SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='erin_wp')
		+ (SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='erin_wp')
		+ (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='erin_wp')`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	backups, keys, err := store.ListDBObjectBackupsAll()
	if err != nil || left != 0 || len(backups) != 4 {
		t.Fatalf("%d objects left, %d backups, %v", left, len(backups), err)
	}
	for i, key := range keys {
		if res := RestoreDBObjectBackup(key); !res.Success {
			t.Errorf("restore %s: %s", backups[i].Kind, res.Message)
		}
	}
}

// A restored object keeps the sql_mode and time zone it was created with.
func TestRestoreKeepsObjectSession(t *testing.T) {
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
	password := rand.Text()
	execCleanupSQL(t, root, "CREATE USER 'fay_u'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER 'fay_u'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE fay_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE fay_wp") })
	execCleanupSQL(t, root, `USE fay_wp; CREATE TABLE t (v int);
		SET SESSION sql_mode='ANSI_QUOTES', time_zone='+05:00';
		CREATE TRIGGER o_trigger BEFORE INSERT ON "t" FOR EACH ROW SET NEW."v" = 1;
		CREATE EVENT o_event ON SCHEDULE EVERY 1 YEAR DO DELETE FROM "t";
		CREATE PROCEDURE o_procedure() SELECT "v" FROM "t";
		SET SESSION sql_mode='', time_zone='SYSTEM';
		CREATE FUNCTION o_function() RETURNS int DETERMINISTIC RETURN 1;
		GRANT ALL ON `+"`fay\\_wp`"+`.* TO 'fay_u'@'localhost'`)
	sessions := func() string {
		t.Helper()
		var got string
		if scanErr := root.QueryRow(`SELECT CONCAT_WS('|',
			(SELECT CONCAT(TRIGGER_NAME, ' ', SQL_MODE) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='fay_wp'),
			(SELECT CONCAT(EVENT_NAME, ' ', SQL_MODE, ' ', TIME_ZONE) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='fay_wp'),
			(SELECT GROUP_CONCAT(ROUTINE_NAME, ' ', SQL_MODE ORDER BY ROUTINE_NAME) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='fay_wp'))`).Scan(&got); scanErr != nil {
			t.Fatal(scanErr)
		}
		return got
	}
	want := sessions()
	if want != "o_trigger ANSI_QUOTES|o_event ANSI_QUOTES +05:00|o_function ,o_procedure ANSI_QUOTES" {
		t.Fatalf("setup: %q", want)
	}
	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err = os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+socket+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	store := withDBObjectsTempStore(t)
	home := t.TempDir()
	site := filepath.Join(home, "fay", "public_html")
	if err = os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
		t.Fatal(err)
	}
	body := "<?php\ndefine('DB_NAME','fay_wp');\ndefine('DB_USER','fay_u');\ndefine('DB_PASSWORD','" + password + "');\n"
	if err = os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	withAccountHomeRoots(t, home)
	for _, kind := range []string{"trigger", "event", "procedure", "function"} {
		if res := DBDropObject("fay", "fay_wp", kind, "o_"+kind, false); !res.Success {
			t.Errorf("%s: %s", kind, res.Message)
		}
	}
	backups, keys, err := store.ListDBObjectBackupsAll()
	if err != nil || len(backups) != 4 {
		t.Fatalf("%d backups, %v", len(backups), err)
	}
	for i, key := range keys {
		if res := RestoreDBObjectBackup(key); !res.Success {
			t.Errorf("restore %s: %s", backups[i].Kind, res.Message)
		}
	}
	if got := sessions(); got != want {
		t.Errorf("after the restore %q, want %q", got, want)
	}
}
