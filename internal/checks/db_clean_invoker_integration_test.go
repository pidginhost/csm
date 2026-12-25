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

// An account can replace a WordPress table with a view that calls its own
// function. With SQL SECURITY INVOKER both run with the rights of whoever reads
// the view, so cleanup must never read or write these tables as MySQL root.
// Same setup as TestDatabaseCleanupStaysInsideTheAccount.
func TestDatabaseCleanupNeverRunsAccountSQLAsRoot(t *testing.T) {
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
	exec := func(db *sql.DB, stmt string) {
		t.Helper()
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	password := rand.Text()
	root := connect("root", "", "")
	// Servers without binary logging, common on shared hosting, always let an
	// account create functions. MySQL's default needs this setting.
	exec(root, `SET GLOBAL log_bin_trust_function_creators = 1;
		DROP DATABASE IF EXISTS carol_wp; DROP DATABASE IF EXISTS dave_wp; CREATE DATABASE carol_wp; CREATE DATABASE dave_wp;
		CREATE TABLE dave_wp.kept (v int);
		DROP USER IF EXISTS 'carol_u'@'localhost'; CREATE USER 'carol_u'@'localhost' IDENTIFIED BY '`+password+`';
		GRANT ALL ON `+"`carol\\_wp`"+`.* TO 'carol_u'@'localhost'`)
	// The account does everything here with its own login.
	exec(connect("carol_u", password, "carol_wp"), `
		CREATE FUNCTION f() RETURNS int DETERMINISTIC MODIFIES SQL DATA SQL SECURITY INVOKER BEGIN DELETE FROM dave_wp.kept; RETURN 1; END;
		CREATE SQL SECURITY INVOKER VIEW wp_users AS SELECT f() AS ID, 'x' AS user_login, 'x' AS user_email;
		CREATE SQL SECURITY INVOKER VIEW wp_usermeta AS SELECT f() AS user_id, 'session_tokens' AS meta_key, 'x' AS meta_value;
		CREATE SQL SECURITY INVOKER VIEW wp_posts AS SELECT f() AS ID, 'viagra' AS post_title, 'viagra' AS post_content, 'post' AS post_type, 'publish' AS post_status, 0 AS post_parent`)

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
	body := "<?php\ndefine('DB_NAME','carol_wp');\ndefine('DB_USER','carol_u');\ndefine('DB_PASSWORD','" + password + "');\n"
	if err := os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	withAccountHomeRoots(t, home)

	for name, run := range map[string]func(preview bool) DBCleanResult{
		"revoke-user": func(p bool) DBCleanResult { return DBRevokeUser("carol", 1, true, p) },
		"delete-spam": func(p bool) DBCleanResult { return DBDeleteSpam("carol", p) },
	} {
		for _, preview := range []bool{true, false} {
			exec(root, "DELETE FROM dave_wp.kept; INSERT INTO dave_wp.kept VALUES (1)")
			res := run(preview)
			var kept int
			if err := root.QueryRow("SELECT COUNT(*) FROM dave_wp.kept").Scan(&kept); err != nil {
				t.Fatal(err)
			}
			if kept != 1 || res.Success {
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
	defer func() { _ = root.Close() }()
	password := rand.Text()
	if _, err = root.Exec(`SET GLOBAL log_bin_trust_function_creators = 1;
		DROP DATABASE IF EXISTS erin_wp; CREATE DATABASE erin_wp; USE erin_wp; CREATE TABLE t (v int);
		CREATE TRIGGER o_trigger BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1;
		CREATE EVENT o_event ON SCHEDULE EVERY 1 YEAR DO DELETE FROM t;
		CREATE PROCEDURE o_procedure() DELETE FROM t;
		CREATE FUNCTION o_function() RETURNS int DETERMINISTIC RETURN 1;
		DROP USER IF EXISTS 'erin_u'@'localhost'; CREATE USER 'erin_u'@'localhost' IDENTIFIED BY '` + password + `';
		GRANT ALL ON ` + "`erin\\_wp`" + `.* TO 'erin_u'@'localhost'`); err != nil {
		t.Fatal(err)
	}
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
