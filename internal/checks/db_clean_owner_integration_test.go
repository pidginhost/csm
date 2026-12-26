//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// Run as root against a disposable MariaDB or MySQL server where root logs in
// over the socket, with CSM_TEST_MYSQL_SOCKET set. The server decides which
// logins and grants are real, so a mock cannot prove these cases.
func TestDatabaseCleanupStaysInsideTheAccount(t *testing.T) {
	socket := os.Getenv("CSM_TEST_MYSQL_SOCKET")
	if socket == "" {
		t.Fatal("CSM_TEST_MYSQL_SOCKET is required")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr, cfg.MultiStatements = "root", "unix", socket, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	exec := func(stmt string) {
		t.Helper()
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	const script = `<script src="https://evil.top/x.js"></script>`
	reset := func() {
		t.Helper()
		for _, name := range []string{"alice_wp", "bob_wp"} {
			exec("DROP DATABASE IF EXISTS " + name + "; CREATE DATABASE " + name + "; USE " + name + `;
				CREATE TABLE wp_options (option_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, option_name varchar(191), option_value longtext, autoload varchar(20));
				CREATE TABLE wp_users (ID int, user_login varchar(60), user_email varchar(100));
				CREATE TABLE wp_usermeta (user_id int, meta_key varchar(255), meta_value longtext);
				CREATE TABLE wp_posts (ID int, post_title text, post_content text, post_type varchar(20), post_status varchar(20), post_parent int);
				CREATE TABLE wp_postmeta (post_id int, meta_key varchar(255));
				INSERT INTO wp_options (option_name, option_value, autoload) VALUES ('widget_text', 'a ` + script + ` b', 'no');
				INSERT INTO wp_users VALUES (1, 'admin', 'admin@example.com');
				INSERT INTO wp_usermeta VALUES (1, 'session_tokens', 'live');
				INSERT INTO wp_posts VALUES (7, 'buy viagra', 'buy viagra online', 'post', 'publish', 0);
				CREATE TRIGGER trg BEFORE INSERT ON wp_users FOR EACH ROW SET NEW.ID = NEW.ID;`)
		}
	}
	owner, reader := rand.Text(), rand.Text()
	exec(`DROP USER IF EXISTS 'alice_u'@'localhost', 'alice_read'@'localhost', 'alice_open'@'localhost';
		CREATE USER 'alice_u'@'localhost' IDENTIFIED BY '` + owner + `';
		GRANT ALL ON ` + "`alice\\_%`" + `.* TO 'alice_u'@'localhost';
		CREATE USER 'alice_read'@'localhost' IDENTIFIED BY '` + reader + `';
		GRANT SELECT ON bob_wp.* TO 'alice_read'@'localhost';
		CREATE USER 'alice_open'@'localhost' IDENTIFIED BY '';
		GRANT ALL ON bob_wp.* TO 'alice_open'@'localhost'`)

	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err := os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+socket+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	withDBObjectsTempStore(t)

	home := t.TempDir()
	site := filepath.Join(home, "alice", "public_html")
	if err := os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
		t.Fatal(err)
	}
	withAccountHomeRoots(t, home)

	reset()
	every := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRIGGER", "EVENT", "ALTER ROUTINE"}
	if _, err := mysqlclient.CheckLoginPrivileges(t.Context(), "alice_u", owner, "alice_wp", every...); err != nil {
		t.Errorf("owner refused: %v", err)
	}
	// Keep SELECT on an existing schema so each refusal tests the grant
	// lookup, not just the ability to select a database at login.
	exec("GRANT DELETE ON `bo\\_\\_wp`.* TO 'alice_read'@'localhost'")
	if _, err := mysqlclient.CheckLoginPrivileges(t.Context(), "alice_read", reader, "bob_wp", "DELETE"); err == nil || !strings.Contains(err.Error(), "no DELETE") {
		t.Errorf("escaped underscore: %v", err)
	}
	exec("GRANT DELETE ON `BOB\\_wp`.* TO 'alice_read'@'localhost'")
	if _, err := mysqlclient.CheckLoginPrivileges(t.Context(), "alice_read", reader, "bob_wp", "DELETE"); err == nil || !strings.Contains(err.Error(), "no DELETE") {
		t.Errorf("case-sensitive grant: %v", err)
	}
	exec("GRANT DELETE ON `bob\\_%`.* TO 'alice_read'@'localhost'")
	if _, err := mysqlclient.CheckLoginPrivileges(t.Context(), "alice_read", reader, "bob_wp", "SELECT", "DELETE"); err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Errorf("overlapping grants: %v", err)
	}
	exec("REVOKE DELETE ON `bob\\_%`.* FROM 'alice_read'@'localhost'")

	// MySQL and MariaDB use different syntax for a default role.
	var version string
	if err := db.QueryRow("SELECT VERSION()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	exec("DROP ROLE IF EXISTS csm_cleanup_role; CREATE ROLE csm_cleanup_role; GRANT DELETE ON bob_wp.* TO csm_cleanup_role; GRANT csm_cleanup_role TO 'alice_read'@'localhost'")
	if strings.Contains(version, "MariaDB") {
		exec("SET DEFAULT ROLE csm_cleanup_role FOR 'alice_read'@'localhost'")
	} else {
		exec("SET DEFAULT ROLE csm_cleanup_role TO 'alice_read'@'localhost'")
	}
	if _, err := mysqlclient.CheckLoginPrivileges(t.Context(), "alice_read", reader, "bob_wp", "DELETE"); err == nil || !strings.Contains(err.Error(), "no DELETE") {
		t.Errorf("role grant: %v", err)
	}
	exec("DROP ROLE csm_cleanup_role")

	// changed names what an action altered in a database.
	changed := func(name string) string {
		t.Helper()
		var out []string
		for what, query := range map[string]string{
			"option":  "SELECT COUNT(*) FROM " + name + ".wp_options WHERE option_value LIKE '%evil.top%' AND option_name='widget_text'",
			"session": "SELECT COUNT(*) FROM " + name + ".wp_usermeta WHERE meta_value='live'",
			"post":    "SELECT COUNT(*) FROM " + name + ".wp_posts",
			"trigger": "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='" + name + "'",
		} {
			var n int
			if err := db.QueryRow(query).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				out = append(out, what)
			}
		}
		return strings.Join(out, " ")
	}
	actions := map[string]func(schema string) DBCleanResult{
		"option":  func(string) DBCleanResult { return DBCleanOption("alice", "widget_text", false) },
		"session": func(string) DBCleanResult { return DBRevokeUser("alice", 1, false, false) },
		"post":    func(string) DBCleanResult { return DBDeleteSpam("alice", false) },
		"trigger": func(schema string) DBCleanResult { return DBDropObject("alice", schema, "trigger", "trg", false) },
	}
	for _, tc := range []struct {
		name, schema, user, password string
		allowed                      bool
	}{
		{"own database", "alice_wp", "alice_u", owner, true},
		{"database of another account", "bob_wp", "alice_u", owner, false},
		{"root over the socket", "bob_wp", "root", "", false},
		{"root with an invented password", "bob_wp", "root", "x", false},
		{"read-only login", "bob_wp", "alice_read", reader, false},
		{"login without a password", "bob_wp", "alice_open", "", false},
		{"wrong password", "alice_wp", "alice_u", "old", false},
		{"no login", "alice_wp", "", "", false},
	} {
		for what, run := range actions {
			t.Run(tc.name+"/"+what, func(t *testing.T) {
				reset()
				body := "<?php\ndefine('DB_NAME','" + tc.schema + "');\ndefine('DB_USER','" + tc.user +
					"');\ndefine('DB_PASSWORD','" + tc.password + "');\ndefine('DB_HOST','localhost:/missing/test.sock');\n$table_prefix='wp_';\n"
				if err := os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
					t.Fatal(err)
				}
				res := run(tc.schema)
				want := ""
				if tc.allowed {
					want = what
				}
				if got := changed(tc.schema); got != want || res.Success != tc.allowed {
					t.Errorf("changed %q, want %q; success %v: %s", got, want, res.Success, res.Message)
				}
			})
		}
	}
}
