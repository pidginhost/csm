//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/alert"
)

// Same server setup as TestDatabaseCleanupStaysInsideTheAccount. Only a real
// server shows that the list holds each administrator once, whatever the
// metadata says, and that a refused table is not an empty one.
func TestBackdatedWPAdminOnServer(t *testing.T) {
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
	execCleanupSQL(t, root, "CREATE USER 'judy_u'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER 'judy_u'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE judy_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE judy_wp") })
	const admin = `a:1:{s:13:"administrator";b:1;}`
	execCleanupSQL(t, root, `USE judy_wp;
		CREATE TABLE wp_users (ID bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, user_login varchar(60) NOT NULL DEFAULT '',
			user_email varchar(100) NOT NULL DEFAULT '', user_registered datetime NULL, KEY user_login_key (user_login));
		CREATE TABLE wp_usermeta (umeta_id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, user_id bigint unsigned NOT NULL DEFAULT 0,
			meta_key varchar(255), meta_value longtext, KEY user_id (user_id), KEY meta_key (meta_key(191)));
		INSERT INTO wp_users VALUES (1, 'admin', 'admin@example.com', '2019-03-02 08:11:05'), (2, 'reader', 'reader@example.com', '2020-01-01 00:00:00');
		INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'wp_capabilities', '`+admin+`'),
			(2, 'wp_capabilities', 'a:1:{s:10:"subscriber";b:1;}'), (2, 'nickname', 'administrator');`)

	home := t.TempDir()
	withAccountHomeRoots(t, home)
	withFreshStore(t)
	site := filepath.Join(home, "judy", "public_html")
	if err = os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
		t.Fatal(err)
	}
	body := "<?php\ndefine('DB_NAME','judy_wp');\ndefine('DB_USER','judy_u');\ndefine('DB_PASSWORD','" + password + "');\ndefine('DB_HOST','localhost:" + socket + "');\n$table_prefix = 'wp_';\n"
	if err = os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	st := newCrontabTestStore(t)
	scan := func() (rogue []alert.Finding) {
		for _, f := range CheckDatabaseContent(t.Context(), nil, st) {
			if f.Check == "db_rogue_admin" {
				rogue = append(rogue, f)
			}
		}
		return rogue
	}

	// The login may not read who has which role yet.
	execCleanupSQL(t, root, "GRANT SELECT ON judy_wp.wp_users TO 'judy_u'@'localhost'")
	if got := scan(); len(got) != 0 {
		t.Fatalf("refused table: %+v", got)
	}
	execCleanupSQL(t, root, "GRANT SELECT ON judy_wp.wp_usermeta TO 'judy_u'@'localhost'")
	if got := scan(); len(got) != 0 {
		t.Fatalf("first run reported the administrators it found: %+v", got)
	}

	// The other tables of this site are missing, so their queries fail in
	// every run. The administrators are compared all the same.
	execCleanupSQL(t, root, `USE judy_wp;
		INSERT INTO wp_users VALUES (57, 'helpdesk', 'helpdesk@example.net', '2019-03-02 08:20:00');
		INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (57, 'wp_capabilities', '`+admin+`'), (57, 'wp_capabilities', '`+admin+`');`)
	added := scan()
	if len(added) != 1 || added[0].Severity != alert.High || detailField(added[0].Details, "User ID") != "57" {
		t.Fatalf("findings = %+v, want one High for the administrator with the old date", added)
	}
	if res := verifyDBRogueAdmin(added[0].Message, added[0].Details); !res.Checked || res.Resolved {
		t.Errorf("re-check with the administrator in place: %+v", res)
	}
	if again := scan(); len(again) != 0 {
		t.Errorf("reported again: %+v", again)
	}
	// An account that only gains the role is as new as one inserted with it.
	execCleanupSQL(t, root, "UPDATE judy_wp.wp_usermeta SET meta_value = '"+admin+"' WHERE user_id = 2 AND meta_key = 'wp_capabilities'")
	if got := scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "2" {
		t.Errorf("findings = %+v, want the promoted account", got)
	}
	execCleanupSQL(t, root, "DELETE FROM judy_wp.wp_usermeta WHERE user_id = 57")
	if res := verifyDBRogueAdmin(added[0].Message, added[0].Details); !res.Checked || !res.Resolved {
		t.Errorf("re-check after the administrator is gone: %+v", res)
	}
}
