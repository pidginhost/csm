//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// Same server setup as TestDatabaseCleanupStaysInsideTheAccount. Only a real
// server shows that the pages are in ID order and that nothing falls between
// two of them.
func TestSpamPostBehindHarmlessOnesOnServer(t *testing.T) {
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
	execCleanupSQL(t, root, "CREATE USER 'ivan_u'@'localhost' IDENTIFIED BY '"+password+"'")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP USER 'ivan_u'@'localhost'") })
	execCleanupSQL(t, root, "CREATE DATABASE ivan_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE ivan_wp") })
	// The keys of the WordPress schema, so the server has the same choices.
	execCleanupSQL(t, root, `GRANT ALL ON ivan_wp.* TO 'ivan_u'@'localhost'; USE ivan_wp;
		CREATE TABLE wp_posts (
			ID bigint unsigned NOT NULL AUTO_INCREMENT, post_author bigint unsigned NOT NULL DEFAULT 0,
			post_date datetime NOT NULL, post_content longtext NOT NULL, post_title text NOT NULL,
			post_status varchar(20) NOT NULL DEFAULT 'publish', post_name varchar(200) NOT NULL DEFAULT '',
			post_content_filtered longtext NOT NULL, post_parent bigint unsigned NOT NULL DEFAULT 0,
			post_type varchar(20) NOT NULL DEFAULT 'post',
			PRIMARY KEY (ID), KEY post_name (post_name(191)), KEY type_status_date (post_type, post_status, post_date, ID),
			KEY post_parent (post_parent), KEY post_author (post_author)) DEFAULT CHARSET=utf8mb4;
		CREATE TABLE wp_users (ID bigint unsigned, user_login varchar(60), user_email varchar(100), user_registered datetime);
		CREATE TABLE wp_usermeta (user_id bigint unsigned, meta_key varchar(255), meta_value longtext);
		CREATE TABLE wp_options (option_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, option_name varchar(191), option_value longtext, autoload varchar(20));
		CREATE TABLE wp_terms (term_id bigint unsigned, name varchar(200), slug varchar(200));
		CREATE TABLE wp_term_taxonomy (term_taxonomy_id bigint unsigned, term_id bigint unsigned, taxonomy varchar(32), description longtext, parent bigint unsigned, count bigint);`)
	insert := func(id int, day int, content string) {
		t.Helper()
		if _, err = root.Exec("INSERT INTO ivan_wp.wp_posts (ID, post_date, post_title, post_content, post_content_filtered) VALUES (?, DATE_SUB('2026-01-01', INTERVAL ? DAY), '', ?, '')", id, day, content); err != nil {
			t.Fatal(err)
		}
	}
	const harmless = 450
	for i := 1; i <= harmless; i++ {
		// Neither the insert order nor the dates follow the IDs.
		id := (i*7)%(harmless+1) + 10
		insert(id, i, fmt.Sprintf("Post %d discusses\nviagra\tand PHARMA in ordinary prose.", id))
	}
	insert(5000, harmless+10, cloakedSpamPost)

	home := t.TempDir()
	withAccountHomeRoots(t, home)
	withFreshStore(t)
	site := filepath.Join(home, "ivan", "public_html")
	if err = os.MkdirAll(site, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
		t.Fatal(err)
	}
	body := "<?php\ndefine('DB_NAME','ivan_wp');\ndefine('DB_USER','ivan_u');\ndefine('DB_PASSWORD','" + password + "');\ndefine('DB_HOST','localhost:" + socket + "');\n$table_prefix = 'wp_';\n"
	if err = os.WriteFile(filepath.Join(site, "wp-config.php"), []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}

	scan := func() (message, details string) {
		for _, f := range CheckDatabaseContent(t.Context(), nil, nil) {
			if f.Check == "db_spam_injection" {
				message += f.Message
				details = f.Details
			}
		}
		return message, details
	}
	message, details := scan()
	if strings.Count(message, "keyword") != 1 || !strings.Contains(message, "'viagra' (1 posts,") {
		t.Fatalf("findings: %q", message)
	}
	if res := verifyDBSpamInjection(message, details); !res.Checked || res.Resolved {
		t.Errorf("re-check with the spam post in place: %+v", res)
	}
	execCleanupSQL(t, root, "DELETE FROM ivan_wp.wp_posts WHERE ID = 5000")
	if res := verifyDBSpamInjection(message, details); !res.Checked || !res.Resolved {
		t.Errorf("re-check after the spam post is gone: %+v", res)
	}
	if message, _ := scan(); message != "" {
		t.Errorf("clean site still reported: %q", message)
	}

	// More posts than one result may hold. Only a real connection shows that
	// the next query works after a result was cut off.
	// Searching 290 MB for every keyword would add nothing but time.
	patterns := dbSpamPatterns
	dbSpamPatterns = patterns[:1]
	t.Cleanup(func() { dbSpamPatterns = patterns })
	withSpamScanBudget(t, 5*time.Minute)
	for id := 6000; id < 6020; id++ {
		execCleanupSQL(t, root, fmt.Sprintf("INSERT INTO ivan_wp.wp_posts (ID, post_date, post_title, post_content, post_content_filtered) VALUES (%d, '2026-01-01', '', CONCAT('viagra ', REPEAT('text ', 2900000)), '')", id))
	}
	insert(7000, 0, cloakedSpamPost)
	ctx, collector := withIncompleteCheckCollector(t.Context())
	creds := wpDBCreds{dbHost: "localhost:" + socket, dbName: "ivan_wp", dbUser: "ivan_u", dbPass: password, queryCtx: ctx, queryState: new(dbQueryState)}
	counts, whole := countWPSpamPosts("ivan", creds, "wp_")
	if !whole || counts["viagra"] != 1 || creds.queryState.failed || collector.contains("db_content") {
		t.Errorf("oversized posts: %v, whole=%t, failed=%t, incomplete=%t", counts, whole, creds.queryState.failed, collector.contains("db_content"))
	}
}
