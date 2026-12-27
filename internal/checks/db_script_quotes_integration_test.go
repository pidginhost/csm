//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// Only a real server decides which rows the script lookups return and how it
// escapes them.
func TestStoredLoadersOnServer(t *testing.T) {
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
	execCleanupSQL(t, root, `GRANT ALL ON judy_wp.* TO 'judy_u'@'localhost'; USE judy_wp;
		CREATE TABLE wp_options (option_id bigint unsigned AUTO_INCREMENT PRIMARY KEY, option_name varchar(191), option_value longtext, autoload varchar(20)) DEFAULT CHARSET=utf8mb4;`)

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
	creds := parseWPConfig(filepath.Join(site, "wp-config.php"))

	want := make([]string, 0, len(storedLoaders))
	options := map[string]string{
		"ordinary":      `{"html":"<script src=\"https:\/\/www.google.com\/a.js\"><\/script>"}`,
		"ordinary path": `{"html":"<script src='\/wp-includes\/js\/jquery.js'><\/script>"}`,
		"ordinary link": `<svg></svg><script>var x = 1</script><a href="` + loader + `">link</a>`,
	}
	for name, value := range storedLoaders {
		options[name] = value
		want = append(want, name)
	}
	// More harmless rows than one page holds come first.
	for i := range 2*wpMalwarePageSize + 1 {
		if _, err = root.Exec("INSERT INTO judy_wp.wp_options (option_name, option_value) VALUES (?, ?)", "harmless"+strconv.Itoa(i), harmlessScriptRow); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range options {
		if _, err = root.Exec("INSERT INTO judy_wp.wp_options (option_name, option_value) VALUES (?, ?)", name, value); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, f := range checkWPOptions("judy", creds, "wp_") {
		if f.Check != "db_options_injection" || !strings.Contains(detailField(f.Details, "Malicious URL"), "loader.example.tk") {
			t.Errorf("unexpected finding: %s\n%s", f.Message, f.Details)
		}
		got = append(got, detailField(f.Details, "Option"))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("reported %q, want %q", got, want)
	}
	for name := range options {
		res := verifyDBOptionsInjection(" (account: judy)", "Database: judy_wp\nTable prefix: wp_\nOption: "+name)
		if !res.Checked || res.Resolved == slices.Contains(want, name) {
			t.Errorf("re-check of %q: %+v", name, res)
		}
	}
}
