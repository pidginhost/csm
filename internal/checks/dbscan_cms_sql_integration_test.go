//go:build mysqlintegration

package checks

import (
	"crypto/rand"
	"database/sql"
	"os"
	"slices"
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
