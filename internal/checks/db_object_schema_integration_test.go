//go:build mysqlintegration

package checks

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestDBObjectSchemaIdentity(t *testing.T) {
	socket := os.Getenv("CSM_TEST_MYSQL_SOCKET")
	if socket == "" {
		t.Fatal("CSM_TEST_MYSQL_SOCKET is required")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	root, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	cnf := filepath.Join(t.TempDir(), "my.cnf")
	if err := os.WriteFile(cnf, []byte("[client]\nuser=root\nsocket="+socket+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootCnfPath(cnf)
	t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
	var mode int
	if err := root.QueryRow("SELECT @@lower_case_table_names").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	execCleanupSQL(t, root, "CREATE DATABASE scope_wp")
	t.Cleanup(func() { execCleanupSQL(t, root, "DROP DATABASE scope_wp") })
	execCleanupSQL(t, root, "CREATE TABLE scope_wp.t (id int)")
	execCleanupSQL(t, root, "CREATE TRIGGER scope_wp.tr BEFORE INSERT ON scope_wp.t FOR EACH ROW SET NEW.id=1")
	execCleanupSQL(t, root, "CREATE EVENT scope_wp.ev ON SCHEDULE EVERY 1 DAY DISABLE DO SELECT 1")
	execCleanupSQL(t, root, "CREATE PROCEDURE scope_wp.pr() SELECT 1")
	for schema, want := range map[string]bool{"scope_wp": true, "Scope_WP": mode != 0, "scope_wp" + " ": false} {
		for kind, name := range map[dbObjectKind]string{dbObjectTrigger: "tr", dbObjectEvent: "ev", dbObjectProcedure: "pr"} {
			_, present, _, err := fetchDBObjectBody(t.Context(), schema, kind, name)
			if err != nil || present != want {
				t.Errorf("%q %s present=%t want=%t err=%v", schema, kind, present, want, err)
			}
		}
	}
}
