package checks

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// Every action asks for the privilege its own statements need, and a refusal
// stops it, preview included, before CSM reads or changes the database.
func TestDatabaseActionsStopWhenOwnershipIsRefused(t *testing.T) {
	withDBObjectsTempStore(t)
	withMockOS(t, &mockOSWPConfig{schema: "bob_wp"})
	withMockCmd(t, &mockCmd{run: func(name string, args ...string) ([]byte, error) {
		t.Errorf("ran %s %v", name, args)
		return nil, nil
	}})
	drop := func(kind string) func(bool) DBCleanResult {
		return func(preview bool) DBCleanResult { return DBDropObject("alice", "bob_wp", kind, "x", preview) }
	}
	for _, tc := range []struct {
		name string
		run  func(preview bool) DBCleanResult
		want []string
	}{
		{"option", func(p bool) DBCleanResult { return DBCleanOption("alice", "widget_text", p) }, []string{"SELECT", "INSERT", "UPDATE"}},
		{"session", func(p bool) DBCleanResult { return DBRevokeUser("alice", 1, true, p) }, []string{"SELECT", "UPDATE"}},
		{"spam", func(p bool) DBCleanResult { return DBDeleteSpam("alice", p) }, []string{"SELECT", "DELETE"}},
		{"trigger", drop("trigger"), []string{"TRIGGER"}},
		{"event", drop("event"), []string{"EVENT"}},
		{"procedure", drop("procedure"), []string{"ALTER ROUTINE"}},
		{"function", drop("function"), []string{"ALTER ROUTINE"}},
	} {
		for _, preview := range []bool{true, false} {
			calls := 0
			siteLoginCheck = func(_ context.Context, user, password, schema string, privileges ...string) (string, error) {
				calls++
				if user != "alice_wp" || password != "x" || schema != "bob_wp" || !slices.Equal(privileges, tc.want) {
					t.Errorf("%s: asked for %v as %q on %q", tc.name, privileges, user, schema)
				}
				return "", errors.New("no grant")
			}
			res := tc.run(preview)
			if res.Success || calls != 1 || !strings.Contains(res.Message, `cannot confirm that database "bob_wp" belongs to this account: no grant`) {
				t.Errorf("%s, preview %v: %d checks, %+v", tc.name, preview, calls, res)
			}
		}
	}
}

// Two sites of an account can name one database, and an old copy can hold a
// login that no longer works. One working login is enough.
func TestDropObjectTriesEachLoginOfTheDatabase(t *testing.T) {
	root := t.TempDir()
	for dir, user := range map[string]string{"public_html": "old", "public_html/a": "old", "public_html/b": "current"} {
		if err := os.MkdirAll(root+"/alice/"+dir, 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
			t.Fatal(err)
		}
		writeFile(t, root+"/alice/"+dir+"/wp-config.php",
			"<?php define('DB_NAME','alice_wp');define('DB_USER','"+user+"');define('DB_PASSWORD','x');")
	}
	withAccountHomeRoots(t, root)
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, nil }})
	var asked []string
	siteLoginCheck = func(_ context.Context, user, _, _ string, _ ...string) (string, error) {
		asked = append(asked, user)
		if user == "current" {
			return "localhost", nil
		}
		return "", errors.New("refused")
	}
	res := DBDropObject("alice", "alice_wp", "trigger", "x", true)
	if !strings.Contains(res.Message, "SHOW CREATE returned no rows") {
		t.Errorf("did not get past the ownership check: %s", res.Message)
	}
	// The two sites with the old login share one attempt.
	if slices.Sort(asked); !slices.Equal(asked, []string{"current", "old"}) && !slices.Equal(asked, []string{"current"}) {
		t.Errorf("logins asked: %v", asked)
	}
}

func TestDropObjectRefusesChangedServer(t *testing.T) {
	for _, step := range []string{"before SHOW CREATE", "before DROP"} {
		t.Run(step, func(t *testing.T) {
			db := withDBObjectsTempStore(t)
			withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
			dir := t.TempDir()
			cnf := filepath.Join(dir, "my.cnf")
			setServer := func(socket string) {
				t.Helper()
				if err := os.WriteFile(cnf, []byte("[client]\nuser=admin\nsocket="+socket+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			first, second := filepath.Join(dir, "first.sock"), filepath.Join(dir, "second.sock")
			setServer(first)
			mysqlclient.SetRootCnfPath(cnf)
			t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
			shows := 0
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, query string, _ ...any) ([]string, error) {
				switch {
				case query == "SELECT 1":
					return nil, &mysql.MySQLError{Number: 1045}
				case strings.Contains(query, "SCHEMA_PRIVILEGES"):
					if c.Host != first || c.User != "alice_wp" {
						t.Fatal("checked the wrong site login or server")
					}
					if step == "before SHOW CREATE" {
						setServer(second)
					}
					return []string{"alice_wp\tTRIGGER"}, nil
				case strings.HasPrefix(query, "SHOW CREATE TRIGGER"):
					shows++
					if c.User != "admin" || c.DBName != "alice_wp" || (c.Socket != first && c.Host != first) {
						t.Fatal("SHOW CREATE used an unchecked server or the wrong login")
					}
					setServer(second)
					return []string{"trg\t\tCREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1"}, nil
				default:
					t.Fatal("unexpected query")
					return nil, nil
				}
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			res := DBDropObject("alice", "alice_wp", "trigger", "trg", false)
			want := 0
			if step == "before DROP" {
				want = 1
			}
			backups, err := db.ListDBObjectBackups("alice")
			if err != nil || len(backups) != want || shows != want || res.Success || !strings.Contains(res.Message, "server changed") {
				t.Fatalf("SHOW CREATE calls %d, backups %d (%v), result %s", shows, len(backups), err, res.Message)
			}
		})
	}
}

func TestDropObjectReportsAdministratorErrors(t *testing.T) {
	for _, step := range []string{"SHOW CREATE", "DROP"} {
		t.Run(step, func(t *testing.T) {
			db := withDBObjectsTempStore(t)
			withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
			withSiteLogin(t, nil)
			var calls []string
			mysqlclient.SetRootQueryForTest(func(_ context.Context, schema, query string, _ ...any) ([]string, error) {
				if schema != "alice_wp" || query != "SHOW CREATE PROCEDURE `alice_wp`.`proc`" {
					t.Fatal("unexpected administrator query")
				}
				calls = append(calls, "SHOW CREATE")
				if step == "SHOW CREATE" {
					return nil, errors.New("connection lost")
				}
				return []string{"proc\t\tCREATE PROCEDURE proc() SELECT 1"}, nil
			})
			t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
			mysqlclient.SetRootExecForTest(func(_ context.Context, schema, stmt string, _ ...any) (int64, error) {
				if schema != "alice_wp" || stmt != "DROP PROCEDURE IF EXISTS `alice_wp`.`proc`" {
					t.Fatal("unexpected administrator statement")
				}
				calls = append(calls, "DROP")
				return 0, errors.New("connection lost")
			})
			t.Cleanup(func() { mysqlclient.SetRootExecForTest(nil) })
			res := DBDropObject("alice", "alice_wp", "procedure", "proc", false)
			want := []string{"SHOW CREATE"}
			if step == "DROP" {
				want = append(want, "DROP")
			}
			backups, err := db.ListDBObjectBackups("alice")
			if err != nil || len(backups) != len(want)-1 || !slices.Equal(calls, want) || res.Success ||
				!strings.Contains(res.Message, step) || !strings.Contains(res.Message, "connection lost") {
				t.Fatalf("queries %v, backups %d (%v), result %s", calls, len(backups), err, res.Message)
			}
		})
	}
}

func TestOptionCleanupUsesCheckedServer(t *testing.T) {
	for _, tc := range []struct{ name, settings, addr string }{
		{"socket", "socket=/run/mysql/test.sock", "/run/mysql/test.sock"},
		{"tcp", "host=192.0.2.1\nport=3307", "192.0.2.1:3307"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cnf := filepath.Join(t.TempDir(), "my.cnf")
			if err := os.WriteFile(cnf, []byte("[client]\n"+tc.settings+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			mysqlclient.SetRootCnfPath(cnf)
			t.Cleanup(func() { mysqlclient.SetRootCnfPath("/root/.my.cnf") })
			pass := rand.Text()
			body := "<?php define('DB_HOST','192.0.2.8'); define('DB_NAME','alice_wp'); define('DB_USER','site'); define('DB_PASSWORD','" + pass + "');"
			withMockOS(t, wpConfigFixture(t, "alice", body))
			var actions []string
			check := func(c mysqlclient.Creds, action string) {
				if c.Host != tc.addr || c.DBName != "alice_wp" || c.User != "site" || c.Password != pass {
					t.Errorf("%s used the wrong login or server (host %q)", action, c.Host)
				}
				actions = append(actions, action)
			}
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, query string, _ ...any) ([]string, error) {
				if c.Host != tc.addr || c.User != "site" {
					t.Error("ownership check used the wrong server or user")
				}
				if c.Password != pass {
					return nil, &mysql.MySQLError{Number: 1045}
				}
				if strings.Contains(query, "SCHEMA_PRIVILEGES") {
					check(c, "grants")
					return []string{"alice_wp\tSELECT", "alice_wp\tINSERT", "alice_wp\tUPDATE"}, nil
				}
				if !strings.HasPrefix(query, "SELECT option_value") {
					t.Fatal("unexpected query")
				}
				check(c, "read")
				return []string{`a <script src="https://evil.top/x.js"></script> b`}, nil
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			old := execSiteWrite
			t.Cleanup(func() { execSiteWrite = old })
			execSiteWrite = func(_ context.Context, c mysqlclient.Creds, stmt string, _ ...any) (int64, error) {
				check(c, strings.Fields(stmt)[0])
				return 1, nil
			}
			res := DBCleanOption("alice", "widget_text", false)
			if !res.Success || !slices.Equal(actions, []string{"grants", "read", "INSERT", "UPDATE"}) {
				t.Fatalf("actions %v, result %s", actions, res.Message)
			}
		})
	}
}

func TestCleanupWritesRequireSitePermissionAtExecution(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		run             func() DBCleanResult
	}{
		{"sessions", "UPDATE wp_usermeta", func() DBCleanResult { return DBRevokeUser("alice", 1, false, false) }},
		{"spam", "DELETE FROM wp_postmeta", func() DBCleanResult { return DBDeleteSpam("alice", false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
			withMockCmd(t, &mockCmd{run: func(_ string, args ...string) ([]byte, error) {
				query := args[len(args)-1]
				switch {
				case strings.HasPrefix(query, "SELECT") && !slices.Contains(args, "-u"):
					t.Error("unexpected administrator read")
					return nil, errors.New("read refused")
				case strings.HasPrefix(query, "SELECT user_login"):
					return []byte("editor"), nil
				case strings.HasPrefix(query, "SELECT ID") && strings.Contains(query, "%viagra%"):
					return []byte("7\tbuy viagra online"), nil
				case strings.HasPrefix(query, "SELECT"):
					return nil, nil
				default:
					t.Error("unexpected administrator write")
					return nil, errors.New("write refused")
				}
			}})
			calls := 0
			execSiteWrite = func(_ context.Context, c mysqlclient.Creds, stmt string, _ ...any) (int64, error) {
				calls++
				if c.User != "alice_wp" || c.Host != "localhost" || c.DBName != "alice_wp" || !strings.HasPrefix(stmt, tc.statement) {
					t.Error("unexpected site login or statement")
				}
				return 0, errors.New("permission revoked")
			}
			res := tc.run()
			if res.Success || calls != 1 || !strings.Contains(res.Message, "permission revoked") {
				t.Errorf("site writes %d, result %s", calls, res.Message)
			}
		})
	}
}

// Exercise the reads and writes after the first successful update or delete.
// The permission failure tests stop before those statements.
func TestCleanupKeepsSiteLoginThroughLastWrite(t *testing.T) {
	pass := rand.Text()
	body := "<?php define('DB_NAME','alice_wp'); define('DB_USER','site'); define('DB_PASSWORD','" + pass + "');"
	withMockOS(t, wpConfigFixture(t, "alice", body))
	withMockCmd(t, &mockCmd{run: func(_ string, _ ...string) ([]byte, error) {
		t.Fatal("unexpected administrator statement")
		return nil, nil
	}})
	siteLoginCheck = func(context.Context, string, string, string, ...string) (string, error) {
		return "/run/mysql/test.sock", nil
	}
	check := func(c mysqlclient.Creds) {
		t.Helper()
		if c.User != "site" || c.Password != pass || c.DBName != "alice_wp" || c.Host != "/run/mysql/test.sock" {
			t.Fatal("table statement used the wrong login or server")
		}
	}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		check(c)
		switch {
		case strings.HasPrefix(query, "SELECT user_login"):
			return []string{"editor"}, nil
		case strings.HasPrefix(query, "SELECT meta_key"):
			return []string{"wp_capabilities"}, nil
		case strings.HasPrefix(query, "SELECT ID") && strings.Contains(query, "%viagra%"):
			return []string{"7\tbuy viagra online"}, nil
		}
		return nil, nil
	})
	var writes []string
	execSiteWrite = func(_ context.Context, c mysqlclient.Creds, stmt string, _ ...any) (int64, error) {
		check(c)
		writes = append(writes, stmt)
		return 1, nil
	}
	if res := DBRevokeUser("alice", 1, true, false); !res.Success {
		t.Fatal(res.Message)
	}
	if res := DBDeleteSpam("alice", false); !res.Success {
		t.Fatal(res.Message)
	}
	want := []string{"meta_key='session_tokens'", "meta_key=?", "DELETE FROM wp_postmeta", "post_parent IN", "ID IN"}
	if len(writes) != len(want) {
		t.Fatalf("got %d site writes, want %d", len(writes), len(want))
	}
	for i, fragment := range want {
		if !strings.Contains(writes[i], fragment) {
			t.Errorf("site write %d missing %q", i, fragment)
		}
	}
}
