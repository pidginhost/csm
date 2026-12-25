package mysqlclient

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
)

func TestCheckLoginPrivileges(t *testing.T) {
	SetRootCnfPath(t.TempDir() + "/absent")
	t.Cleanup(func() { SetRootCnfPath("/root/.my.cnf") })
	denied := &mysql.MySQLError{Number: accessDenied, Message: "Access denied"}
	password := rand.Text()
	owner := []string{"SELECT", "DELETE", "ALTER ROUTINE"}

	for _, tc := range []struct {
		name, user, password string
		wrong, real          error // replies to an invented and to the site's password
		held                 []string
		want                 string
	}{
		{"holds every privilege", "u", password, denied, nil, owner, ""},
		{"ambiguous account", "u@site", password, denied, nil, owner, "user name"},
		{"quoted account", "u'site", password, denied, nil, owner, "user name"},
		{"truncated account", "u\x00site", password, denied, nil, owner, "user name"},
		{"no user", "", password, denied, nil, owner, "no database user or password"},
		{"no password", "u", "", denied, nil, owner, "no database user or password"},
		{"password not checked", "root", password, nil, nil, owner, "does not check the password"},
		// A full server that refuses the first login only must not pass as one
		// that checks passwords.
		{"server too busy to test", "root", password, &mysql.MySQLError{Number: 1040, Message: "Too many connections"}, nil, owner, "could not test"},
		{"connection lost", "root", password, errors.New("broken pipe"), nil, owner, "could not test"},
		{"old password", "u", password, denied, denied, owner, "refused the database user and password"},
		{"grants unreadable", "u", password, denied, errors.New("broken pipe"), nil, "could not read the grants"},
		{"one privilege missing", "u", password, denied, nil, []string{"SELECT", "DELETE"}, "no ALTER ROUTINE grant"},
		{"no grants", "u", password, denied, nil, nil, "no DELETE grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetPerAccountQueryForTest(func(_ context.Context, c Creds, _ string, _ ...any) ([]string, error) {
				schema := ""
				if c.Password == tc.password {
					schema = "site_db"
				}
				if c.User != tc.user || c.Host != defaultUnixSocket() || c.DBName != schema {
					t.Error("wrong login or target")
				}
				if c.Password != tc.password {
					return nil, tc.wrong
				}
				if tc.real != nil {
					return nil, tc.real
				}
				var rows []string
				for _, priv := range tc.held {
					rows = append(rows, "site_db\t"+priv)
				}
				return rows, nil
			})
			t.Cleanup(func() { SetPerAccountQueryForTest(nil) })
			_, err := CheckLoginPrivileges(context.Background(), tc.user, tc.password, "site_db", "DELETE", "ALTER ROUTINE")
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoginRequiresUnambiguousGrants(t *testing.T) {
	SetRootCnfPath(t.TempDir() + "/absent")
	t.Cleanup(func() { SetRootCnfPath("/root/.my.cnf") })
	pass := rand.Text()
	SetPerAccountQueryForTest(func(_ context.Context, c Creds, query string, args ...any) ([]string, error) {
		if c.Password != pass {
			return nil, &mysql.MySQLError{Number: accessDenied}
		}
		if c.DBName != "site_db" || !slices.Equal(args, []any{"site_db", "site"}) {
			t.Error("grant lookup did not bind the selected database and user")
		}
		return []string{"site_db\tSELECT", "site_%\tDELETE"}, nil
	})
	t.Cleanup(func() { SetPerAccountQueryForTest(nil) })
	if _, err := CheckLoginPrivileges(t.Context(), "site", pass, "site_db", "SELECT", "DELETE"); err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Errorf("expected overlapping grant refusal, got %v", err)
	}
}

// Any local user can create a socket in /tmp and would receive the root
// password from whoever connects.
func TestSocketFromAnotherUserIsNotTheDatabase(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		uid = 12345
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "mysql.sock")
	for name, link := range map[string]bool{"socket": false, "link": true} {
		_ = os.Remove(socket)
		if link {
			if err := os.Symlink("/", socket); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(socket, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if os.Getuid() == 0 {
			if err := os.Lchown(socket, uid, uid); err != nil {
				t.Fatal(err)
			}
		}
		for mode, planted := range map[os.FileMode]bool{0o755: false, 0o777: true, 0o777 | os.ModeSticky: true} {
			if err := os.Chmod(dir, mode); err != nil { // #nosec G302 -- the shared directory under test.
				t.Fatal(err)
			}
			if got := plantedSocket(socket); got != planted {
				t.Errorf("%s of another user in a directory with mode %v: planted=%v, want %v", name, mode, got, planted)
			}
		}
		if os.Getuid() == 0 {
			if err := errors.Join(os.Lchown(socket, 0, 0), os.Chmod(dir, 0o777|os.ModeSticky)); err != nil { // #nosec G302 -- the shared directory under test.
				t.Fatal(err)
			}
			if plantedSocket(socket) {
				t.Errorf("%s of root in a sticky directory is refused", name)
			}
		}
	}
}

// A relative path would become the name of a host on the network, which then
// receives the login.
func TestAdminServerQueryRefusesRelativeSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "my.cnf")
	writeRootCnf(t, path, "[client]\nsocket=mysql.sock\n")
	SetRootCnfPath(path)
	t.Cleanup(func() { SetRootCnfPath("/root/.my.cnf") })
	if _, err := AdminServerQuery(t.Context(), Creds{User: "u", Password: "p", DBName: "d"}, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Errorf("err = %v", err)
	}
}
