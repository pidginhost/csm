package mysqlclient

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestCheckLoginPrivileges(t *testing.T) {
	SetRootCnfPath(t.TempDir() + "/absent")
	t.Cleanup(func() { SetRootCnfPath("/root/.my.cnf") })
	denied := &mysql.MySQLError{Number: accessDenied, Message: "Access denied"}
	owner := []string{"SELECT", "DELETE", "ALTER ROUTINE"}

	for _, tc := range []struct {
		name, user, password string
		wrong, real          error // replies to an invented and to the site's password
		held                 []string
		want                 string
	}{
		{"holds every privilege", "u", "p", denied, nil, owner, ""},
		{"no user", "", "p", denied, nil, owner, "no database user or password"},
		{"no password", "u", "", denied, nil, owner, "no database user or password"},
		{"password not checked", "root", "p", nil, nil, owner, "does not check the password"},
		// A full server that refuses the first login only must not pass as one
		// that checks passwords.
		{"server too busy to test", "root", "p", &mysql.MySQLError{Number: 1040, Message: "Too many connections"}, nil, owner, "could not test"},
		{"connection lost", "root", "p", errors.New("broken pipe"), nil, owner, "could not test"},
		{"old password", "u", "p", denied, denied, owner, "refused the database user and password"},
		{"grants unreadable", "u", "p", denied, errors.New("broken pipe"), nil, "could not read the grants"},
		{"one privilege missing", "u", "p", denied, nil, []string{"SELECT", "DELETE"}, "no ALTER ROUTINE grant"},
		{"no grants", "u", "p", denied, nil, nil, "no DELETE grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetPerAccountQueryForTest(func(_ context.Context, c Creds, _ string, _ ...any) ([]string, error) {
				if c.User != tc.user || c.Host != "" || c.DBName != "" {
					t.Errorf("login used %+v", c)
				}
				if c.Password != tc.password {
					return nil, tc.wrong
				}
				if tc.real != nil {
					return nil, tc.real
				}
				return tc.held, nil
			})
			t.Cleanup(func() { SetPerAccountQueryForTest(nil) })
			err := CheckLoginPrivileges(context.Background(), tc.user, tc.password, "site_db", "DELETE", "ALTER ROUTINE")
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
