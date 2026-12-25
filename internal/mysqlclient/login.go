package mysqlclient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/go-sql-driver/mysql"
)

// accessDenied is the server's reply to a wrong password.
const accessDenied = 1045

// schemaPrivilegesQuery lists the grants the current login holds on a schema.
// A grant names its schema as a LIKE pattern. Schema names can differ only in
// case, which information_schema's own collation ignores.
const schemaPrivilegesQuery = `SELECT PRIVILEGE_TYPE FROM INFORMATION_SCHEMA.SCHEMA_PRIVILEGES
WHERE BINARY ? LIKE BINARY TABLE_SCHEMA
AND GRANTEE = CONCAT('''', SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''')`

// CheckLoginPrivileges returns nil only when user and password, by themselves,
// hold every listed privilege on schema. It asks the server that RootQuery
// uses: the host in a site's configuration can be a server its owner controls.
//
// CSM runs as root, so over the socket a server can admit it as MySQL root
// whatever the password is. A login proves nothing unless a wrong password is
// refused first.
func CheckLoginPrivileges(ctx context.Context, user, password, schema string, privileges ...string) error {
	if user == "" || password == "" {
		return errors.New("the site's configuration has no database user or password")
	}
	creds, err := loadRootCreds()
	if err != nil {
		return err
	}
	creds.User, creds.Password = user, rand.Text()
	_, err = PerAccountQuery(ctx, creds, "SELECT 1")
	var refused *mysql.MySQLError
	if err == nil {
		return errors.New("the server does not check the password of the site's database user")
	}
	if !errors.As(err, &refused) || refused.Number != accessDenied {
		return fmt.Errorf("could not test the site's database user: %w", err)
	}
	creds.Password = password
	held, err := PerAccountQuery(ctx, creds, schemaPrivilegesQuery, schema)
	if errors.As(err, &refused) && refused.Number == accessDenied {
		return errors.New("the server refused the database user and password in the site's configuration")
	}
	if err != nil {
		return fmt.Errorf("could not read the grants of the site's database user: %w", err)
	}
	for _, want := range privileges {
		if !slices.Contains(held, want) {
			return fmt.Errorf("the site's database user has no %s grant on it", want)
		}
	}
	return nil
}
