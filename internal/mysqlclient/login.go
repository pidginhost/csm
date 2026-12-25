package mysqlclient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// accessDenied is the server's reply to a wrong password.
const accessDenied = 1045

// Compare the selected schema and the authenticated account byte for byte.
// The MySQL-only clause keeps wildcard grants literal with partial revokes.
// MariaDB skips MySQL version comments in the 50700-99999 range.
const schemaPrivilegesQuery = `SELECT TABLE_SCHEMA, PRIVILEGE_TYPE
FROM INFORMATION_SCHEMA.SCHEMA_PRIVILEGES
WHERE BINARY DATABASE() = BINARY ?
  AND BINARY DATABASE() LIKE BINARY TABLE_SCHEMA ESCAPE 0x5C
  /*!80016 AND (NOT @@GLOBAL.partial_revokes OR BINARY TABLE_SCHEMA = BINARY DATABASE()) */
  AND @@proxy_user IS NULL
  /*!80000 AND CURRENT_ROLE() = 'NONE' */
  /*M!100005 AND CURRENT_ROLE() IS NULL */
  AND BINARY CURRENT_USER() = BINARY CONCAT(?, '@', SUBSTRING_INDEX(CURRENT_USER(), '@', -1))
  AND BINARY GRANTEE = BINARY CONCAT('''', SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''')`

// CheckLoginPrivileges returns the server address for subsequent site queries
// only when the site's login has all the requested direct schema privileges.
// The site's DB_HOST cannot select the server for either step.
//
// CSM runs as root, so over the socket a server can admit it as MySQL root
// whatever the password is. A login proves nothing unless a wrong password is
// refused first.
func CheckLoginPrivileges(ctx context.Context, user, password, schema string, privileges ...string) (string, error) {
	if user == "" || password == "" {
		return "", errors.New("the site's configuration has no database user or password")
	}
	// CURRENT_USER() joins user and host with @, while GRANTEE quotes both.
	if strings.ContainsAny(user, "@'\\\x00") {
		return "", errors.New("cannot verify this database user name")
	}
	if schema == "" || strings.ContainsRune(schema, 0) {
		return "", errors.New("invalid database name")
	}
	server, err := loadRootCreds()
	if err != nil {
		return "", err
	}
	network, addr := server.networkAddr()
	if network == "unix" && !strings.HasPrefix(addr, "/") {
		return "", errors.New("the database socket path must be absolute")
	}
	creds := Creds{Host: addr, User: user, Password: rand.Text()}
	_, err = PerAccountQuery(ctx, creds, "SELECT 1")
	var refused *mysql.MySQLError
	if err == nil {
		return "", errors.New("the server does not check the password of the site's database user")
	}
	if !errors.As(err, &refused) || refused.Number != accessDenied {
		return "", fmt.Errorf("could not test the site's database user: %w", err)
	}
	creds.Password, creds.DBName = password, schema
	rows, err := PerAccountQuery(ctx, creds, schemaPrivilegesQuery, schema, user)
	if errors.As(err, &refused) && refused.Number == accessDenied {
		return "", errors.New("the server refused the database user and password in the site's configuration")
	}
	if err != nil {
		return "", fmt.Errorf("could not read the grants of the site's database user: %w", err)
	}

	// Only the first applicable grant may take effect. Information_schema
	// does not give us the server's precedence order.
	var pattern string
	var held []string
	for _, row := range rows {
		name, privilege, ok := strings.Cut(row, "\t")
		if !ok || name == "" {
			return "", errors.New("invalid database grant")
		}
		if pattern != "" && pattern != name {
			return "", errors.New("cannot verify overlapping database grants")
		}
		pattern = name
		held = append(held, privilege)
	}
	for _, want := range privileges {
		if !slices.Contains(held, want) {
			return "", fmt.Errorf("the site's database user has no %s grant on it", want)
		}
	}
	return addr, nil
}
