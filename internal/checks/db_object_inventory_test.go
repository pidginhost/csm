package checks

import "testing"

func TestDBObjectPanelMySQLUsers(t *testing.T) {
	const prefix = `{"version":2,"PGSQL":null,"MYSQL":{"owner":"bob","server":"localhost","dbs":{"bob_wp":"localhost"},"noprefix":{},"dbusers":{"bob_u":`
	for _, tc := range []struct {
		user string
		want bool
	}{
		{`{"server":"localhost","dbs":{"bob_wp":"localhost"}}`, true},
		{`{"server":"localhost","dbs":{}}`, true},
		{`null`, false},
		{`"localhost"`, false},
		{`{"dbs":{}}`, false},
		{`{"server":"remote","dbs":{}}`, false},
		{`{"server":"localhost"}`, false},
		{`{"server":"localhost","dbs":null}`, false},
	} {
		withDatabaseCoverageInstalls(t, map[string]string{
			"/var/cpanel/databases/bob.json": prefix + tc.user + "}}}",
		}, nil)
		if panelListsDatabase("bob", "bob_wp") != tc.want {
			t.Errorf("user entry %s: want listed=%t", tc.user, tc.want)
		}
	}
}
