package checks

import (
	"strings"
	"testing"
)

func TestMissingDBObjectSourceIsIncomplete(t *testing.T) {
	withRootQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.HasPrefix(query, "SELECT TRIGGER_NAME") {
			return []string{"audit\tSET @role = 'administrator'"}, nil
		}
		return nil, nil
	})
	hits, err := scanDBObjects("alice", wpDBCreds{dbName: "alice_db"})
	if err == nil || len(hits) != 1 || hits[0].IsMalw {
		t.Fatalf("missing SHOW CREATE must leave the catalog finding and incomplete coverage: %+v, %v", hits, err)
	}
}

const profileRoleCopy = `UPDATE wp_usermeta SET meta_value = NEW.meta_value WHERE user_id = NEW.user_id AND NEW.meta_value LIKE '%"administrator"%'`

func TestDBObjectGrantFromProfileFields(t *testing.T) {
	src := dbObjectSQL{create: "CREATE TRIGGER sync AFTER INSERT ON profile_fields FOR EACH ROW " + profileRoleCopy}
	if !bodyHasMalwarePattern(profileRoleCopy, src) {
		t.Fatal("a user_id column does not make an unrelated table a usermeta table")
	}
}
