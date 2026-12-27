package checks

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

// withDBObjectsTempStore opens a fresh bbolt store and installs it
// as the global. The package's other test files already define
// `withTempStore`, but its impl does not call SetGlobal; rather
// than retroactively change a helper used by many tests, we add a
// distinct one for this suite.
func withDBObjectsTempStore(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		store.SetGlobal(prev)
		_ = db.Close()
	})
	return db
}

func TestDBDropObjectRejectsInvalidKind(t *testing.T) {
	res := DBDropObject("alice", "alice_wp", "view", "v1", true)
	if res.Success {
		t.Errorf("expected failure for invalid kind, got success")
	}
	if !strings.Contains(res.Message, "Invalid object kind") {
		t.Errorf("message = %q, want Invalid object kind", res.Message)
	}
}

func TestDBDropObjectRejectsBadSchemaName(t *testing.T) {
	res := DBDropObject("alice", "bad;schema", "trigger", "trg", true)
	if res.Success {
		t.Errorf("expected failure for bad schema, got success")
	}
	if !strings.Contains(strings.ToLower(res.Message), "invalid schema") {
		t.Errorf("message = %q, want Invalid schema", res.Message)
	}
}

func TestDBDropObjectRejectsBadObjectName(t *testing.T) {
	res := DBDropObject("alice", "alice_wp", "trigger", "bad`name", true)
	if res.Success {
		t.Errorf("expected failure for bad name, got success")
	}
	if !strings.Contains(strings.ToLower(res.Message), "invalid object name") {
		t.Errorf("message = %q", res.Message)
	}
}

func TestDBDropObjectRejectsUnknownSchemaForAccount(t *testing.T) {
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			return nil, nil // no wp-config.php found
		},
	})
	res := DBDropObject("alice", "alice_wp", "trigger", "trg_audit", true)
	if res.Success {
		t.Errorf("expected failure when schema is unknown")
	}
	if !strings.Contains(res.Message, "not one of the databases") {
		t.Errorf("message = %q", res.Message)
	}
}

func TestDBDropObjectPreviewDoesNotDropOrBackup(t *testing.T) {
	db := withDBObjectsTempStore(t)

	// Stub osFS so findAccountSchemas finds alice_wp.
	withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})

	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "SHOW CREATE") {
				// One batch-mode SHOW CREATE TRIGGER row: name, sql_mode,
				// statement, charsets, collation, created.
				return []byte("trg_audit\tSTRICT_TRANS_TABLES\tCREATE TRIGGER `trg_audit` BEFORE INSERT ON x FOR EACH ROW BEGIN END\tutf8mb4\tutf8mb4_0900_ai_ci\tutf8mb4_0900_ai_ci\t2026-01-01 00:00:00.00\n"), nil
			}
			if strings.Contains(joined, "DROP") {
				t.Errorf("DROP issued in preview mode (args=%v)", args)
			}
			return nil, nil
		},
	})

	res := DBDropObject("alice", "alice_wp", "trigger", "trg_audit", true)
	if !res.Success {
		t.Fatalf("preview drop reported failure: %+v", res)
	}
	if !strings.Contains(res.Message, "PREVIEW") {
		t.Errorf("preview message did not mark itself as PREVIEW: %q", res.Message)
	}

	// Confirm no backup row was written.
	backups, err := db.ListDBObjectBackups("alice")
	if err != nil {
		t.Fatalf("ListDBObjectBackups: %v", err)
	}
	if len(backups) != 0 {
		t.Errorf("preview wrote %d backup rows, want 0", len(backups))
	}
}

func TestDBDropObjectCommitWritesBackupAndIssuesDrop(t *testing.T) {
	db := withDBObjectsTempStore(t)
	withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})

	dropCalled := false
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "SHOW CREATE"):
				// One batch-mode SHOW CREATE TRIGGER row: name, sql_mode,
				// statement, charsets, collation, created.
				return []byte("trg_audit\tSTRICT_TRANS_TABLES\tCREATE TRIGGER `trg_audit` BEFORE INSERT ON x FOR EACH ROW BEGIN END\tutf8mb4\tutf8mb4_0900_ai_ci\tutf8mb4_0900_ai_ci\t2026-01-01 00:00:00.00\n"), nil
			case strings.Contains(joined, "DROP"):
				dropCalled = true
				return []byte("OK\n"), nil
			}
			return nil, nil
		},
	})

	res := DBDropObject("alice", "alice_wp", "trigger", "trg_audit", false)
	if !res.Success {
		t.Fatalf("Drop reported failure: %+v", res)
	}
	if !dropCalled {
		t.Error("expected DROP to be issued, but it was not")
	}

	backups, err := db.ListDBObjectBackups("alice")
	if err != nil {
		t.Fatalf("ListDBObjectBackups: %v", err)
	}
	if len(backups) != 1 {
		t.Fatalf("backup count = %d, want 1", len(backups))
	}
	b := backups[0]
	if b.Account != "alice" || b.Schema != "alice_wp" || b.Kind != "trigger" || b.Name != "trg_audit" {
		t.Errorf("backup metadata wrong: %+v", b)
	}
	if !strings.Contains(b.CreateSQL, "CREATE TRIGGER") {
		t.Errorf("backup CreateSQL missing: %q", b.CreateSQL)
	}
	if b.DroppedAt.IsZero() {
		t.Error("backup DroppedAt is zero")
	}
}

func TestRestoreDBObjectBackupMarksRecordRestored(t *testing.T) {
	db := withDBObjectsTempStore(t)
	droppedAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	if err := db.PutDBObjectBackup(store.DBObjectBackup{
		Account:   "alice",
		Schema:    "alice_wp",
		Kind:      "trigger",
		Name:      "trg_audit",
		CreateSQL: "CREATE TRIGGER `trg_audit` BEFORE INSERT ON x FOR EACH ROW BEGIN END",
		DroppedAt: droppedAt,
		DroppedBy: "csm-cli",
	}); err != nil {
		t.Fatalf("PutDBObjectBackup: %v", err)
	}
	_, keys, err := db.ListDBObjectBackupsAll()
	if err != nil {
		t.Fatalf("ListDBObjectBackupsAll: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(keys))
	}

	execCalled := false
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			if name == "mysql" && strings.Contains(strings.Join(args, " "), "CREATE TRIGGER") {
				execCalled = true
			}
			return []byte("OK\n"), nil
		},
	})

	res := RestoreDBObjectBackup(keys[0])
	if !res.Success {
		t.Fatalf("RestoreDBObjectBackup failed: %+v", res)
	}
	if !execCalled {
		t.Fatal("expected mysql restore command to run")
	}
	rec, ok, err := db.GetDBObjectBackupByKey(keys[0])
	if err != nil {
		t.Fatalf("GetDBObjectBackupByKey: %v", err)
	}
	if !ok {
		t.Fatal("backup missing after restore")
	}
	if rec.RestoredAt.IsZero() {
		t.Fatal("RestoredAt was not recorded")
	}
	if rec.RestoredAt.Before(droppedAt) {
		t.Fatalf("RestoredAt = %s, before DroppedAt %s", rec.RestoredAt, droppedAt)
	}
}

func TestDBDropObjectShowCreateMissingFailsClosed(t *testing.T) {
	withDBObjectsTempStore(t)
	withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			// SHOW CREATE returns empty -- object doesn't exist or
			// permission denied. Drop must not proceed.
			return nil, nil
		},
	})

	res := DBDropObject("alice", "alice_wp", "event", "ev_missing", false)
	if res.Success {
		t.Errorf("expected failure when SHOW CREATE returns no rows")
	}
}

// mockOSWPConfig stubs Glob to claim a single wp-config.php file
// exists, and Open to return a file descriptor whose contents
// declare the operator-supplied schema as DB_NAME. The minimum
// surface DBDropObject's findAccountSchemas + parseWPConfig need.
type mockOSWPConfig struct {
	mockOS
	schema string
}

func (m *mockOSWPConfig) Lstat(name string) (os.FileInfo, error) {
	return mockPathInfo(name, []string{"/home/alice/public_html/wp-config.php"})
}

func (m *mockOSWPConfig) Glob(pattern string) ([]string, error) {
	if strings.Contains(pattern, "/home/alice/") {
		return []string{"/home/alice/public_html/wp-config.php"}, nil
	}
	return nil, nil
}

func (m *mockOSWPConfig) Open(name string) (*os.File, error) {
	if name != "/home/alice/public_html/wp-config.php" {
		return nil, os.ErrNotExist
	}
	body := "<?php\ndefine('DB_NAME','" + m.schema + "');\ndefine('DB_USER','alice_wp');\ndefine('DB_PASSWORD','x');\n"
	tmp, err := os.CreateTemp("", "wpconfig*.php")
	if err != nil {
		return nil, err
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Seek(0, 0); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	return tmp, nil
}

func TestDBDropObjectRejectsInvalidAccountName(t *testing.T) {
	bad := []string{
		"",
		"*",
		"../etc",
		"a b",
		"name;DROP TABLE x",
		"alice/../bob",
		strings.Repeat("a", 33),
	}
	for _, account := range bad {
		res := DBDropObject(account, "alice_wp", "trigger", "trg", true)
		if res.Success {
			t.Errorf("DBDropObject(account=%q) reported success on invalid input", account)
		}
		if !strings.Contains(strings.ToLower(res.Message), "invalid account") {
			t.Errorf("account %q -> message %q, want Invalid account", account, res.Message)
		}
	}
}

func TestDBDropObjectAcceptsValidAccountName(t *testing.T) {
	// Charset acceptance: every name in this list must pass the
	// reAccountName guard. We stop short of the schema lookup by
	// supplying a schema name that fails the "known database for
	// this account" check; that check returns its own error message
	// distinct from "invalid account".
	good := []string{"alice", "alice123", "user-name", "user_name", "A1"}
	withMockOS(t, &mockOS{glob: func(string) ([]string, error) { return nil, nil }})
	for _, account := range good {
		res := DBDropObject(account, "alice_wp", "trigger", "trg", true)
		if strings.Contains(strings.ToLower(res.Message), "invalid account") {
			t.Errorf("good account %q rejected as invalid: %q", account, res.Message)
		}
	}
}

func TestDBDropObjectDropEmptyMySQLOutputStillSucceeds(t *testing.T) {
	withDBObjectsTempStore(t)
	withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "SHOW CREATE"):
				// One batch-mode SHOW CREATE TRIGGER row: name, sql_mode,
				// statement, charsets, collation, created.
				return []byte("trg_audit\tSTRICT_TRANS_TABLES\tCREATE TRIGGER `trg_audit` BEFORE INSERT ON x FOR EACH ROW BEGIN END\tutf8mb4\tutf8mb4_0900_ai_ci\tutf8mb4_0900_ai_ci\t2026-01-01 00:00:00.00\n"), nil
			case strings.Contains(joined, "DROP "):
				// MySQL's DROP IF EXISTS prints nothing on success.
				// The previous bug treated this as failure; we now
				// trust the exec error directly.
				return []byte{}, nil
			}
			return nil, nil
		},
	})
	res := DBDropObject("alice", "alice_wp", "trigger", "trg_audit", false)
	if !res.Success {
		t.Errorf("DROP with empty stdout reported failure: %+v", res)
	}
}

// The server parses a stored object under the sql_mode it was created with,
// and runs an event in its own time zone. A restore under the server's
// defaults can fail or change what the object does.
func TestRestoreDBObjectBackupUsesOriginalSession(t *testing.T) {
	cases := []struct {
		name, kind, row string
		want            []string
	}{
		{"trigger", "trigger", "o\tANSI_QUOTES,STRICT_TRANS_TABLES\tCREATE TRIGGER \"o\" BEFORE INSERT ON \"x\" FOR EACH ROW SET NEW.\"a\"=1\tutf8mb4\tc\tc\t2026-01-01",
			[]string{"SET SESSION sql_mode='ANSI_QUOTES,STRICT_TRANS_TABLES'", "CREATE TRIGGER \"o\" BEFORE INSERT ON \"x\" FOR EACH ROW SET NEW.\"a\"=1"}},
		{"event", "event", "o\tNO_BACKSLASH_ESCAPES\tEurope/Bucharest\tCREATE EVENT `o` ON SCHEDULE EVERY 1 DAY DO SELECT 1\tutf8mb4\tc\tc",
			[]string{"SET SESSION sql_mode='NO_BACKSLASH_ESCAPES', time_zone='Europe/Bucharest'", "CREATE EVENT `o` ON SCHEDULE EVERY 1 DAY DO SELECT 1"}},
		{"no mode", "procedure", "o\t\tCREATE PROCEDURE `o`() SELECT 1\tutf8mb4\tc\tc",
			[]string{"SET SESSION sql_mode=''", "CREATE PROCEDURE `o`() SELECT 1"}},
		// MySQL 8 refuses this mode, which only ever changed GRANT.
		{"mode later servers refuse", "function", "o\tANSI_QUOTES,NO_AUTO_CREATE_USER\tCREATE FUNCTION `o`() RETURNS int RETURN 1\tutf8mb4\tc\tc",
			[]string{"SET SESSION sql_mode='ANSI_QUOTES'", "CREATE FUNCTION `o`() RETURNS int RETURN 1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := withDBObjectsTempStore(t)
			withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
			var ran []string
			withMockCmd(t, &mockCmd{run: func(_ string, args ...string) ([]byte, error) {
				stmt := args[len(args)-1]
				if strings.HasPrefix(stmt, "SHOW CREATE") {
					return []byte(tc.row + "\n"), nil
				}
				if strings.HasPrefix(stmt, "SET ") || strings.HasPrefix(stmt, "CREATE ") {
					ran = append(ran, stmt)
				}
				return []byte("OK\n"), nil
			}})
			if res := DBDropObject("alice", "alice_wp", tc.kind, "o", false); !res.Success {
				t.Fatalf("drop: %+v", res)
			}
			_, keys, err := db.ListDBObjectBackupsAll()
			if err != nil || len(keys) != 1 {
				t.Fatalf("backups = %v, %v", keys, err)
			}
			if res := RestoreDBObjectBackup(keys[0]); !res.Success {
				t.Fatalf("restore: %+v", res)
			}
			if !slices.Equal(ran, tc.want) {
				t.Errorf("restore ran %q, want %q", ran, tc.want)
			}
		})
	}
}

// The saved values become part of a statement run as administrator.
func TestRestoreDBObjectBackupRefusesUnsafeSession(t *testing.T) {
	for name, set := range map[string]func(*store.DBObjectBackup){
		"mode": func(b *store.DBObjectBackup) { mode := "ANSI', x='"; b.SQLMode = &mode },
		"zone": func(b *store.DBObjectBackup) { mode := ""; b.SQLMode, b.TimeZone = &mode, `UTC\` },
	} {
		t.Run(name, func(t *testing.T) {
			db := withDBObjectsTempStore(t)
			rec := store.DBObjectBackup{Account: "alice", Schema: "alice_wp", Kind: "event", Name: "o", CreateSQL: "CREATE EVENT `o` ON SCHEDULE EVERY 1 DAY DO SELECT 1"}
			set(&rec)
			if err := db.PutDBObjectBackup(rec); err != nil {
				t.Fatal(err)
			}
			withMockCmd(t, &mockCmd{run: func(_ string, args ...string) ([]byte, error) {
				t.Errorf("ran %q", args)
				return nil, nil
			}})
			_, keys, err := db.ListDBObjectBackupsAll()
			if err != nil || len(keys) != 1 {
				t.Fatalf("backups = %v, %v", keys, err)
			}
			if res := RestoreDBObjectBackup(keys[0]); res.Success {
				t.Fatal("restored with an unsafe session")
			}
		})
	}
}
