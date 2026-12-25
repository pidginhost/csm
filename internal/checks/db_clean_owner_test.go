package checks

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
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
		{"option", func(p bool) DBCleanResult { return DBCleanOption("alice", "widget_text", p) }, []string{"INSERT", "UPDATE"}},
		{"session", func(p bool) DBCleanResult { return DBRevokeUser("alice", 1, true, p) }, []string{"UPDATE"}},
		{"spam", func(p bool) DBCleanResult { return DBDeleteSpam("alice", p) }, []string{"DELETE"}},
		{"trigger", drop("trigger"), []string{"TRIGGER"}},
		{"event", drop("event"), []string{"EVENT"}},
		{"procedure", drop("procedure"), []string{"ALTER ROUTINE"}},
		{"function", drop("function"), []string{"ALTER ROUTINE"}},
	} {
		for _, preview := range []bool{true, false} {
			calls := 0
			siteLoginCheck = func(_ context.Context, user, password, schema string, privileges ...string) error {
				calls++
				if user != "alice_wp" || password != "x" || schema != "bob_wp" || !slices.Equal(privileges, tc.want) {
					t.Errorf("%s: asked for %v as %q on %q", tc.name, privileges, user, schema)
				}
				return errors.New("no grant")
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
	siteLoginCheck = func(_ context.Context, user, _, _ string, _ ...string) error {
		asked = append(asked, user)
		if user == "current" {
			return nil
		}
		return errors.New("refused")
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
