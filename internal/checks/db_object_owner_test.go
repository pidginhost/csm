package checks

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

const (
	aliceConfig = "/home/alice/public_html/wp-config.php"
	bobConfig   = "/home/bob/public_html/wp-config.php"
	bobObject   = "bobs_secret_logic"
)

func ownerTestConfig(db, user string) string {
	return "<?php\ndefine('DB_NAME','" + db + "');\ndefine('DB_USER','" + user + "');\ndefine('DB_PASSWORD','x');\n$table_prefix='wp_';\n"
}

// withBobsObjects gives the database bob_wp one object of each kind. Only the
// logins listed in grants hold privileges on it.
func withBobsObjects(t *testing.T, malicious bool, grants map[string][]string) {
	t.Helper()
	body := "SELECT '" + bobObject + "'"
	if malicious {
		body += " INTO OUTFILE '/tmp/x'"
	}
	withRootQuery(t, func(_, query string, args ...any) ([]string, error) {
		if len(args) == 0 || args[0] != "bob_wp" {
			return nil, nil
		}
		switch {
		case strings.HasPrefix(query, "SELECT ACTION_STATEMENT"), strings.HasPrefix(query, "SELECT EVENT_DEFINITION"), strings.HasPrefix(query, "SELECT ROUTINE_DEFINITION"):
			return []string{body}, nil
		case strings.Contains(query, "INFORMATION_SCHEMA.TRIGGERS"):
			return []string{"bob_trigger\t" + body}, nil
		case strings.Contains(query, "INFORMATION_SCHEMA.EVENTS"):
			return []string{"bob_event\t" + body}, nil
		case strings.Contains(query, "INFORMATION_SCHEMA.ROUTINES"):
			return []string{"bob_procedure\tPROCEDURE\t" + body, "bob_function\tFUNCTION\t" + body}, nil
		}
		return nil, nil
	})
	previous := siteLoginCheck
	t.Cleanup(func() { siteLoginCheck = previous })
	siteLoginCheck = func(_ context.Context, user, _, schema string, privileges ...string) (string, error) {
		if len(privileges) == 0 {
			t.Error("a login without any privilege proves nothing")
		}
		for _, p := range privileges {
			if schema != "bob_wp" || !slices.Contains(grants[user], p) {
				return "", errors.New("refused")
			}
		}
		return "localhost", nil
	}
}

var allObjectGrants = []string{"TRIGGER", "EVENT", "ALTER ROUTINE"}

func requireObjectOwner(t *testing.T, findings []alert.Finding, owner string) {
	t.Helper()
	if len(findings) != 4 {
		t.Errorf("%d findings, want one for each kind: %+v", len(findings), findings)
	}
	for _, f := range findings {
		text := f.Message + "\n" + f.Details
		if f.TenantID != owner {
			t.Errorf("%s belongs to %q, want %q", f.Check, f.TenantID, owner)
		}
		if owner != "" {
			if !strings.Contains(f.Details, "Account: "+owner+"\n") || !strings.Contains(text, bobObject) {
				t.Errorf("%s lost its account or code:\n%s", f.Check, text)
			}
			continue
		}
		if strings.Contains(text, "alice") || strings.Contains(text, "Account:") || strings.Contains(text, "/home") || strings.Contains(text, bobObject) {
			t.Errorf("%s names an account or shows code:\n%s", f.Check, text)
		}
		if !strings.Contains(text, "bob_wp") {
			t.Errorf("%s does not name the database:\n%s", f.Check, text)
		}
	}
}

// The account writes the database name in its configuration, so the name
// alone must not show it the code of another account.
func TestDBObjectsOfAnotherAccountStayPrivate(t *testing.T) {
	for _, malicious := range []bool{true, false} {
		withDatabaseCoverageInstalls(t, map[string]string{aliceConfig: ownerTestConfig("bob_wp", "alice_u")}, nil)
		withBobsObjects(t, malicious, map[string][]string{"bob_u": allObjectGrants})
		findings := CheckDatabaseObjects(t.Context(), &config.Config{}, nil)
		requireObjectOwner(t, findings, "")
		for _, f := range findings {
			if want := map[bool]alert.Severity{true: alert.Critical, false: alert.Warning}[malicious]; f.Severity != want {
				t.Errorf("%s has severity %v, want %v", f.Check, f.Severity, want)
			}
		}
		// An account scan gives its account to every finding without one.
		requireObjectOwner(t, stampTenantIDIfEmpty(findings, "alice"), "")
	}
}

func TestDBObjectsOwnerProvenByLogin(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{bobConfig: ownerTestConfig("bob_wp", "bob_u")}, nil)
	withBobsObjects(t, true, map[string][]string{"bob_u": allObjectGrants})
	requireObjectOwner(t, CheckDatabaseObjects(t.Context(), &config.Config{}, nil), "bob")

	// A login that may not see the code of an object proves nothing for it.
	withBobsObjects(t, true, map[string][]string{"bob_u": {"SELECT", "TRIGGER"}})
	for _, f := range CheckDatabaseObjects(t.Context(), &config.Config{}, nil) {
		if want := map[bool]string{true: "bob"}[f.Check == "db_malicious_trigger"]; f.TenantID != want {
			t.Errorf("%s belongs to %q, want %q", f.Check, f.TenantID, want)
		}
	}
}

// The finding of the owner is complete. A second one without an owner, only
// because another site names the same database, would be noise.
func TestDBObjectsReportedOnceForTheProvenOwner(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		aliceConfig: ownerTestConfig("bob_wp", "alice_u"),
		bobConfig:   ownerTestConfig("bob_wp", "bob_u"),
	}, nil)
	withBobsObjects(t, true, map[string][]string{"bob_u": allObjectGrants})
	requireObjectOwner(t, CheckDatabaseObjects(t.Context(), &config.Config{}, nil), "bob")
}

// cPanel lists the databases of each account in a file that only root can
// write. With it, a site keeps its findings when its password is outdated.
func TestDBObjectsOwnerFromPanelList(t *testing.T) {
	const mysqlList = `"MYSQL":{"owner":"bob","server":"localhost","noprefix":{},"dbs":{"bob_wp":"localhost"},"dbusers":{"bob_u":{"server":"localhost","dbs":{"bob_wp":"localhost"}}}}`
	const pgsqlList = `"PGSQL":{"owner":"bob","server":"localhost","noprefix":{},"dbs":{"other":"localhost"},"dbusers":{}}`
	const listed = `{"version":1,` + pgsqlList + `,` + mysqlList + `}`
	for name, tc := range map[string]struct {
		config, list, owner string
	}{
		"listed":           {bobConfig, listed, "bob"},
		"no PGSQL":         {bobConfig, `{` + mysqlList + `,"version":1}`, "bob"},
		"not listed":       {bobConfig, strings.ReplaceAll(listed, "bob_wp", "bob_shop"), ""},
		"other owner":      {bobConfig, strings.ReplaceAll(listed, `"owner":"bob"`, `"owner":"carol"`), ""},
		"postgres only":    {bobConfig, strings.ReplaceAll(strings.ReplaceAll(listed, "bob_wp", "x"), `"other"`, `"bob_wp"`), ""},
		"unreadable list":  {bobConfig, "{", ""},
		"another account":  {aliceConfig, listed, ""},
		"no list at all":   {bobConfig, "", ""},
		"unexpected shape": {bobConfig, `{"MYSQL":[]}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{tc.config: ownerTestConfig("bob_wp", "outdated")}
			if tc.list != "" {
				files["/var/cpanel/databases/bob.json"] = tc.list
			}
			withDatabaseCoverageInstalls(t, files, nil)
			withBobsObjects(t, true, nil)
			requireObjectOwner(t, CheckDatabaseObjects(t.Context(), &config.Config{}, nil), tc.owner)
		})
	}
}

// The operator accepted these objects under the name of their owner.
func TestDBObjectAllowlistCoversUnprovenOwner(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{aliceConfig: ownerTestConfig("bob_wp", "alice_u")}, nil)
	cfg := &config.Config{}
	cfg.Detection.DBObjectAllowlist = []string{"bob:bob_wp:trigger:bob_trigger", "bob:bob_wp:event:bob_event", "bob:bob_wp:procedure:bob_procedure", "bob:other_wp:function:bob_function"}
	withBobsObjects(t, false, nil)
	if got := CheckDatabaseObjects(t.Context(), cfg, nil); len(got) != 1 || got[0].Check != "db_unexpected_function" {
		t.Errorf("findings: %+v", got)
	}
	withBobsObjects(t, true, nil)
	if got := CheckDatabaseObjects(t.Context(), cfg, nil); len(got) != 4 {
		t.Errorf("the list hid malicious objects: %+v", got)
	}
}

// The token is part of the trigger's code.
func TestMagicTokenOfUnprovenOwnerStaysPrivate(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{aliceConfig: ownerTestConfig("bob_wp", "alice_u")}, nil)
	withBobsObjects(t, true, nil)
	previousTokens, previousScan := magicTokensOf, magicTokenScanner
	t.Cleanup(func() { magicTokensOf, magicTokenScanner = previousTokens, previousScan })
	magicTokensOf = func(string) []string { return []string{"Ab1cdefghij"} }
	magicTokenScanner = func(context.Context, string, wpDBCreds, []string) ([]alert.Finding, error) {
		t.Error("searched a site for the token of another account")
		return nil, nil
	}
	ctx, whole := withIncompleteCheckCollector(t.Context())
	CheckDatabaseObjects(ctx, &config.Config{}, nil)
	if !whole.contains("db_objects") {
		t.Error("the skipped search counts as done")
	}
}

func TestDBObjectRecheckFollowsTheOwner(t *testing.T) {
	const object = "Schema: bob_wp\nKind: trigger\nName: bob_trigger"
	for name, tc := range map[string]struct {
		details, db string
		grants      []string
		checked     bool
	}{
		"owner":             {"Account: bob\n" + object, "bob_wp", allObjectGrants, true},
		"login refused":     {"Account: bob\n" + object, "bob_wp", nil, false},
		"site moved away":   {"Account: bob\n" + object, "bob_new", allObjectGrants, false},
		"owner not named":   {object, "bob_wp", nil, true},
		"old wrong account": {"Account: alice\n" + object, "bob_wp", allObjectGrants, false},
	} {
		t.Run(name, func(t *testing.T) {
			withDatabaseCoverageInstalls(t, map[string]string{
				aliceConfig: ownerTestConfig("bob_wp", "alice_u"),
				bobConfig:   ownerTestConfig(tc.db, "bob_u"),
			}, nil)
			withBobsObjects(t, true, map[string][]string{"bob_u": tc.grants})
			for _, malicious := range []bool{true, false} {
				if res := verifyDBObject(tc.details, malicious); res.Checked != tc.checked || res.Resolved {
					t.Errorf("malicious=%t: %+v", malicious, res)
				}
			}
		})
	}
	// An object that is gone needs no owner.
	withRootQuery(t, func(string, string, ...any) ([]string, error) { return nil, nil })
	if res := verifyDBObject("Account: alice\n"+object, true); !res.Checked || !res.Resolved {
		t.Errorf("object is gone: %+v", res)
	}
}
