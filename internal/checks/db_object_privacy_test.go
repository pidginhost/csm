package checks

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestDBObjectPanelProofNeedsLocalInventory(t *testing.T) {
	const listed = `{"version":1,"PGSQL":{"dbs":{}},"MYSQL":{"owner":"bob","server":"localhost","dbs":{"bob_wp":"localhost"},"dbusers":{},"noprefix":{}}}`
	for _, change := range [][2]string{
		{`"version":1`, `"version":2`},
		{`"MYSQL"`, `"mysql"`},
		{`"PGSQL":{"dbs":{}}`, `"PGSQL":null`},
		{`"PGSQL":{"dbs":{}}`, `"PGSQL":{"dbs":[]}`},
		{`"server":"localhost"`, `"server":"remote"`},
		{`"bob_wp":"localhost"`, `"bob_wp":"remote"`},
		{`"bob_wp":"localhost"`, `"bob_wp":null`},
		{`"bob_wp":"localhost"`, `"bob_wp":{}`},
		{`"owner":"bob"`, `"owner":"alice","owner":"bob"`},
		{`"dbusers":{}`, `"dbusers":[]`},
		{`"noprefix":{}`, `"unexpected":{}`},
	} {
		withDatabaseCoverageInstalls(t, map[string]string{"/var/cpanel/databases/bob.json": strings.Replace(listed, change[0], change[1], 1)}, nil)
		if panelListsDatabase("bob", "bob_wp") {
			t.Errorf("unexpected panel entry accepted: %s", change[1])
		}
	}
}

func TestDBObjectAnonymousMetadata(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{aliceConfig: ownerTestConfig("bob_wp", "alice_u")}, nil)
	withBobsObjects(t, true, nil)
	findings := CheckDatabaseObjects(t.Context(), nil, nil)
	requireObjectOwner(t, findings, "")
	for _, f := range findings {
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "alice") || strings.Contains(string(data), "/home") {
			t.Errorf("%s exposes its referring site", f.Check)
		}
	}
	h := dbObjectFinding{Schema: "shop\nAccount: alice", Kind: dbObjectProcedure, Name: "/home/alice/site user: alice", IsMalw: true}
	f := stampTenantIDIfEmpty([]alert.Finding{h.toFinding()}, "alice")[0]
	if !DBObjectOwnerUnknown(f) || f.TenantID != "" || extractAccountFromFinding(f) != "" || strings.Contains(f.Details, "user: ") {
		t.Error("object identifiers supplied an account")
	}
	withRootQuery(t, func(_, _ string, args ...any) ([]string, error) {
		if len(args) < 3 || args[0] != h.Schema || args[len(args)-2] != h.Name {
			t.Error("recheck changed the object identity")
		}
		return []string{"SELECT 1 INTO OUTFILE 'x'"}, nil
	})
	if res := verifyDBObject(f.Details, true); !res.Checked || res.Resolved {
		t.Errorf("recheck: %+v", res)
	}
}

func TestDBObjectProofInterruptedKeepsHits(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{aliceConfig: ownerTestConfig("bob_wp", "alice_u")}, nil)
	withBobsObjects(t, true, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	siteLoginCheck = func(context.Context, string, string, string, ...string) (string, error) {
		cancel()
		return "", context.Canceled
	}
	requireObjectOwner(t, CheckDatabaseObjects(ctx, nil, nil), "")
}

func TestDBObjectOwnerChangesDuringTokenGap(t *testing.T) {
	st := newCrontabTestStore(t)
	const check = "db_malicious_trigger"
	const token = "db_magic_token_user"
	previousTokens, previousScan := magicTokensOf, magicTokenScanner
	t.Cleanup(func() { magicTokensOf, magicTokenScanner = previousTokens, previousScan })
	magicTokensOf = func(string) []string { return []string{"fixture"} }
	magicTokenScanner = func(_ context.Context, account string, _ wpDBCreds, _ []string) ([]alert.Finding, error) {
		return []alert.Finding{{Check: token, Message: account}}, nil
	}
	old := classifyDBObject("alice", "bob_wp", dbObjectTrigger, "bob_trigger", "SELECT 'old code' INTO OUTFILE 'x'").toFinding()
	old.TenantID = "alice"
	old.CoverageScope = state.UnitScope(dbContentDedupKey("alice", wpDBCreds{dbName: "bob_wp"}, ""), filepath.Dir(aliceConfig))
	st.SetLatestFindings([]alert.Finding{old})
	alice, bob := ownerTestConfig("bob_wp", "alice_u"), ownerTestConfig("bob_wp", "bob_u")
	run := func(files map[string]string, prove bool, want string, wantToken bool) {
		t.Helper()
		withDatabaseCoverageInstalls(t, files, nil)
		var grants map[string][]string
		if prove {
			grants = map[string][]string{"bob_u": allObjectGrants}
		}
		withBobsObjects(t, true, grants)
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_objects", CheckDatabaseObjects}}, "deep", true)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		objects, users := 0, 0
		for _, f := range st.LatestFindings() {
			switch f.Check {
			case check:
				objects++
				if f.TenantID != want || strings.Contains(f.Details, "old code") || strings.Contains(f.CoverageScope, "alice") || want == "" && strings.Contains(f.CoverageScope, "/home") {
					t.Errorf("wrong object owner %q, want %q or metadata retained", f.TenantID, want)
				}
			case token:
				users++
				if f.TenantID != "bob" {
					t.Errorf("token user for %q", f.TenantID)
				}
			}
		}
		if objects != 1 || (users == 1) != wantToken || users > 1 {
			t.Errorf("%d objects and %d users, want one object, token user %t", objects, users, wantToken)
		}
	}
	run(map[string]string{aliceConfig: alice}, false, "", false)
	run(map[string]string{aliceConfig: alice, bobConfig: bob}, true, "bob", true)
	run(map[string]string{aliceConfig: alice, bobConfig: bob}, false, "", true)
	run(map[string]string{aliceConfig: alice, bobConfig: bob}, true, "bob", true)
	run(map[string]string{aliceConfig: alice, bobConfig: "<?php"}, false, "", true)
	run(map[string]string{aliceConfig: alice}, false, "", false)
}

func TestDBObjectUnrelatedAllowlistSuffix(t *testing.T) {
	h := dbObjectFinding{Schema: "shop", Kind: dbObjectTrigger, Name: "x"}
	if allowsDBObject(map[string]bool{"bob:other:shop:trigger:x": true}, h) {
		t.Error("suffix of a different database suppressed the warning")
	}
}

func TestDBObjectSchemaComparisonAlwaysChecksBytes(t *testing.T) {
	for _, field := range []string{"TRIGGER_SCHEMA", "EVENT_SCHEMA", "ROUTINE_SCHEMA"} {
		query := exactSchema(field)
		if strings.Contains(query, "OR @@lower_case_table_names <> 0)") || !strings.Contains(query, "BINARY") || !strings.Contains(query, "LOWER(") {
			t.Errorf("%s loses exact comparison on case-insensitive servers", field)
		}
	}
}

func TestDBObjectAnonymousReportDoesNotHideCritical(t *testing.T) {
	critical := classifyDBObject("", "shop", dbObjectTrigger, "x", "SELECT 1 INTO OUTFILE 'x'").toFinding()
	warning := classifyDBObject("bob", "shop", dbObjectTrigger, "x", "SELECT 1").toFinding()
	if got := dropOwnedElsewhere([]alert.Finding{critical, warning}); len(got) != 2 {
		t.Error("a later warning hid an observed malicious trigger")
	}
}

func TestDBObjectUnresolvedAccountCannotOwn(t *testing.T) {
	withSiteLogin(t, nil)
	if ownsDBObjects(t.Context(), "", wpDBCreds{dbHost: "localhost", dbName: "shop"}, dbObjectTrigger) {
		t.Error("accepted a login without an account")
	}
}

func TestDBObjectNamesSurviveCatalogRead(t *testing.T) {
	const name = " leading"
	withRootQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "INFORMATION_SCHEMA.TRIGGERS") {
			return []string{name + "\tSELECT 1 INTO OUTFILE 'x'"}, nil
		}
		return nil, nil
	})
	hits := requireDBObjects(t, "alice", wpDBCreds{dbName: "shop"})
	if len(hits) != 1 || hits[0].Name != name {
		t.Fatal("catalog changed the object name")
	}
}

func TestDBObjectDiscoveryGapWithoutConfigs(t *testing.T) {
	st := newCrontabTestStore(t)
	const root = "/home/alice/site"
	old := alert.Finding{Check: "db_malicious_event", CoverageScope: state.SiteScopes(root)}
	st.SetLatestFindings([]alert.Finding{old})
	ctx, gaps := WithCoverageGaps(t.Context())
	check := namedCheck{"db_objects", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		markSiteUnread(ctx, "db_objects", root)
		return nil
	}}
	found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{check}, "deep", true)
	StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
	if !containsFindingCheck(st.LatestFindings(), old.Check) {
		t.Error("empty discovery lost unread site findings")
	}
}

func TestDBObjectSharedCoverageAfterOwnerRemoval(t *testing.T) {
	st := newCrontabTestStore(t)
	withBobsObjects(t, true, map[string][]string{"bob_u": allObjectGrants})
	for _, files := range []map[string]string{
		{aliceConfig: ownerTestConfig("bob_wp", "alice_u"), bobConfig: ownerTestConfig("bob_wp", "bob_u")},
		{aliceConfig: "<?php"},
	} {
		withDatabaseCoverageInstalls(t, files, nil)
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_objects", CheckDatabaseObjects}}, "deep", true)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		if !containsFindingCheck(st.LatestFindings(), "db_malicious_trigger") {
			t.Error("lost the unread site's object when the proven site disappeared")
		}
	}
}

func TestDBObjectGrantOnDifferentServer(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{bobConfig: ownerTestConfig("bob_wp", "bob_u")}, nil)
	withBobsObjects(t, true, nil)
	siteLoginCheck = func(context.Context, string, string, string, ...string) (string, error) {
		return "/other/mysql.sock", nil
	}
	requireObjectOwner(t, CheckDatabaseObjects(t.Context(), nil, nil), "")
	if res := verifyDBObject("Account: bob\nSchema: bob_wp\nKind: trigger\nName: bob_trigger", true); res.Checked {
		t.Error("recheck used proof from another server")
	}
}

func TestDBObjectPanelRejectsMixedInventory(t *testing.T) {
	const listed = `{"version":1,"PGSQL":{"dbs":{}},"MYSQL":{"owner":"bob","server":"localhost","dbs":{"bob_wp":"localhost","other":null},"dbusers":{},"noprefix":{}}}`
	withDatabaseCoverageInstalls(t, map[string]string{"/var/cpanel/databases/bob.json": listed}, nil)
	if panelListsDatabase("bob", "bob_wp") {
		t.Error("accepted a malformed database list")
	}
}

func TestDBObjectLegacyUnreadScopeStaysPrivate(t *testing.T) {
	root := filepath.Dir(aliceConfig)
	for _, scope := range []string{
		state.SiteScopes(root),
		state.UnitScope(dbContentDedupKey("alice", wpDBCreds{dbName: "bob_wp"}, ""), root),
	} {
		testLegacyObjectScope(t, scope)
	}
}

func testLegacyObjectScope(t *testing.T, scope string) {
	st := newCrontabTestStore(t)
	old := classifyDBObject("", "bob_wp", dbObjectTrigger, "bob_trigger", "SELECT 1 INTO OUTFILE 'x'").toFinding()
	old.CoverageScope = scope
	old.Site = &alert.SiteBinding{Root: filepath.Dir(aliceConfig)}
	st.SetLatestFindings([]alert.Finding{old})
	withDatabaseCoverageInstalls(t, map[string]string{aliceConfig: "<?php", bobConfig: ownerTestConfig("bob_wp", "bob_u")}, nil)
	withBobsObjects(t, true, nil)
	ctx, gaps := WithCoverageGaps(t.Context())
	found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_objects", CheckDatabaseObjects}}, "deep", true)
	StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
	got := st.LatestFindings()
	if !containsFindingCheck(got, old.Check) {
		t.Fatal("missing trigger")
	}
	for _, f := range got {
		if f.Site != nil {
			t.Error("merge reattached a legacy site binding")
		}
		if strings.Contains(f.CoverageScope, "/home") {
			t.Error("merge reattached a legacy site path")
		}
	}
}

func TestDBObjectTokenRecheckRequiresOwnership(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteLogin(t, context.Canceled)
	withSiteQuery(t, func(string, string, ...any) ([]string, error) {
		t.Error("searched users before proving ownership of the trigger")
		return nil, nil
	})
	details := "Account: alice\nSchema: alice_wp\nTable prefix: wp_\nToken: Ab1" + rand.Text() + "\nUser ID: 5"
	if res := verifyDBMagicTokenUser("", details); res.Checked || res.Resolved {
		t.Error("verified a token for an unconfirmed owner")
	}
}
