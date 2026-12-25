package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestWPRecheckIncompleteInventory(t *testing.T) {
	const primary = "/home/alice/public_html/wp-config.php"
	const second = "/home/alice/shop/wp-config.php"
	const db = "Account: alice\nDatabase: alice_wp\nTable prefix: wp_\n"
	for _, tc := range []struct {
		name, config string
		discoveryErr error
	}{
		{"unreadable inventory", databaseCoverageConfig("alice_wp"), os.ErrPermission},
		{"unknown login", databaseCoverageConfig("alice_wp") + "define('DB_HOST', getenv('DB_HOST'));", nil},
		{"missing login", "<?php define('DB_NAME','alice_wp');", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withDatabaseCoverageInstalls(t, map[string]string{
				primary: databaseCoverageConfig("alice_wp"),
				second:  tc.config,
			}, tc.discoveryErr)
			withSiteQuery(t, func(string, string, ...any) ([]string, error) { return nil, nil })
			for _, res := range []VerifyResult{
				verifyDBOptionsInjection("", db+"Option: widget_text"),
				verifyDBRogueAdmin("", db+"User ID: 5"),
				verifyDBMagicTokenUser("", db+"Schema: alice_wp\nToken: Ab1cdefghij\nUser ID: 5"),
			} {
				if res.Checked || res.Resolved {
					t.Errorf("a clean site cleared another site's finding: %+v", res)
				}
			}
		})
	}
}

func TestWPRecheckLaterLoginFailure(t *testing.T) {
	withSiteLogin(t, nil)
	withRootQuery(t, func(string, string, ...any) ([]string, error) {
		t.Fatal("unexpected administrator query")
		return nil, nil
	})
	const db = "Account: alice\nDatabase: alice_wp\nTable prefix: wp_\n"
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
		"/home/alice/shop/wp-config.php":        strings.Replace(databaseCoverageConfig("alice_wp"), "fixture", "second", 1),
	}, nil)
	for _, tc := range []struct {
		verify        func(string, string) VerifyResult
		detail, match string
	}{
		{verifyDBOptionsInjection, "Option: blogname", "<script>"},
		{verifyDBSiteurlHijack, "siteurl = x", "<script>"},
		{verifyDBPostInjection, "Pattern: base64_decode", "1\tbase64_decode($x)\t"},
		{verifyDBRogueAdmin, "User ID: 5", "5"},
		{verifyDBSuspiciousAdminEmail, "Email: alice@example.org", "5"},
		{verifyDBMagicTokenUser, "Schema: alice_wp\nToken: Ab1cdefghij\nUser ID: 5", "5"},
	} {
		var users []string
		mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
			users = append(users, c.User)
			if c.User == "second" {
				return nil, errors.New("login refused")
			}
			return []string{tc.match}, nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		if res := tc.verify("", db+tc.detail); res.Checked || res.Resolved || strings.Join(users, ",") != "fixture,second" {
			t.Errorf("%s checked with logins %v: %+v", tc.detail, users, res)
		}
	}
}

func TestWPRecheckBoundsLegacyBlogEnumeration(t *testing.T) {
	withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if !strings.Contains(query, "blogs") {
			t.Fatal("queried an incomplete list of blogs")
		}
		if !strings.Contains(query, fmt.Sprintf("LIMIT %d", maxWPSecondaryBlogs+1)) {
			t.Error("unbounded blog discovery")
		}
		rows := make([]string, maxWPSecondaryBlogs+1)
		for i := range rows {
			rows[i] = fmt.Sprint(i + 2)
		}
		return rows, nil
	})
	if res := verifyDBOptionsInjection("", "Account: alice\nDatabase: alice_wp\nOption: blogname"); res.Checked || res.Resolved {
		t.Errorf("incomplete multisite result: %+v", res)
	}
}

func TestWPRecheckRequiresMatchingBaseForUsers(t *testing.T) {
	withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
		t.Fatal("queried a secondary blog as a users table")
		return nil, nil
	})
	detail := "Account: alice\nSchema: alice_wp\nTable prefix: wp_2_\nToken: Ab1cdefghij\nUser ID: 5"
	if res := verifyDBMagicTokenUser("", detail); res.Checked || res.Resolved {
		t.Errorf("matched a different install: %+v", res)
	}
}

func TestDatabaseScansWithoutSiteUser(t *testing.T) {
	withFreshStore(t)
	const root = "/home/alice/public_html"
	const path = root + "/wp-config.php"
	withDatabaseCoverageInstalls(t, map[string]string{path: "<?php define('DB_NAME','alice_wp'); $table_prefix='wp_';"}, nil)
	withSiteQuery(t, func(string, string, ...any) ([]string, error) {
		t.Error("attempted anonymous login")
		return nil, nil
	})
	withRootQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "INFORMATION_SCHEMA.TRIGGERS") {
			return []string{"trigger_name\tdisplay_name LIKE '%Ab1cdefghij%'"}, nil
		}
		return nil, nil
	})
	ctx, paths := withCoveragePathCollector(t.Context())
	CheckAdminEmailOverlap(ctx, nil, nil)
	CheckCredentialReuse(ctx, nil, nil)
	if hits := CheckDatabaseObjects(ctx, nil, nil); len(hits) != 1 || hits[0].Check != "db_malicious_trigger" {
		t.Error("missing login hid the trigger")
	}
	for _, name := range []string{"admin_overlap", "credential_reuse", "db_objects"} {
		if !paths.unreadSites(name)[root] {
			t.Errorf("%s counted the site as read", name)
		}
	}
	if _, err := QueryWPSite(ctx, path, "alice_wp", "wp_", "SELECT 1"); err == nil {
		t.Error("forensic query accepted a missing login")
	}
}

func TestWPRecheckSpamRows(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	for _, tc := range []struct {
		row     string
		checked bool
	}{
		{"missing content column", false},
		{"1\t<div style=\"display:\\nnone\">viagra</div>", true},
	} {
		withSiteQuery(t, func(string, string, ...any) ([]string, error) { return []string{tc.row}, nil })
		res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp")
		if res.Checked != tc.checked || res.Resolved {
			t.Errorf("row %q: %+v", tc.row, res)
		}
	}
}

func TestWPRecheckRejectsMalformedBlogList(t *testing.T) {
	withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "blogs") {
			return []string{"not an ID"}, nil
		}
		return nil, nil
	})
	res := verifyDBOptionsInjection("", "Account: alice\nDatabase: alice_wp\nOption: blogname")
	if res.Checked || res.Resolved {
		t.Errorf("incomplete multisite result: %+v", res)
	}
}

// The site chooses the server that answers, so it can always promise more.
func TestWPRecheckEndsWithoutAnAnswer(t *testing.T) {
	timeout := dbVerifyTimeout
	dbVerifyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { dbVerifyTimeout = timeout })
	const db = "Account: alice\nDatabase: alice_wp\nPattern: base64_decode"
	verifies := map[string]func() VerifyResult{
		"injection": func() VerifyResult { return verifyDBPostInjection("", db) },
		"spam":      func() VerifyResult { return verifyDBSpamInjection("cloaked spam keyword 'viagra'", db) },
	}
	next := 0
	page := func(size int) []string {
		rows := make([]string, size)
		for i := range rows {
			next++
			rows[i] = fmt.Sprintf("%d\tclean\t", next)
		}
		return rows
	}
	for name, size := range map[string]int{"endless pages": dbVerifyPostSearchLimit, "page over the limit": dbVerifyPostSearchLimit + 1} {
		for kind, verify := range verifies {
			withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
			queries := 0
			mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
				queries++
				if queries > 10000 {
					return nil, nil
				}
				time.Sleep(time.Millisecond)
				return page(size), ctx.Err()
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			start := time.Now()
			if res := verify(); res.Checked || res.Resolved {
				t.Errorf("%s %s: %+v", kind, name, res)
			}
			if took := time.Since(start); took > 5*time.Second || (size > dbVerifyPostSearchLimit && queries != 1) {
				t.Errorf("%s %s: %d queries in %v", kind, name, queries, took)
			}
		}
	}
}

// Discovery and every blog share the time of one re-check.
func TestRecheckSharesOneDeadline(t *testing.T) {
	const db = "Account: alice\nDatabase: alice_wp\n"
	for name, tc := range map[string]struct {
		verify func(string, string) VerifyResult
		detail string
	}{
		"option":        {verifyDBOptionsInjection, "Option: blogname"},
		"site address":  {verifyDBSiteurlHijack, "siteurl = x"},
		"post":          {verifyDBPostInjection, "Pattern: base64_decode"},
		"spam":          {verifyDBSpamInjection, ""},
		"administrator": {verifyDBRogueAdmin, "User ID: 5"},
		"email":         {verifyDBSuspiciousAdminEmail, "Email: alice@example.org"},
	} {
		withDatabaseCoverageInstalls(t, map[string]string{
			"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);",
			"/home/alice/shop/wp-config.php":        strings.Replace(databaseCoverageConfig("alice_wp"), "fixture", "second", 1),
		}, nil)
		var deadlines []time.Time
		mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
			end, _ := ctx.Deadline()
			deadlines = append(deadlines, end)
			time.Sleep(time.Millisecond)
			if strings.Contains(query, "blogs") {
				return []string{"2"}, nil
			}
			return nil, nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		tc.verify("cloaked spam keyword 'viagra'", db+tc.detail)
		if len(deadlines) < 2 {
			t.Errorf("%s: only %d queries", name, len(deadlines))
		}
		for _, end := range deadlines {
			if end.IsZero() || !end.Equal(deadlines[0]) {
				t.Errorf("%s: a query has its own deadline", name)
				break
			}
		}
	}
}
