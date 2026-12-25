package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// One result over the limit says nothing about the other tables. The account
// can store such values on purpose, so they must not switch off other checks.
func TestOversizedResultKeepsOtherChecksRunning(t *testing.T) {
	const multisite = "define('MULTISITE', true);"
	queries := func(oversized string) (seen []string, got spamScan) {
		withDatabaseCoverageInstalls(t, map[string]string{
			"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + multisite,
		}, nil)
		mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, q string, _ ...any) ([]string, error) {
			seen = append(seen, q)
			if strings.Contains(q, "FROM wp_blogs") {
				return []string{"2"}, nil
			}
			if oversized != "" && strings.Contains(q, oversized) {
				return nil, mysqlclient.ErrResultTooLarge
			}
			return databaseCoverageHealthyRows(q), nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		got = scanSpamSite(t)
		return seen, got
	}
	healthy, got := queries("")
	if !got.complete || got.warning != "" {
		t.Fatalf("healthy network: %+v", got)
	}
	seen, got := queries("FROM wp_options WHERE option_value LIKE '%<script%src%'")
	if len(seen) != len(healthy) {
		t.Errorf("%d of %d queries ran after an oversized result", len(seen), len(healthy))
	}
	if got.complete || !strings.Contains(got.warning, "stage=options class=result_too_large code=0 queries=1") {
		t.Errorf("oversized result: %+v", got)
	}
}

func TestSpamScanSplitsAnOversizedPage(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	table := &spamPostsTable{posts: harmlessSpamPosts(2*dbSpamPageSize + 10), maxBytes: 40 * len(harmlessSpamPost)}
	table.posts[7] = cloakedSpamPost
	table.posts[2*dbSpamPageSize+5] = cloakedSpamPost
	table.serve(t)
	got := scanSpamSite(t)
	if !got.complete || got.warning != "" || !strings.Contains(got.spam, "(2 posts,") {
		t.Errorf("scan: %+v", got)
	}
	if table.served != len(table.posts) {
		t.Errorf("served %d posts of %d", table.served, len(table.posts))
	}
	// Failed queries are the expensive ones. They must stay the exception.
	if table.queries > 40 {
		t.Errorf("%d queries for %d posts", table.queries, len(table.posts))
	}
}

func TestSpamScanMovesPastAnOversizedPost(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	const limit = 100_000
	huge := cloakedSpamPost + strings.Repeat("text ", limit/5)
	table := &spamPostsTable{maxBytes: limit}
	table.posts = append(table.posts, huge)
	table.posts = append(table.posts, harmlessSpamPosts(20)...)
	table.posts = append(table.posts, huge, huge, cloakedSpamPost)
	table.serve(t)
	got := scanSpamSite(t)
	if got.complete || !strings.Contains(got.warning, "incomplete_content=1") || !strings.Contains(got.spam, "at least 1 posts") {
		t.Errorf("scan: %+v", got)
	}
}

// Each query sees a new snapshot. Once the single-post transfer fails, the
// next matching ID may already belong to a different, readable post.
func TestSpamScanOversizedPostDisappears(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	removed := false
	withSiteQuery(t, func(_, q string, _ ...any) ([]string, error) {
		if !isSpamPostQuery(q) {
			return databaseCoverageHealthyRows(q), nil
		}
		if strings.HasPrefix(q, "SELECT ID FROM") {
			if removed {
				return []string{"1"}, nil
			}
			return []string{"0"}, nil
		}
		if removed {
			if strings.Contains(q, "ID > 1") {
				return nil, nil
			}
			return []string{"1\t" + cloakedSpamPost}, nil
		}
		removed = strings.HasSuffix(q, " LIMIT 1")
		if removed && !strings.Contains(q, " AND ID = 0 ") {
			t.Error("single-post retry did not select the original post")
		}
		return nil, mysqlclient.ErrResultTooLarge
	})
	got := scanSpamSite(t)
	if !removed || got.complete || !strings.Contains(got.warning, "incomplete_content=1") || !strings.Contains(got.spam, "at least 1 posts") {
		t.Errorf("scan after the large post disappeared: %+v", got)
	}
}

func TestSpamScanOversizedIDQuery(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	table := &spamPostsTable{fail: func(query int) error {
		if query > 5 {
			t.Fatal("continued retrying after the ID query failed")
		}
		return mysqlclient.ErrResultTooLarge
	}}
	table.serve(t)
	got := scanSpamSite(t)
	if got.complete || !strings.Contains(got.warning, "query_failed=1") ||
		!strings.Contains(got.warning, "stage=spam_posts class=result_too_large code=0 queries=1") {
		t.Errorf("unrecoverable result after %d queries: %+v", table.queries, got)
	}
}

func TestDBRecheckSpamOversizedPostNeedsMatchingID(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	for _, ids := range [][]string{nil, {"7"}, {"7", "8"}, {"invalid"}} {
		withSiteQuery(t, func(_, q string, _ ...any) ([]string, error) {
			switch {
			case strings.HasPrefix(q, "SELECT ID FROM"):
				return ids, nil
			case strings.Contains(q, "ID > "):
				return nil, nil
			case strings.HasSuffix(q, " LIMIT 1"):
				return []string{"8\t" + harmlessSpamPost}, nil
			default:
				return nil, mysqlclient.ErrResultTooLarge
			}
		})
		res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp")
		if res.Checked || res.Resolved {
			t.Errorf("re-check accepted ID response %v: %+v", ids, res)
		}
	}
}

// Every post can be oversized. Each scan must still move on, and must not go
// on for longer than its share.
func TestSpamScanOfOversizedPostsStaysBounded(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: []string{harmlessSpamPost, harmlessSpamPost, harmlessSpamPost, cloakedSpamPost}, maxBytes: 5}
	table.serve(t)
	for scan := 1; scan <= 3; scan++ {
		before := table.queries
		got := scanSpamSite(t)
		if got.complete || !strings.Contains(got.warning, "posts_remaining=1") {
			t.Fatalf("scan %d: %+v", scan, got)
		}
		if n := table.queries - before; n > 5 {
			t.Errorf("scan %d: %d queries for one post", scan, n)
		}
	}
	table.maxBytes = 0
	if got := scanSpamSite(t); got.complete || got.spam == "" {
		t.Errorf("scan of the last post: %+v", got)
	}
}

func TestDBRecheckSpamWithOversizedPosts(t *testing.T) {
	const message = "cloaked spam keyword 'viagra' (account: alice)"
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	verify := func(table *spamPostsTable) VerifyResult {
		table.serve(t)
		return verifyDBSpamInjection(message, "Database: alice_wp")
	}
	many := harmlessSpamPosts(dbVerifyPostSearchLimit + 5)
	batch := 10 * len(harmlessSpamPost)
	if res := verify(&spamPostsTable{posts: many, maxBytes: batch}); !res.Checked || !res.Resolved {
		t.Errorf("every post was read in smaller pages: %+v", res)
	}
	if res := verify(&spamPostsTable{posts: append(many[:len(many):len(many)], cloakedSpamPost), maxBytes: batch}); !res.Checked || res.Resolved {
		t.Errorf("spam after an oversized page: %+v", res)
	}
	huge := cloakedSpamPost + strings.Repeat("text ", batch)
	if res := verify(&spamPostsTable{posts: []string{harmlessSpamPost, huge}, maxBytes: batch}); res.Checked || res.Resolved {
		t.Errorf("a post was never read: %+v", res)
	}
}
