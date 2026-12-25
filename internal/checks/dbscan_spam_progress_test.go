package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestSpamScanRejectsBrokenPages(t *testing.T) {
	for name, broken := range map[string]string{
		"dropped blank row": " ", "missing content": "5", "empty content": "5\t", "duplicate ID": "4\ttext", "extra column": "5\ttext\textra", "overflow": "18446744073709551616\ttext",
	} {
		t.Run(name, func(t *testing.T) {
			withSpamScanSite(t)
			withFreshStore(t)
			withSpamScanBudget(t, 0)
			table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 2)}
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, q string, args ...any) ([]string, error) {
				if !isSpamPostQuery(q) {
					return databaseCoverageHealthyRows(q), nil
				}
				rows, err := table.answer(q, args...)
				if table.queries == 1 {
					rows[4] = broken
				}
				return rows, err
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			if got := scanSpamSite(t); got.complete || got.warning == "" {
				t.Errorf("accepted a damaged page: %+v", got)
			}
			table.posts[4] = cloakedSpamPost
			if got := scanSpamSite(t); got.complete || got.spam == "" {
				t.Errorf("advanced past unread post: %+v", got)
			}
		})
	}
	t.Run("over limit", func(t *testing.T) {
		withSpamScanSite(t)
		withSiteQuery(t, func(_, q string, _ ...any) ([]string, error) {
			if isSpamPostQuery(q) && !strings.Contains(q, fmt.Sprintf("ID > %d", dbSpamPageSize+1)) {
				rows := make([]string, dbSpamPageSize+1)
				for i := range rows {
					rows[i] = fmt.Sprintf("%d\t%s", i+1, harmlessSpamPost)
				}
				return rows, nil
			}
			return databaseCoverageHealthyRows(q), nil
		})
		if got := scanSpamSite(t); got.complete || got.warning == "" {
			t.Errorf("accepted an oversized page: %+v", got)
		}
	})
}

func TestSpamScanRequiresUnchangedEarlierPages(t *testing.T) {
	for _, mode := range []string{"edited", "restored", "cleaned"} {
		t.Run(mode, func(t *testing.T) {
			withSpamScanSite(t)
			withFreshStore(t)
			withSpamScanBudget(t, 0)
			table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 4)}
			if mode == "cleaned" {
				table.posts[0] = cloakedSpamPost
			}
			table.serve(t)
			if got := scanSpamSite(t); got.complete {
				t.Fatal("expected saved position")
			}
			if mode == "restored" {
				table.posts = table.posts[:2]
			}
			table.posts[0] = cloakedSpamPost
			if mode == "cleaned" {
				table.posts[0] = harmlessSpamPost
			}
			got := scanSpamSite(t)
			if got.complete || got.spam != "" || got.warning == "" {
				t.Errorf("accepted obsolete progress: %+v", got)
			}
			if got := scanSpamSite(t); (got.spam != "") != (mode != "cleaned") {
				t.Errorf("did not revisit first page: %+v", got)
			}
		})
	}
}

func TestSpamScanConcurrentReaders(t *testing.T) {
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	entered, release := make(chan struct{}), make(chan struct{})
	prior := runMySQLQuery
	runMySQLQuery = func(c wpDBCreds, q string) []string {
		if c.queryOwner == "first" {
			close(entered)
			<-release
		}
		return nil
	}
	t.Cleanup(func() { runMySQLQuery = prior })
	scan := func(stage string) spamPostCounts {
		return countWPSpamPosts("alice", wpDBCreds{queryCtx: t.Context(), queryState: new(dbQueryState), queryOwner: stage}, "wp_", "'revision'")
	}
	done := make(chan spamPostCounts)
	go func() { done <- scan("first") }()
	<-entered
	second := scan("second")
	close(release)
	if first := <-done; !first.whole || second.whole {
		t.Errorf("concurrent scans both claimed coverage: %t %t", first.whole, second.whole)
	}
}

func TestSpamScanStopsAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withSpamScanSite(t)
		withSpamScanBudget(t, time.Second)
		mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, q string, _ ...any) ([]string, error) {
			if isSpamPostQuery(q) {
				end, ok := ctx.Deadline()
				if !ok || time.Until(end) > time.Second {
					t.Error("page query outlives the site budget")
				}
				time.Sleep(time.Second)
				return nil, nil
			}
			return databaseCoverageHealthyRows(q), nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		if got := scanSpamSite(t); got.complete || !strings.Contains(got.warning, "posts_remaining=1") {
			t.Errorf("accepted a late empty reply: %+v", got)
		}
	})
}

func TestSpamScanCancellationKeepsPosition(t *testing.T) {
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: append(harmlessSpamPosts(dbSpamPageSize), cloakedSpamPost)}
	table.serve(t)
	scan := func(ctx context.Context) spamPostCounts {
		return countWPSpamPosts("alice", wpDBCreds{queryCtx: ctx, queryState: new(dbQueryState)}, "wp_", "'revision'")
	}
	if scan(t.Context()).whole {
		t.Fatal("expected partial pass")
	}
	ctx, cancel := context.WithCancel(t.Context())
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
		cancel()
		return nil, nil
	})
	defer cancel()
	if scan(ctx).whole {
		t.Error("accepted a canceled query")
	}
	table.serve(t)
	if got := scan(t.Context()); !got.whole || got.total["viagra"] != 1 {
		t.Errorf("lost position on cancellation: %+v", got)
	}
}

func TestDBRecheckSpamRejectsIncompleteContent(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	for _, row := range []string{"1\t", "1\tNULL", "1\ttext\textra"} {
		withSiteQuery(t, func(string, string, ...any) ([]string, error) { return []string{row}, nil })
		if res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp"); res.Checked || res.Resolved {
			t.Errorf("accepted %q: %+v", row, res)
		}
	}
}

func TestSpamScanAndRecheckIncludeZeroID(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(_, q string, _ ...any) ([]string, error) {
		if strings.Contains(q, "ID > 0") || strings.Contains(q, "ID > ?") {
			return nil, nil
		}
		return []string{"0\t" + cloakedSpamPost}, nil
	})
	if got := countWPSpamPosts("alice", wpDBCreds{queryCtx: t.Context()}, "wp_", "'revision'"); !got.whole || got.total["viagra"] != 1 {
		t.Errorf("scan skipped post zero: %+v", got)
	}
	if res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp"); !res.Checked || res.Resolved {
		t.Errorf("recheck skipped post zero: %+v", res)
	}
}

func TestSpamScanGrowingTableRevisitsEarlyPosts(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
	table.serve(t)
	if got := scanSpamSite(t); got.complete || got.spam != "" {
		t.Fatal(got)
	}
	table.posts[0] = cloakedSpamPost
	for range 5 {
		table.posts = append(table.posts, harmlessSpamPosts(dbSpamPageSize)...)
		got := scanSpamSite(t)
		if got.complete || got.warning == "" {
			t.Fatalf("growing table declared clean: %+v", got)
		}
		if got.spam != "" {
			return
		}
	}
	t.Error("never returned to the beginning")
}

func TestDBRecheckSpamRejectsChangedPages(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	table := &spamPostsTable{posts: harmlessSpamPosts(dbVerifyPostSearchLimit + 1)}
	withSiteQuery(t, func(_, q string, args ...any) ([]string, error) {
		rows, err := table.answer(q, args...)
		table.posts[0] = cloakedSpamPost
		return rows, err
	})
	if res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp"); res.Checked || res.Resolved {
		t.Errorf("accepted changed posts: %+v", res)
	}
}

func TestDBRecheckSpamUsesSameCandidates(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(_, q string, args ...any) ([]string, error) {
		// On a case-sensitive column, only the other keyword selected this post.
		if !strings.Contains(fmt.Sprint(q, args), "%pharma%") {
			return nil, nil
		}
		return []string{"1\t<div style=\"display:none\">Viagra and pharma</div>"}, nil
	})
	if res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp"); !res.Checked || res.Resolved {
		t.Errorf("missed a post selected by another keyword: %+v", res)
	}
}

func TestSpamScanSharesQueryDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withDatabaseCoverageInstalls(t, map[string]string{"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);"}, nil)
		withSpamScanBudget(t, time.Second)
		queries := 0
		mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, q string, _ ...any) ([]string, error) {
			if strings.Contains(q, "FROM wp_blogs") {
				return []string{"2", "3"}, nil
			}
			if isSpamPostQuery(q) {
				queries++
				end, _ := ctx.Deadline()
				time.Sleep(min(time.Second, time.Until(end)))
				return nil, ctx.Err()
			}
			return databaseCoverageHealthyRows(q), nil
		})
		start := time.Now()
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		got := scanSpamSite(t)
		if got.complete || got.warning == "" || queries != 3 || time.Since(start) > time.Second {
			t.Errorf("slow network: %+v, %d queries in %s", got, queries, time.Since(start))
		}
	})
}

func TestSpamScanPartialCountExcludesUnverifiedHits(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(2*dbSpamPageSize + 1)}
	table.posts[0] = cloakedSpamPost
	table.serve(t)
	if got := scanSpamSite(t); !strings.Contains(got.spam, "at least 1 posts") {
		t.Fatal(got)
	}
	table.posts[0] = harmlessSpamPost
	table.posts[dbSpamPageSize] = cloakedSpamPost
	if got := scanSpamSite(t); !strings.Contains(got.spam, "at least 1 posts") || got.complete {
		t.Errorf("counted obsolete hits: %+v", got)
	}
}

func TestSpamScanMatcherChunkBoundaries(t *testing.T) {
	sp, _ := lookupSpamPattern("viagra")
	for i := -6; i <= 6; i++ {
		content := strings.Repeat(" ", (64<<10)+i) + "viagra <!--abcd-->"
		if !contentHasSpamContextUntil(t.Context(), content, sp) {
			t.Errorf("missed keyword near chunk boundary at offset %d", i)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if contentHasSpamContextUntil(ctx, content, sp) {
			t.Fatal("classified after cancellation")
		}
	}
}

func TestSpamShortReplyWithMoreCandidates(t *testing.T) {
	withSpamScanSite(t)
	table := &spamPostsTable{posts: []string{harmlessSpamPost, cloakedSpamPost}}
	withSiteQuery(t, func(_, q string, args ...any) ([]string, error) {
		if !isSpamPostQuery(q) && !strings.Contains(q, "`wp_posts`") {
			return databaseCoverageHealthyRows(q), nil
		}
		rows, err := table.answer(q, args...)
		// The endpoint caps replies below the requested page size.
		if len(rows) > 1 {
			rows = rows[:1]
		}
		return rows, err
	})
	if got := scanSpamSite(t); got.spam == "" {
		t.Error("short page hid the second post")
	}
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	if res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp"); !res.Checked || res.Resolved {
		t.Errorf("short reply resolved live spam: %+v", res)
	}
}

func TestSpamScanStaggeredLoginsFinishTogether(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
		"/home/alice/shop/wp-config.php":        strings.Replace(databaseCoverageConfig("alice_wp"), "fixture", "second", 1),
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
	first := true
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, q string, args ...any) ([]string, error) {
		if isSpamPostQuery(q) || strings.Contains(q, "SELECT MAX(ID)") {
			if first && c.User == "second" {
				return nil, fmt.Errorf("temporarily unavailable")
			}
			return table.answer(q, args...)
		}
		return databaseCoverageHealthyRows(q), nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	if got := scanSpamSite(t); got.complete || !strings.Contains(got.warning, "query_failed=1") {
		t.Fatal(got)
	}
	first = false
	if got := scanSpamSite(t); got.complete || !strings.Contains(got.warning, "posts_remaining=1") {
		t.Fatal(got)
	}
	if got := scanSpamSite(t); !got.complete || got.warning != "" {
		t.Errorf("aliases alternate forever: %+v", got)
	}
	if got := scanSpamSite(t); got.complete || !strings.Contains(got.warning, "posts_remaining=2") {
		t.Errorf("both logins must start over: %+v", got)
	}
}
