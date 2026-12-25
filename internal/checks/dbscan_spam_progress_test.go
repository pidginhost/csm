package checks

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// A large site is edited and grows every day. Its pass must still end.
func TestSpamScanFinishesWhileTheSiteIsEdited(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(2*dbSpamPageSize + 10)}
	table.serve(t)
	for scan := range 3 {
		if got := scanSpamSite(t); got.complete != (scan == 2) {
			t.Fatalf("scan %d: %+v", scan+1, got)
		}
		table.posts[scan] += " edited"
		table.posts = append(table.posts, harmlessSpamPost)
	}
	// What changed behind the position is seen in the next pass.
	table.posts[1] = cloakedSpamPost
	if got := scanSpamSite(t); got.spam == "" {
		t.Errorf("next pass missed the edited post: %+v", got)
	}
}

// A blog gets a small part of the time in a large network, but a server needs
// as long for one page there as anywhere else.
func TestSpamScanMovesOnWithASmallShare(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);",
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 200*time.Millisecond)
	blogs := make([]string, 20)
	for i := range blogs {
		blogs[i] = strconv.Itoa(i + 2)
	}
	posts := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 10)}
	tableRe := regexp.MustCompile(`FROM (\S+posts)`)
	mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, query string, args ...any) ([]string, error) {
		switch {
		case strings.Contains(query, "FROM wp_blogs"):
			return blogs, nil
		case !isSpamPostQuery(query):
			return databaseCoverageHealthyRows(query), nil
		case tableRe.FindStringSubmatch(query)[1] != "wp_2_posts":
			return nil, nil
		}
		select {
		case <-time.After(30 * time.Millisecond):
			return posts.answer(query, args...)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	if first := scanSpamSite(t); first.complete || posts.served != dbSpamPageSize {
		t.Fatalf("first scan: %+v, %d posts served", first, posts.served)
	}
	if second := scanSpamSite(t); !second.complete || posts.served != len(posts.posts) {
		t.Errorf("second scan: %+v, %d posts served", second, posts.served)
	}
}

func TestSpamScanSlowQueryLeavesTimeForTheFirstPost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			time.Sleep(dbSpamPageCheckLimit + time.Second)
			return []string{"1\t" + cloakedSpamPost}, nil
		})
		got, whole := countWPSpamPosts("alice", wpDBCreds{queryCtx: t.Context()}, "wp_")
		if !whole || got["viagra"] != 1 {
			t.Errorf("slow query skipped a readable post: %v, whole=%t", got, whole)
		}
	})
}

func TestSpamScanInterruptedPageCannotHideAnEarlierID(t *testing.T) {
	pager := spamPostPager{limit: 3, query: func(string) ([]string, error) {
		return []string{"2\tfirst", "3\tinterrupted", "1\t" + cloakedSpamPost}, nil
	}}
	done, err := pager.next(func(content string) bool { return content == "first" })
	if err != nil || done || pager.last != 2 || !pager.skipped {
		t.Errorf("a retry after ID %d would miss post 1: done=%t, skipped=%t, err=%v", pager.last, done, pager.skipped, err)
	}
}

func TestSpamScanRejectsInvalidBlogLists(t *testing.T) {
	for _, invalid := range []string{"", "1", "2", "3\t", "18446744073709551616"} {
		t.Run(strconv.Quote(invalid), func(t *testing.T) {
			withDatabaseCoverageInstalls(t, map[string]string{
				"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);",
			}, nil)
			withSiteQuery(t, func(_, q string, _ ...any) ([]string, error) {
				if strings.Contains(q, "wp_blogs") {
					return []string{"2", invalid}, nil
				}
				return databaseCoverageHealthyRows(q), nil
			})
			if got := scanSpamSite(t); got.complete || got.warning == "" {
				t.Errorf("scan accepted an incomplete network: %+v", got)
			}
			withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
			res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp")
			if res.Checked || res.Resolved {
				t.Errorf("re-check accepted an incomplete network: %+v", res)
			}
		})
	}
}

// Blogs that need a different number of scans must still finish together, or
// the findings of the network would never retire.
func TestSpamScanBlogsOfDifferentSizeFinishTogether(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);",
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	tables := map[string]*spamPostsTable{
		"wp_posts":   {posts: harmlessSpamPosts(2*dbSpamPageSize + 1)},
		"wp_2_posts": {posts: harmlessSpamPosts(3*dbSpamPageSize + 1)},
		"wp_3_posts": {posts: harmlessSpamPosts(3)},
	}
	tableRe := regexp.MustCompile(`FROM (\S+posts)`)
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, args ...any) ([]string, error) {
		if strings.Contains(query, "FROM wp_blogs") {
			return []string{"2", "3"}, nil
		}
		if !isSpamPostQuery(query) {
			return databaseCoverageHealthyRows(query), nil
		}
		return tables[tableRe.FindStringSubmatch(query)[1]].answer(query, args...)
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	for scan := 1; scan <= 4; scan++ {
		if got := scanSpamSite(t); got.complete != (scan == 4) {
			t.Fatalf("scan %d: %+v", scan, got)
		}
	}
	// The network starts over as a whole.
	tables["wp_posts"].posts[0] = cloakedSpamPost
	if got := scanSpamSite(t); got.complete || got.spam == "" {
		t.Errorf("next pass: %+v", got)
	}
}

// A row CSM cannot use hides its post. The scan that ends the pass must know
// about it even when an earlier scan came across it.
func TestSpamScanRemembersAnUnusableRow(t *testing.T) {
	for name, broken := range map[string]string{
		"no content": "5", "repeated ID": "4\ttext", "signed ID": "-5\ttext", "ID out of range": "18446744073709551616\ttext",
		"blank row": "\t", "empty field": "5\t ", "escaped whitespace": "5\t\\n\\t", "null field": "5\tNULL", "extra column": "5\ttext\textra",
	} {
		t.Run(name, func(t *testing.T) {
			withSpamScanSite(t)
			withFreshStore(t)
			withSpamScanBudget(t, 0)
			table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 2)}
			table.posts[dbSpamPageSize] = cloakedSpamPost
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
				t.Errorf("first scan: %+v", got)
			}
			// The posts after the unusable row are still searched.
			if got := scanSpamSite(t); got.complete || got.warning == "" || !strings.Contains(got.spam, "at least 1 posts") {
				t.Errorf("scan that ends the pass: %+v", got)
			}
			table.posts[4] = cloakedSpamPost
			if got := scanSpamSite(t); got.spam == "" {
				t.Errorf("next pass did not read the post: %+v", got)
			}
			if got := scanSpamSite(t); !got.complete || !strings.Contains(got.spam, "(2 posts,") {
				t.Errorf("end of the next pass: %+v", got)
			}
		})
	}
}

func TestSpamScanRestartsWhenTheLoginChanges(t *testing.T) {
	const path = "/home/alice/public_html/wp-config.php"
	configs := map[string]string{path: databaseCoverageConfig("alice_wp")}
	withDatabaseCoverageInstalls(t, configs, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	first := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
	second := &spamPostsTable{posts: []string{cloakedSpamPost}}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, q string, args ...any) ([]string, error) {
		if !isSpamPostQuery(q) {
			return databaseCoverageHealthyRows(q), nil
		}
		if c.User == "second" {
			return second.answer(q, args...)
		}
		return first.answer(q, args...)
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	if got := scanSpamSite(t); got.complete || first.served != dbSpamPageSize {
		t.Fatal(got)
	}
	configs[path] = strings.Replace(configs[path], "fixture", "second", 1)
	if got := scanSpamSite(t); !got.complete || got.spam == "" || second.served != 1 {
		t.Errorf("new login inherited the old position: %+v", got)
	}
}

func TestSpamScanReleasesFinishedBlogs(t *testing.T) {
	for _, mode := range []string{"inactive blog", "stalled sibling", "failed sibling"} {
		t.Run(mode, func(t *testing.T) {
			withDatabaseCoverageInstalls(t, map[string]string{
				"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);",
			}, nil)
			withFreshStore(t)
			withSpamScanBudget(t, 0)
			previous := dbSpamPageCheckLimit
			t.Cleanup(func() { dbSpamPageCheckLimit = previous })
			main := &spamPostsTable{posts: harmlessSpamPosts(2*dbSpamPageSize + 1)}
			blog := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
			round := 0
			withSiteQuery(t, func(_, q string, args ...any) ([]string, error) {
				if strings.Contains(q, "FROM wp_blogs") {
					if round == 3 && mode == "inactive blog" {
						return nil, nil
					}
					return []string{"2"}, nil
				}
				if strings.Contains(q, "FROM wp_2_posts") {
					dbSpamPageCheckLimit = previous
					if isSpamPostQuery(q) {
						return blog.answer(q, args...)
					}
				}
				if isSpamPostQuery(q) {
					if round == 3 && mode == "failed sibling" {
						return nil, &mysql.MySQLError{Number: 1146}
					}
					return main.answer(q, args...)
				}
				return databaseCoverageHealthyRows(q), nil
			})
			for round = 1; round <= 3; round++ {
				if round == 3 && mode == "stalled sibling" {
					dbSpamPageCheckLimit = 0
				}
				wantComplete := round == 3 && mode == "inactive blog"
				if got := scanSpamSite(t); got.complete != wantComplete {
					t.Fatalf("scan %d: %+v", round, got)
				}
			}
			blog.posts[0] = cloakedSpamPost
			if got := scanSpamSite(t); got.spam == "" || got.complete {
				t.Errorf("next scan did not restart the finished blog: %+v", got)
			}
			if mode == "stalled sibling" && main.served != len(main.posts) {
				t.Errorf("read the main blog again, served %d posts", main.served)
			}
		})
	}
}

// Installs can share a database user while one configuration has an outdated
// password. Its refused login must not cost the other install its position.
func TestSpamScanKeepsItsPositionWhenAnotherInstallFails(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('DB_PASSWORD', 'current');",
		"/home/alice/shop/wp-config.php":        databaseCoverageConfig("alice_wp") + "define('DB_PASSWORD', 'outdated');",
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(2*dbSpamPageSize + 1)}
	table.posts[2*dbSpamPageSize] = cloakedSpamPost
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, q string, args ...any) ([]string, error) {
		if c.Password == "outdated" {
			return nil, &mysql.MySQLError{Number: 1045}
		}
		if isSpamPostQuery(q) {
			return table.answer(q, args...)
		}
		return databaseCoverageHealthyRows(q), nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	scanSpamSite(t)
	scanSpamSite(t)
	if got := scanSpamSite(t); got.spam == "" || got.complete {
		t.Errorf("third scan did not reach the last page: %+v", got)
	}
}

// One post can hold millions of keywords and keep the classifier busy. It must
// neither use up the scan nor hide the posts after it, and the site does not
// count as read.
func TestSpamScanMovesPastAHugePost(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	previous := dbSpamPageCheckLimit
	dbSpamPageCheckLimit = 100 * time.Millisecond
	t.Cleanup(func() { dbSpamPageCheckLimit = previous })
	huge := strings.Repeat("viagra ", 1<<20)
	table := &spamPostsTable{posts: []string{harmlessSpamPost, huge, cloakedSpamPost}}
	table.serve(t)
	start := time.Now()
	// The scan that reaches the post stops there; the next one gives it the
	// whole time and moves on; the last one reads the rest.
	for scan := 1; scan <= 3; scan++ {
		got := scanSpamSite(t)
		if got.complete || got.warning == "" || (got.spam != "") != (scan == 3) {
			t.Fatalf("scan %d: %+v", scan, got)
		}
	}
	// A partial hit counts only on the attempt that moves past the post.
	table.posts = []string{harmlessSpamPost, cloakedSpamPost + strings.Repeat("cialis ", 1<<20)}
	if got := scanSpamSite(t); got.complete || got.spam != "" || got.warning == "" {
		t.Errorf("counted an interrupted post before retrying it: %+v", got)
	}
	if got := scanSpamSite(t); got.complete || !strings.Contains(got.spam, "at least 1 posts") {
		t.Errorf("huge post with spam at its start: %+v", got)
	}
	if got := scanSpamSite(t); got.complete || got.spam != "" || got.warning == "" {
		t.Errorf("finished a pass with a skipped post: %+v", got)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

// An account scan can overlap a periodic one. Whichever saves last, the
// position covers everything before it.
func TestSpamScanOverlappingScans(t *testing.T) {
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: append([]string{cloakedSpamPost}, harmlessSpamPosts(dbSpamPageSize)...)}
	var mu sync.Mutex
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, q string, args ...any) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		return table.answer(q, args...)
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	for range 20 {
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				got, whole := countWPSpamPosts("alice", wpDBCreds{queryCtx: t.Context(), queryState: new(dbQueryState)}, "wp_")
				if whole && got["viagra"] != 1 {
					t.Errorf("a finished pass counted %v", got)
				}
			})
		}
		wg.Wait()
	}
}

// The post before the first page boundary has no lower limit: WordPress
// starts at 1, but the owner of the site can store a post under ID 0.
func TestSpamScanAndRecheckIncludeZeroID(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(_, q string, _ ...any) ([]string, error) {
		if strings.Contains(q, "ID > 0") || strings.Contains(q, "ID > ?") {
			return nil, nil
		}
		return []string{"0\t" + cloakedSpamPost}, nil
	})
	if got, whole := countWPSpamPosts("alice", wpDBCreds{queryCtx: t.Context()}, "wp_"); !whole || got["viagra"] != 1 {
		t.Errorf("scan skipped post zero: %v, whole=%t", got, whole)
	}
	if res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp"); !res.Checked || res.Resolved {
		t.Errorf("recheck skipped post zero: %+v", res)
	}
}

func TestSpamScanCancellationKeepsPosition(t *testing.T) {
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: append(harmlessSpamPosts(dbSpamPageSize), cloakedSpamPost)}
	table.serve(t)
	scan := func(ctx context.Context) (map[string]int, bool) {
		return countWPSpamPosts("alice", wpDBCreds{queryCtx: ctx, queryState: new(dbQueryState)}, "wp_")
	}
	if _, whole := scan(t.Context()); whole {
		t.Fatal("expected partial pass")
	}
	ctx, cancel := context.WithCancel(t.Context())
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
		cancel()
		return nil, nil
	})
	defer cancel()
	if _, whole := scan(ctx); whole {
		t.Error("accepted a canceled query")
	}
	table.serve(t)
	if got, whole := scan(t.Context()); !whole || got["viagra"] != 1 || table.served != len(table.posts) {
		t.Errorf("lost position on cancellation: %v, whole=%t, %d posts served", got, whole, table.served)
	}
}

func TestSpamScanKeepsProgressBeforeAnotherSiteCancels(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
		"/home/bob/public_html/wp-config.php":   databaseCoverageConfig("bob_wp"),
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: append(harmlessSpamPosts(dbSpamPageSize), cloakedSpamPost)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	withSiteQuery(t, func(db, q string, args ...any) ([]string, error) {
		if !isSpamPostQuery(q) {
			return databaseCoverageHealthyRows(q), nil
		}
		if db == "bob_wp" {
			cancel()
			return nil, ctx.Err()
		}
		return table.answer(q, args...)
	})
	CheckDatabaseContent(ctx, nil, nil)
	if ctx.Err() == nil || table.served != dbSpamPageSize {
		t.Fatal("expected cancellation after the first page")
	}
	withSpamScanSite(t)
	if got := scanSpamSite(t); !got.complete || got.spam == "" || table.served != len(table.posts) {
		t.Errorf("lost progress from the earlier site: %+v", got)
	}
}

func TestSpamScanReleasesFinishedSiteBeforeAnotherCancels(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
		"/home/bob/public_html/wp-config.php":   databaseCoverageConfig("bob_wp"),
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
	cancelAt := func(site string, wantServed int) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		withSiteQuery(t, func(db, q string, args ...any) ([]string, error) {
			if db == site {
				cancel()
				return nil, ctx.Err()
			}
			if isSpamPostQuery(q) {
				return table.answer(q, args...)
			}
			return databaseCoverageHealthyRows(q), nil
		})
		CheckDatabaseContent(ctx, nil, nil)
		if ctx.Err() == nil || table.served != wantServed {
			t.Fatalf("canceling at %s: served %d posts, want %d", site, table.served, wantServed)
		}
	}
	cancelAt("bob_wp", dbSpamPageSize)
	cancelAt("alice_wp", dbSpamPageSize)
	cancelAt("bob_wp", len(table.posts))
	withSpamScanSite(t)
	table.serve(t)
	table.posts[0] = cloakedSpamPost
	if got := scanSpamSite(t); got.complete || got.spam == "" || got.warning == "" {
		t.Errorf("completed site kept its old position: %+v", got)
	}
}

func TestSpamScanPartialCountCoversOnlyThisScan(t *testing.T) {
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
		if isSpamPostQuery(q) {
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
