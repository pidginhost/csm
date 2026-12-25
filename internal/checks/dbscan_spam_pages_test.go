package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
)

const (
	harmlessSpamPost = "A clinical review of viagra in ordinary prose."
	cloakedSpamPost  = `<div style="position:absolute;left:-12623px"><a href="https://farmacia.example/viagra/">Viagra</a></div>`
)

var (
	spamCursorRe = regexp.MustCompile(`\bID > (\d+)`)
	spamLimitRe  = regexp.MustCompile(`LIMIT (\d+)\)?$`)
)

// spamPostsTable answers the way a posts table does: matching posts in ID
// order, above the requested ID when the query names one, up to its LIMIT.
type spamPostsTable struct {
	posts   []string // posts[i] has ID i+1
	queries int
	served  int
	fail    func(query int) error
	// maxBytes is the most one result may hold; 0 means any size.
	maxBytes int
}

func (p *spamPostsTable) answer(query string, args ...any) ([]string, error) {
	p.queries++
	if p.fail != nil {
		if err := p.fail(p.queries); err != nil {
			return nil, err
		}
	}
	after := 0
	if m := spamCursorRe.FindStringSubmatch(query); m != nil {
		after, _ = strconv.Atoi(m[1])
	} else if strings.Contains(query, "ID > ?") {
		after, _ = strconv.Atoi(fmt.Sprint(args[0]))
	}
	limit := len(p.posts)
	if m := spamLimitRe.FindStringSubmatch(query); m != nil {
		limit, _ = strconv.Atoi(m[1])
	}
	var rows []string
	for i := after; i < len(p.posts) && len(rows) < limit; i++ {
		if strings.HasPrefix(query, "SELECT ID FROM") {
			rows = append(rows, strconv.Itoa(i+1))
			continue
		}
		rows = append(rows, fmt.Sprintf("%d\t%s", i+1, p.posts[i]))
	}
	if p.maxBytes > 0 && len(strings.Join(rows, "")) > p.maxBytes {
		return nil, mysqlclient.ErrResultTooLarge
	}
	p.served += len(rows)
	return rows, nil
}

func isSpamPostQuery(query string) bool {
	return strings.Contains(query, "post_content LIKE '%viagra%'") && !strings.Contains(query, "post_content_filtered")
}

// serve makes the table the posts of every scanned site. Other queries find
// a clean site.
func (p *spamPostsTable) serve(t *testing.T) {
	t.Helper()
	mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, query string, args ...any) ([]string, error) {
		if isSpamPostQuery(query) {
			return p.answer(query, args...)
		}
		return databaseCoverageHealthyRows(query), ctx.Err()
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
}

func harmlessSpamPosts(n int) []string {
	posts := make([]string, n)
	for i := range posts {
		posts[i] = harmlessSpamPost
	}
	return posts
}

func withSpamScanBudget(t *testing.T, budget time.Duration) {
	t.Helper()
	previous := dbSpamScanBudget
	dbSpamScanBudget = budget
	t.Cleanup(func() { dbSpamScanBudget = previous })
}

func withSpamScanSite(t *testing.T) {
	t.Helper()
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
	}, nil)
}

type spamScan struct {
	spam     string // message of the viagra finding
	warning  string // details of the incomplete-scan finding
	complete bool   // the site's earlier findings may be retired
}

func scanSpamSite(t *testing.T) spamScan {
	t.Helper()
	ctx, collector := withIncompleteCheckCollector(t.Context())
	paths := new(coveragePathCollector)
	ctx = context.WithValue(ctx, coveragePathCollectorContextKey{}, paths)
	var got spamScan
	for _, f := range CheckDatabaseContent(ctx, nil, nil) {
		switch f.Check {
		case "db_spam_injection":
			if strings.Contains(f.Message, "'viagra'") {
				got.spam = f.Message
			}
		case "db_content_scan_incomplete":
			got.warning = f.Details
		}
	}
	got.complete = len(paths.completedScopes("db_content")) == 1 && !collector.contains("db_content")
	return got
}

func TestSpamScanReadsPastHarmlessPosts(t *testing.T) {
	for _, before := range []int{dbSpamPageSize - 1, dbSpamPageSize, dbSpamPageSize + 1, 3*dbSpamPageSize + 7} {
		withSpamScanSite(t)
		table := &spamPostsTable{posts: append(harmlessSpamPosts(before), cloakedSpamPost)}
		table.serve(t)
		got := scanSpamSite(t)
		if !strings.Contains(got.spam, "(1 posts,") {
			t.Errorf("spam after %d harmless posts: %q", before, got.spam)
		}
		if !got.complete || got.warning != "" {
			t.Errorf("after %d harmless posts: complete=%t warning=%q", before, got.complete, got.warning)
		}
	}
}

// One post can carry several keywords; each gets its own finding from one read.
func TestSpamScanChecksEveryKeywordInOnePass(t *testing.T) {
	withSpamScanSite(t)
	var all strings.Builder
	for _, sp := range dbSpamPatterns {
		fmt.Fprintf(&all, `<div style="display:none">%s</div>%s`, sp.keyword+" x", strings.Repeat(" ", 2*spamContextWindow))
	}
	table := &spamPostsTable{posts: []string{all.String()}}
	table.serve(t)
	found := 0
	for _, f := range CheckDatabaseContent(t.Context(), nil, nil) {
		if f.Check == "db_spam_injection" {
			found++
		}
	}
	if found != len(dbSpamPatterns) || table.queries != 1 {
		t.Errorf("%d keywords reported from %d queries, want %d from 1", found, table.queries, len(dbSpamPatterns))
	}
}

func TestSpamScanContinuesWhereItsTimeRanOut(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0) // one page for each scan
	posts := harmlessSpamPosts(2*dbSpamPageSize + 10)
	posts[5] = cloakedSpamPost
	posts[2*dbSpamPageSize+5] = cloakedSpamPost
	table := &spamPostsTable{posts: posts}
	table.serve(t)

	first := scanSpamSite(t)
	if !strings.Contains(first.spam, "(at least 1 posts,") || first.complete || !strings.Contains(first.warning, "posts_remaining=1") {
		t.Fatalf("first scan: %+v", first)
	}
	// Nothing new on this page: the earlier finding is retained, not repeated.
	second := scanSpamSite(t)
	if second.spam != "" || second.complete || second.warning == "" {
		t.Fatalf("second scan: %+v", second)
	}
	third := scanSpamSite(t)
	if !strings.Contains(third.spam, "(2 posts,") || !third.complete || third.warning != "" {
		t.Fatalf("last scan of the pass: %+v", third)
	}
	if table.served != len(posts) {
		t.Errorf("one pass read %d posts, want %d", table.served, len(posts))
	}

	// The next pass starts over and sees that the site was cleaned.
	table.posts = harmlessSpamPosts(10)
	if next := scanSpamSite(t); next.spam != "" || !next.complete || table.served != len(posts)+10 {
		t.Errorf("next pass: %+v, %d posts served", next, table.served)
	}
}

// A finding that only an earlier scan of the pass saw must survive the scan
// that completes the site, or completing it would retire live spam.
func TestSpamScanKeepsEarlierHitsWhenThePassEnds(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	posts := harmlessSpamPosts(dbSpamPageSize + 10)
	posts[0] = cloakedSpamPost
	table := &spamPostsTable{posts: posts}
	table.serve(t)
	scanSpamSite(t)
	if last := scanSpamSite(t); !last.complete || !strings.Contains(last.spam, "(1 posts,") {
		t.Errorf("pass ended without its earlier hit: %+v", last)
	}
}

// Two installs can use one database with different logins. If one continued
// the other's pass, neither would ever read the whole site in its own pass.
func TestSpamScanKeepsAPositionForEachLogin(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
		"/home/alice/shop/wp-config.php":        strings.Replace(databaseCoverageConfig("alice_wp"), "fixture", "second", 1),
	}, nil)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 10)}
	table.serve(t)
	if first := scanSpamSite(t); first.complete || !strings.Contains(first.warning, "posts_remaining=2") {
		t.Errorf("first scan: %+v", first)
	}
	if second := scanSpamSite(t); !second.complete || second.warning != "" {
		t.Errorf("second scan: %+v", second)
	}
}

func TestSpamScanWithoutStoreStaysIncomplete(t *testing.T) {
	withSpamScanSite(t)
	previous := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(previous) })
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
	table.serve(t)
	for range 3 {
		if got := scanSpamSite(t); got.complete || got.warning == "" {
			t.Fatalf("partly read site reported as read: %+v", got)
		}
	}
}

func TestSpamScanCannotRetireWithAStalePosition(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(dbSpamPageSize + 1)}
	table.fail = func(query int) error {
		if query == 2 {
			if err := store.Global().Close(); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	table.serve(t)
	if got := scanSpamSite(t); got.complete || table.served != dbSpamPageSize {
		t.Fatal(got)
	}
	if got := scanSpamSite(t); got.complete || got.warning == "" || table.served != len(table.posts) {
		t.Errorf("could not clear the saved position: %+v", got)
	}
	// A fresh pass can finish in one scan, but the inaccessible store
	// still holds the old position for a later scan.
	withSpamScanBudget(t, time.Minute)
	if got := scanSpamSite(t); got.complete || got.warning == "" || table.served != 2*len(table.posts) {
		t.Errorf("could not read or clear the saved position: %+v", got)
	}
}

// A position kept after a failed query would leave the posts before it unread
// for as long as the query keeps failing.
func TestSpamScanStartsOverAfterAFailedQuery(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	withSpamScanBudget(t, 0)
	table := &spamPostsTable{posts: harmlessSpamPosts(2*dbSpamPageSize + 10)}
	table.fail = func(query int) error {
		if query == 2 {
			return errors.New("result is too large")
		}
		return nil
	}
	table.serve(t)
	scanSpamSite(t)
	if got := scanSpamSite(t); got.complete || !strings.Contains(got.warning, "query_failed=1") {
		t.Fatalf("failed page: %+v", got)
	}
	table.posts[0] = cloakedSpamPost
	if got := scanSpamSite(t); !strings.Contains(got.spam, "(at least 1 posts,") {
		t.Errorf("scan after the failure did not start over: %+v", got)
	}
}

// The failure of another query of the site must not leave a finished pass open.
func TestSpamScanStartsOverWhenAnotherQueryFails(t *testing.T) {
	withSpamScanSite(t)
	withFreshStore(t)
	table := &spamPostsTable{posts: harmlessSpamPosts(3)}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, args ...any) ([]string, error) {
		switch {
		case isSpamPostQuery(query):
			return table.answer(query, args...)
		case strings.Contains(query, "wp_options"):
			return nil, &mysql.MySQLError{Number: 1146}
		}
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	scanSpamSite(t)
	table.posts[1] = cloakedSpamPost
	if got := scanSpamSite(t); !strings.Contains(got.spam, "(1 posts,") {
		t.Errorf("edited post was not read again: %+v", got)
	}
}

// The site chooses its server, which can promise more posts forever.
func TestSpamScanEndsOnAnEndlessServer(t *testing.T) {
	for name, row := range map[string]func(n int) string{
		"new posts":      func(n int) string { return fmt.Sprintf("%d\t%s", n, harmlessSpamPost) },
		"repeated posts": func(int) string { return "7\t" + harmlessSpamPost },
		"malformed":      func(int) string { return "no id" },
	} {
		t.Run(name, func(t *testing.T) {
			withSpamScanSite(t)
			withFreshStore(t)
			withSpamScanBudget(t, 50*time.Millisecond)
			n, queries := 0, 0
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
				if !isSpamPostQuery(query) {
					return databaseCoverageHealthyRows(query), nil
				}
				if queries++; queries > 100000 {
					return nil, nil
				}
				rows := make([]string, dbSpamPageSize)
				for i := range rows {
					n++
					rows[i] = row(n)
				}
				return rows, nil
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			start := time.Now()
			if got := scanSpamSite(t); got.complete || got.warning == "" {
				t.Errorf("endless site reported as read: %+v", got)
			}
			if took := time.Since(start); took > 5*time.Second || queries > 100000 {
				t.Errorf("%d queries in %v", queries, took)
			}
			// Pages without a single new post are not worth the time.
			if name != "new posts" && queries > 2 {
				t.Errorf("asked %d times for a page that leads nowhere", queries)
			}
		})
	}
}

// Blogs of a network share the time of their site, and each still moves on.
func TestSpamScanBudgetIsPerSite(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp") + "define('MULTISITE', true);",
	}, nil)
	withFreshStore(t)
	const budget = 100 * time.Millisecond
	withSpamScanBudget(t, budget)
	queries := map[string]int{}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "FROM wp_blogs") {
			return []string{"2", "3"}, nil
		}
		if !isSpamPostQuery(query) {
			return databaseCoverageHealthyRows(query), nil
		}
		table := regexp.MustCompile(`FROM (\S+posts)`).FindStringSubmatch(query)[1]
		queries[table]++
		time.Sleep(10 * time.Millisecond)
		after := 0
		if m := spamCursorRe.FindStringSubmatch(query); m != nil {
			after, _ = strconv.Atoi(m[1])
		}
		rows := make([]string, dbSpamPageSize)
		for i := range rows {
			rows[i] = fmt.Sprintf("%d\t%s", after+i+1, harmlessSpamPost)
		}
		return rows, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	scanSpamSite(t)
	// Half the time is for the main blog. Timers only run late, so each blog
	// reads at most what its share allows.
	if n := queries["wp_posts"]; n < 1 || n > 5 {
		t.Errorf("main blog read %d pages in half of %v", n, budget)
	}
	if queries["wp_2_posts"] < 1 || queries["wp_2_posts"] > 3 || queries["wp_3_posts"] < 1 {
		t.Errorf("pages for each blog: %v", queries)
	}
}

func TestDBRecheckSpamReadsEveryPost(t *testing.T) {
	const message = "cloaked spam keyword 'viagra' (account: alice)"
	for _, before := range []int{dbVerifyPostSearchLimit, 250, 1000} {
		for _, spam := range []bool{true, false} {
			withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
			table := &spamPostsTable{posts: harmlessSpamPosts(before)}
			if spam {
				table.posts = append(table.posts, cloakedSpamPost)
			}
			withSiteQuery(t, func(_, query string, args ...any) ([]string, error) { return table.answer(query, args...) })
			res := verifyDBSpamInjection(message, "Database: alice_wp")
			if !res.Checked || res.Resolved == spam {
				t.Errorf("%d harmless posts, spam=%t: %+v", before, spam, res)
			}
		}
	}
}

func TestDBRecheckSpamNeverResolvesAPartialRead(t *testing.T) {
	const message = "cloaked spam keyword 'viagra' (account: alice)"
	for name, tc := range map[string]struct {
		row  func(i int) string
		size int
	}{
		"page over the limit": {func(i int) string { return fmt.Sprintf("%d\ttext", i+1) }, dbVerifyPostSearchLimit + 1},
		"repeated post":       {func(int) string { return "4\ttext" }, 2},
		"no content":          {func(i int) string { return strconv.Itoa(i + 1) }, 1},
		"empty field":         {func(int) string { return "1\t " }, 1},
		"null field":          {func(int) string { return "1\tNULL" }, 1},
		"extra column":        {func(int) string { return "1\ttext\textra" }, 1},
		"no post ID":          {func(int) string { return "x\ttext" }, 1},
	} {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(string, string, ...any) ([]string, error) {
			rows := make([]string, tc.size)
			for i := range rows {
				rows[i] = tc.row(i)
			}
			return rows, nil
		})
		if res := verifyDBSpamInjection(message, "Database: alice_wp"); res.Checked || res.Resolved {
			t.Errorf("%s: %+v", name, res)
		}
	}
}
