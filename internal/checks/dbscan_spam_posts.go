package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

const dbSpamPageSize = 200

// dbSpamScanBudget bounds the time one site's spam search takes from the
// other sites of a scan. A site chooses its server, which can promise more
// posts forever. It is checked between pages: stopping a page halfway would
// leave a slow site where it was, scan after scan.
var dbSpamScanBudget = 30 * time.Second

// dbSpamPageCheckLimit bounds the search inside one page of posts. A single
// post can hold millions of keywords.
var dbSpamPageCheckLimit = 30 * time.Second

var errSpamPage = errors.New("the database did not return a usable page of posts")

// spamPostPager reads the published posts that mention any spam keyword, in
// ID order. Scans and re-checks select the same posts: the classifier ignores
// case, so in a case-sensitive column one keyword can lead to another.
type spamPostPager struct {
	table   string
	limit   int
	last    string // ID of the last post read; empty before the first, whose ID can be 0
	skipped bool   // a row was unusable, so its post was not read
	query   func(string) ([]string, error)
}

// next hands the posts of one page to visit, and reports whether they were
// the last ones. When visit returns false the page ends before that post.
func (p *spamPostPager) next(visit func(content string) bool) (bool, error) {
	likes := make([]string, 0, len(dbSpamPatterns))
	for _, sp := range dbSpamPatterns {
		likes = append(likes, "post_content LIKE '"+mysqlEscapeForLike(sp.likeFragment)+"'")
	}
	after := ""
	if p.last != "" {
		after = " AND ID > " + p.last
	}
	rows, err := p.query(fmt.Sprintf("SELECT ID, post_content FROM %s WHERE post_status='publish' AND post_type NOT IN (%s) AND (%s)%s ORDER BY ID LIMIT %d",
		p.table, nonScannablePostTypesSQLList(), strings.Join(likes, " OR "), after, p.limit))
	if err != nil {
		return false, err
	}
	if len(rows) > p.limit {
		return false, errSpamPage
	}
	start := p.last
	for _, row := range rows {
		id, content, ok := splitSpamCandidate(row)
		postID, err := strconv.ParseUint(id, 10, 64)
		last, _ := strconv.ParseUint(p.last, 10, 64)
		if !ok || err != nil || (p.last != "" && postID <= last) {
			p.skipped = true
			continue
		}
		if !visit(content) {
			return false, nil
		}
		p.last = strconv.FormatUint(postID, 10)
	}
	if len(rows) < p.limit {
		return true, nil
	}
	if p.last == start {
		return false, errSpamPage
	}
	return false, nil
}

// spamScanGroup holds the finished passes of one coverage scope until the
// scope is done. Its findings retire only when every blog and login finishes
// in the same scan. If each started over on its own, passes of different
// length would hardly ever end together.
type spamScanGroup struct {
	pending  bool
	finished []store.ScanCursorRecord
}

func (g *spamScanGroup) settle(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	for _, position := range g.finished {
		if g.pending {
			saveSpamPosition(position)
		} else {
			clearSpamPosition(position)
		}
	}
}

// countWPSpamPosts counts the cloaked spam posts of one blog for each keyword.
// A blog that needs more time than one scan has continues from its saved
// position in the next scan. whole means the pass over the blog has ended, and
// the counts then cover all of it: that scan retires what it does not report,
// and may not have seen the spam itself. Before that they cover this scan.
func countWPSpamPosts(user string, creds wpDBCreds, prefix string) (counts map[string]int, whole bool) {
	state := creds.queryState
	if state == nil {
		state = new(dbQueryState)
		creds.queryState = state
	}
	counts = make(map[string]int)
	if state.halted {
		return counts, false
	}
	parent := creds.queryCtx
	if parent == nil {
		parent = context.Background()
	}
	started := time.Now()
	share := state.spamShare(creds.multisite)
	defer func() { state.spamTime += time.Since(started) }()

	// Installs can share a database. If one continued or cleared the pass of
	// another, neither would read every post in a pass of its own.
	position := loadSpamPosition(user, dbContentDedupKey(user, creds, prefix, "config="+state.configPath))
	resumed := position.LastPath != ""
	pager := spamPostPager{
		table:   prefix + "posts",
		limit:   dbSpamPageSize,
		last:    position.LastPath,
		skipped: position.Skipped,
		query: func(sql string) ([]string, error) {
			failures := state.failureCount()
			rows := runMySQLQuery(creds, sql)
			if state.failureCount() != failures {
				return nil, errSpamPage
			}
			return rows, nil
		},
	}
	for done := false; !done; {
		ctx, cancel := context.WithTimeout(parent, dbSpamPageCheckLimit)
		var err error
		done, err = pager.next(func(content string) bool {
			var hits []string
			for _, sp := range dbSpamPatterns {
				if contentHasSpamContextUntil(ctx, content, sp) {
					hits = append(hits, sp.keyword)
				}
			}
			// A post counts for all its keywords or is read again.
			if ctx.Err() != nil {
				return false
			}
			for _, keyword := range hits {
				counts[keyword]++
			}
			return true
		})
		stopped := ctx.Err() != nil
		cancel()
		if parent.Err() != nil {
			// A canceled scan says nothing about the site.
			markCheckIncomplete(parent, "db_content")
			return counts, false
		}
		if err != nil {
			// Start over next time. Waiting at a page that keeps failing
			// would leave the posts before it unread.
			markCheckIncomplete(parent, "db_content")
			if resumed {
				clearSpamPosition(position)
			}
			return counts, false
		}
		if done {
			break
		}
		if stopped || time.Since(started) >= share {
			markCheckIncomplete(parent, "db_content")
			state.postsRemaining = true
			saveSpamPosition(advanceSpamPosition(position, pager, counts))
			return counts, false
		}
	}
	position = advanceSpamPosition(position, pager, counts)
	if resumed {
		if state.spamGroup != nil {
			state.spamGroup.finished = append(state.spamGroup.finished, position)
		} else {
			clearSpamPosition(position)
		}
	}
	if position.Skipped {
		markCheckIncomplete(parent, "db_content")
		return counts, false
	}
	return position.Hits, true
}

func advanceSpamPosition(position store.ScanCursorRecord, pager spamPostPager, counts map[string]int) store.ScanCursorRecord {
	hits := make(map[string]int, len(counts))
	for _, seen := range []map[string]int{position.Hits, counts} {
		for keyword, n := range seen {
			hits[keyword] += n
		}
	}
	position.LastPath, position.Skipped, position.Hits = pager.last, pager.skipped, hits
	return position
}

// loadSpamPosition returns where the last scan of these posts stopped, or the
// start of a new pass.
func loadSpamPosition(user, scope string) store.ScanCursorRecord {
	check := "db_spam_injection:" + scope
	if db := store.Global(); db != nil {
		position, found, err := db.GetScanCursor(user, check)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db_content: reading the spam scan position for %s: %v\n", user, err)
		} else if _, err = strconv.ParseUint(position.LastPath, 10, 64); found && err == nil {
			return position
		}
	}
	return store.ScanCursorRecord{Account: user, Check: check}
}

func saveSpamPosition(position store.ScanCursorRecord) {
	db := store.Global()
	if db == nil || position.LastPath == "" {
		return
	}
	if err := db.PutScanCursor(position); err != nil {
		fmt.Fprintf(os.Stderr, "db_content: saving the spam scan position for %s: %v\n", position.Account, err)
	}
}

func clearSpamPosition(position store.ScanCursorRecord) {
	db := store.Global()
	if db == nil {
		return
	}
	if err := db.DeleteScanCursor(position.Account, position.Check); err != nil {
		fmt.Fprintf(os.Stderr, "db_content: clearing the spam scan position for %s: %v\n", position.Account, err)
	}
}
