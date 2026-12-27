package checks

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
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
	size    int // posts to ask for next, fewer than limit after an oversized page
	last    uint64
	started bool // the first post may have ID zero
	skipped bool // a row was unusable, so its post was not read
	query   func(string) ([]string, error)
}

// next hands the posts of one page to visit, and reports whether they were
// the last ones. When visit returns false the page ends before that post. A
// post that had the whole page to itself is passed over instead: no later try
// would get further, and the posts after it would stay unread. The same goes
// for a post too large to transfer on its own.
func (p *spamPostPager) next(visit func(content string) bool) (bool, error) {
	likes := make([]string, 0, len(dbSpamPatterns))
	for _, sp := range dbSpamPatterns {
		likes = append(likes, "post_content LIKE '"+mysqlEscapeForLike(sp.likeFragment)+"'")
	}
	after := ""
	if p.started {
		after = " AND ID > " + strconv.FormatUint(p.last, 10)
	}
	fetch := func(columns string, limit int) ([]string, error) {
		rows, err := p.query(fmt.Sprintf("SELECT %s FROM %s WHERE post_status='publish' AND post_type NOT IN (%s) AND (%s)%s ORDER BY ID LIMIT %d",
			columns, p.table, nonScannablePostTypesSQLList(), strings.Join(likes, " OR "), after, limit))
		if err == nil && len(rows) > limit {
			err = errSpamPage
		}
		return rows, err
	}
	size := p.size
	if size == 0 {
		size = p.limit
	}
	var rows []string
	var singleID uint64
	var err error
	// Every oversized answer costs a full transfer, so shrink fast.
	for size > 1 {
		rows, err = fetch("ID, post_content", size)
		if !errors.Is(err, mysqlclient.ErrResultTooLarge) {
			break
		}
		size = max(1, size/8)
	}
	p.size = min(p.limit, 2*size)
	if size == 1 {
		// Pin the ID before the transfer. Looking it up after a failure
		// could skip the next post if the large one went away meanwhile.
		rows, err = fetch("ID", 1)
		if err != nil {
			return false, err
		}
		if len(rows) != 1 {
			return false, errSpamPage
		}
		singleID, err = strconv.ParseUint(rows[0], 10, 64)
		if err != nil || (p.started && singleID <= p.last) {
			return false, errSpamPage
		}
		after += " AND ID = " + strconv.FormatUint(singleID, 10)
		rows, err = fetch("ID, post_content", 1)
		if errors.Is(err, mysqlclient.ErrResultTooLarge) || (err == nil && len(rows) == 0) {
			p.last, p.started, p.skipped = singleID, true, true
			return false, nil
		}
	}
	if err != nil {
		return false, err
	}
	advanced, interrupted := false, false
	for _, row := range rows {
		id, field, ok := strings.Cut(row, "\t")
		postID, err := strconv.ParseUint(id, 10, 64)
		// Batch output escapes tabs inside fields. A LIKE match cannot
		// have an empty or NULL body.
		if !ok || err != nil || (p.started && postID <= p.last) || (size == 1 && postID != singleID) ||
			field == "NULL" || strings.ContainsRune(field, '\t') {
			p.skipped = true
			continue
		}
		// Even after a timeout, check for rows the next ID range would omit.
		if interrupted {
			continue
		}
		content := mysqlclient.BatchUnescape(field)
		if strings.TrimSpace(content) == "" {
			p.skipped = true
			continue
		}
		read := visit(content)
		if !read && advanced {
			interrupted = true
			continue
		}
		p.last, p.started, advanced = postID, true, true
		if !read {
			p.skipped = true
			return false, nil
		}
	}
	if interrupted {
		return false, nil
	}
	if len(rows) < size {
		return true, nil
	}
	if !advanced {
		return false, errSpamPage
	}
	return false, nil
}

// spamScanGroup holds the finished passes of one coverage scope until the
// scope is done. Its findings retire only when every blog and login finishes
// in the same scan. If each started over on its own, passes of different
// length would hardly ever end together.
type spamScanGroup struct {
	db         *store.DB
	record     store.ScanCursorRecord // Spam holds only positions not yet visited
	pending    map[string]store.SpamPosition
	finished   map[string]store.SpamPosition
	failed     bool
	needsClear bool
}

func loadSpamGroup(user, scope string) *spamScanGroup {
	g := &spamScanGroup{
		db:       store.Global(),
		record:   store.ScanCursorRecord{Account: user, Check: "db_spam_injection:" + scope},
		pending:  make(map[string]store.SpamPosition),
		finished: make(map[string]store.SpamPosition),
	}
	if g.db != nil {
		record, found, err := g.db.GetScanCursor(user, g.record.Check)
		// A read error leaves it unknown whether an old position survives.
		g.needsClear = found || err != nil
		if err != nil {
			fmt.Fprintf(os.Stderr, "db_content: reading spam scan positions for %s: %v\n", user, err)
		} else if found {
			g.record.Spam = record.Spam
		}
	}
	return g
}

// Only the interrupted network can still have unvisited blogs. A later
// cancellation must not preserve old positions in an earlier network.
func (g *spamScanGroup) interrupt() {
	maps.Copy(g.pending, g.record.Spam)
	g.failed = true
}

// Replace the whole scope so an absent blog cannot keep a position from
// an earlier pass. Only wait for siblings making progress toward a clean read.
func (g *spamScanGroup) settle() bool {
	if g.db == nil {
		return true
	}
	var err error
	if len(g.pending) != 0 {
		if !g.failed {
			maps.Copy(g.pending, g.finished)
		}
		g.record.Spam = g.pending
		err = g.db.PutScanCursor(g.record)
	} else if g.needsClear {
		err = g.db.DeleteScanCursor(g.record.Account, g.record.Check)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "db_content: updating spam scan positions for %s: %v\n", g.record.Account, err)
	}
	return err == nil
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
	parent := creds.queryCtx
	if parent == nil {
		parent = context.Background()
	}
	if parent.Err() != nil {
		markCheckIncomplete(parent, "db_content")
		return counts, false
	}
	started := time.Now()
	share := state.blogShare(dbSpamScanBudget-state.spamTime, creds.multisite)
	defer func() { state.spamTime += time.Since(started) }()

	group := state.spamGroup
	if group == nil {
		group = loadSpamGroup(user, dbContentDedupKey(user, creds, prefix))
		defer func() {
			if !group.settle() {
				markCheckIncomplete(parent, "db_content")
				whole = false
			}
		}()
	}
	// A new login can see different posts even at the same config path.
	key := dbContentDedupKey(user, creds, prefix, state.configPath, creds.dbUser)
	position, resumed := group.record.Spam[key]
	delete(group.record.Spam, key)
	if state.halted {
		group.failed = true
		return counts, false
	}
	pager := spamPostPager{
		table:   prefix + "posts",
		limit:   dbSpamPageSize,
		last:    position.LastID,
		started: resumed,
		skipped: position.Skipped,
		query: func(sql string) ([]string, error) {
			failures := state.failureCount()
			state.spamTooLarge = false
			rows := runMySQLQuery(creds.withQueryStage("spam_posts"), sql)
			if state.spamTooLarge {
				return nil, mysqlclient.ErrResultTooLarge
			}
			if state.failureCount() != failures {
				return nil, errSpamPage
			}
			return rows, nil
		},
	}
	for done := false; !done; {
		var ctx context.Context
		var cancel context.CancelFunc
		var err error
		done, err = pager.next(func(content string) bool {
			// A slow query still counts against the site's share, but it
			// must not spend the first post's entire classification time.
			first := ctx == nil
			if first {
				ctx, cancel = context.WithTimeout(parent, dbSpamPageCheckLimit) // #nosec G118 -- canceled below, once the page is done.
			}
			var hits []string
			for _, sp := range dbSpamPatterns {
				if contentHasSpamContextUntil(ctx, content, sp) {
					hits = append(hits, sp.keyword)
				}
			}
			read := ctx.Err() == nil
			// A post that will be read again must not count twice.
			if read || first {
				for _, keyword := range hits {
					counts[keyword]++
				}
			}
			return read
		})
		stopped := ctx != nil && ctx.Err() != nil
		if cancel != nil {
			cancel()
		}
		if parent.Err() != nil {
			// A canceled scan says nothing about the site.
			if resumed {
				group.pending[key] = position
			}
			markCheckIncomplete(parent, "db_content")
			return counts, false
		}
		if err != nil {
			// Start over next time. Waiting at a page that keeps failing
			// would leave the posts before it unread.
			if errors.Is(err, mysqlclient.ErrResultTooLarge) {
				state.record("spam_posts", err)
			}
			markCheckIncomplete(parent, "db_content")
			group.failed = true
			return counts, false
		}
		if done {
			break
		}
		if stopped || time.Since(started) >= share {
			markCheckIncomplete(parent, "db_content")
			state.postsRemaining = true
			// This pass can no longer cover the blog, so do not hold its
			// finished siblings for it.
			group.failed = group.failed || pager.skipped
			group.pending[key] = advanceSpamPosition(position, pager, counts)
			return counts, false
		}
	}
	if pager.skipped {
		markCheckIncomplete(parent, "db_content")
		group.failed = true
		return counts, false
	}
	if !resumed {
		return counts, true
	}
	position = advanceSpamPosition(position, pager, counts)
	group.finished[key] = position
	return position.Hits, true
}

func advanceSpamPosition(position store.SpamPosition, pager spamPostPager, counts map[string]int) store.SpamPosition {
	hits := maps.Clone(counts)
	for keyword, n := range position.Hits {
		hits[keyword] += n
	}
	return store.SpamPosition{LastID: pager.last, Skipped: pager.skipped, Hits: hits}
}
