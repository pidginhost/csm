package checks

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
)

const dbSpamPageSize = 200

// A site chooses its server, which can promise more posts forever.
var dbSpamScanBudget = 30 * time.Second
var errSpamBudget = errors.New("spam search time exhausted")

// Account and periodic scans can overlap. Only one may advance or delete
// a given cursor. Waiting behind its query would spend another site's time.
var activeSpamScans sync.Map

// Logins and blogs sharing one coverage scope can finish on different
// scans. Keep the last checkpoint until every sibling catches up, or two
// equally large passes a scan apart will alternate forever. The next scan
// must still validate all earlier rows before declaring the scope complete.
type spamScanGroup struct {
	db        *store.DB
	pending   bool
	completed []store.ScanCursorRecord
}

func (group *spamScanGroup) finish(ctx context.Context) {
	for _, position := range group.completed {
		if !group.pending && ctx.Err() == nil {
			clearSpamPosition(group.db, position)
		}
		activeSpamScans.Delete(position.Check)
	}
}

type spamPostCounts struct {
	total map[string]int
	whole bool
}

// The Go classifier checks all keywords in a candidate. On a case-sensitive
// column another keyword may be the only reason SQL selected this post.
func spamPostPredicate() string {
	likes := make([]string, 0, len(dbSpamPatterns))
	for _, sp := range dbSpamPatterns {
		likes = append(likes, "post_content LIKE '"+mysqlEscapeForLike(sp.likeFragment)+"'")
	}
	return "(" + strings.Join(likes, " OR ") + ")"
}

// A multi-page read spans separate database connections, sometimes days
// apart. Verify the ordered IDs and bodies against one statement before
// accepting the accumulated counts. Modification dates are user-editable.
func spamDigest(previous, row string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(previous+row)))
}

func spamPostDigest(previous string, id uint64, content string) string {
	return spamDigest(previous, fmt.Sprintf("%d\t%x", id, sha256.Sum256([]byte(content))))
}

func spamDigestQuery(from string, n int) string {
	return fmt.Sprintf("SELECT ID, SHA2(CONVERT(post_content USING utf8mb4), 256) %s ORDER BY ID LIMIT %d", from, n+1)
}

func spamDigestMatches(ctx context.Context, rows []string, n int, want string) bool {
	if len(rows) != n {
		return false
	}
	var got string
	for _, row := range rows {
		if ctx.Err() != nil {
			return false
		}
		got = spamDigest(got, row)
	}
	return got == want
}

func validSpamContent(s string) bool {
	return s != "NULL" && strings.TrimSpace(s) != "" && !strings.ContainsRune(s, '\t')
}

// spamPostReader shares the row contract and page validation between scans
// and re-checks. A re-check may stop at a positive match, never at a miss.
type spamPostReader struct {
	table    string
	deadline time.Time
	limit    int
	query    func(string) ([]string, error)
}

var errSpamPage = errors.New("incomplete spam post page")

// A reply can arrive at the deadline before the context timer runs.
func spamReadError(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); ok && !time.Now().Before(end) {
		return errSpamBudget
	}
	return nil
}

func (r spamPostReader) read(ctx context.Context, position *store.ScanCursorRecord, postTypeExcl string, visit func(string) (bool, error)) (bool, error) {
	after, _ := strconv.ParseUint(position.LastPath, 10, 64)
	// Freeze the upper bound on the first resume. Appends cannot keep the
	// cursor away from the beginning indefinitely.
	if position.LastPath != "" && position.SpamEnd == 0 {
		rows, err := r.query("SELECT MAX(ID) FROM " + r.table)
		if err != nil {
			return false, err
		}
		if len(rows) != 1 {
			return false, errSpamPage
		}
		end, err := strconv.ParseUint(rows[0], 10, 64)
		if err != nil || end < after {
			return false, errSpamPage
		}
		position.SpamEnd = end
	}
	verify := position.SpamRows > 0
	from := fmt.Sprintf("FROM %s WHERE post_status='publish' AND post_type NOT IN (%s) AND %s", r.table, postTypeExcl, spamPostPredicate())
	for {
		// NO_AUTO_VALUE_ON_ZERO permits a real post with ID zero.
		cursor := ""
		if position.SpamRows > 0 {
			cursor = fmt.Sprintf(" AND ID > %d", after)
		}
		if position.SpamEnd != 0 {
			cursor += fmt.Sprintf(" AND ID <= %d", position.SpamEnd)
		}
		rows, err := r.query(fmt.Sprintf("SELECT ID, CONVERT(post_content USING utf8mb4) %s%s ORDER BY ID LIMIT %d", from, cursor, r.limit))
		if err != nil {
			return false, err
		}
		if len(rows) > r.limit {
			return false, errSpamPage
		}
		if len(rows) > 0 && position.SpamRows > 0 {
			verify = true
		}
		for _, row := range rows {
			if ctx.Err() != nil {
				return false, spamReadError(ctx)
			}
			id, field, ok := strings.Cut(row, "\t")
			postID, err := strconv.ParseUint(id, 10, 64)
			if !ok || err != nil || !validSpamContent(field) {
				return false, errSpamPage
			}
			if (position.SpamRows > 0 && postID <= after) || (position.SpamEnd != 0 && postID > position.SpamEnd) {
				return false, errSpamPage
			}
			content := mysqlclient.BatchUnescape(field)
			if found, err := visit(content); found || err != nil {
				return found, err
			}
			after = postID
			position.LastPath = strconv.FormatUint(postID, 10)
			position.SpamRows++
			position.SpamDigest = spamPostDigest(position.SpamDigest, postID, content)
		}
		// An endpoint can return fewer rows than requested. Only an
		// empty page confirms there are no more IDs after this one.
		if len(rows) == 0 {
			if verify {
				proof, err := r.query(spamDigestQuery(from, position.SpamRows))
				if err != nil {
					return false, err
				}
				if ctx.Err() != nil {
					return false, spamReadError(ctx)
				}
				if !spamDigestMatches(ctx, proof, position.SpamRows, position.SpamDigest) {
					return false, errSpamPage
				}
			}
			return false, spamReadError(ctx)
		}
		if len(rows) == r.limit && !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
			return false, errSpamBudget
		}
	}
}

// Only fresh hits are a lower bound while a pass is incomplete. Earlier
// counts may include posts that have since been edited or removed.
func countWPSpamPosts(user string, creds wpDBCreds, prefix, postTypeExcl string) (counts spamPostCounts) {
	state := creds.queryState
	if state == nil {
		state = new(dbQueryState)
		creds.queryState = state
	}
	parent := creds.queryCtx
	if parent == nil {
		parent = context.Background()
	}
	defer func() {
		if !counts.whole {
			markCheckIncomplete(parent, "db_content")
		}
	}()
	key := "db_spam_injection:" + dbContentDedupKey(user, creds, prefix, "login="+creds.dbUser, state.configPath)
	if _, busy := activeSpamScans.LoadOrStore(key, struct{}{}); busy {
		state.postsRemaining = true
		return counts
	}
	heldByGroup := false
	defer func() {
		if !heldByGroup {
			activeSpamScans.Delete(key)
		}
	}()
	started := time.Now()
	defer func() { state.spamTime += time.Since(started) }()
	deadline := started.Add(state.spamBudget(creds.multisite))
	ctx := parent
	// A zero budget gives one page per invocation.
	if dbSpamScanBudget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadlineCause(parent, deadline, errSpamBudget)
		defer cancel()
	}
	creds.queryCtx = ctx
	creds.queryStage = "spam_posts"
	db := store.Global()
	if state.spamGroup != nil {
		db = state.spamGroup.db
	}
	position := loadSpamPosition(db, user, key)
	resumed := position.LastPath != ""
	failures := state.failureCount()
	reader := spamPostReader{
		table:    prefix + "posts",
		limit:    dbSpamPageSize,
		deadline: deadline,
		query: func(sql string) ([]string, error) {
			if err := spamReadError(ctx); err != nil {
				return nil, err
			}
			if state.halted {
				return nil, errSpamPage
			}
			rows := runMySQLQuery(creds, sql)
			if state.halted || state.failureCount() != failures {
				return nil, errSpamPage
			}
			return rows, spamReadError(ctx)
		},
	}
	counts.total = make(map[string]int)
	_, err := reader.read(ctx, &position, postTypeExcl, func(content string) (bool, error) {
		// Commit a row and its hits together, even if the deadline races the
		// last keyword. An interrupted row will be read again.
		var hits []string
		for _, sp := range dbSpamPatterns {
			if contentHasSpamContextUntil(ctx, content, sp) {
				hits = append(hits, sp.keyword)
			}
			if ctx.Err() != nil {
				return false, spamReadError(ctx)
			}
		}
		for _, keyword := range hits {
			counts.total[keyword]++
		}
		return false, nil
	})
	if spamReadError(parent) != nil {
		return counts
	}
	for keyword, n := range counts.total {
		position.Hits[keyword] += n
	}
	if errors.Is(err, errSpamBudget) || (err == nil && spamReadError(ctx) != nil) {
		state.postsRemaining = true
		if position.SpamRows > 0 {
			saveSpamPosition(db, position)
		}
		return counts
	}
	// A failed page invalidates the pass. A canceled caller must leave the
	// previous checkpoint alone, even if a successful reply raced cancellation.
	if resumed {
		if err == nil && state.spamGroup != nil {
			state.spamGroup.completed = append(state.spamGroup.completed, position)
			heldByGroup = true
		} else if !clearSpamPosition(db, position) {
			return counts
		}
	}
	if err == nil && spamReadError(ctx) == nil {
		counts.whole = true
		counts.total = position.Hits
	}
	return counts
}

func loadSpamPosition(db *store.DB, user, key string) store.ScanCursorRecord {
	if db != nil {
		p, ok, err := db.GetScanCursor(user, key)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db_content: reading the spam scan position for %s: %v\n", user, err)
		}
		if ok {
			id, err := strconv.ParseUint(p.LastPath, 10, 64)
			if err == nil && p.Account == user && p.Check == key && p.SpamRows > 0 && len(p.SpamDigest) == sha256.Size*2 && (p.SpamEnd == 0 || p.SpamEnd >= id) {
				if p.Hits == nil {
					p.Hits = make(map[string]int)
				}
				return p
			}
		}
	}
	return store.ScanCursorRecord{Account: user, Check: key, Hits: make(map[string]int)}
}

func saveSpamPosition(db *store.DB, position store.ScanCursorRecord) {
	if db != nil {
		if err := db.PutScanCursor(position); err != nil {
			fmt.Fprintf(os.Stderr, "db_content: saving the spam scan position for %s: %v\n", position.Account, err)
		}
	}
}

func clearSpamPosition(db *store.DB, position store.ScanCursorRecord) bool {
	if db != nil {
		if err := db.DeleteScanCursor(position.Account, position.Check); err != nil {
			fmt.Fprintf(os.Stderr, "db_content: clearing the spam scan position for %s: %v\n", position.Account, err)
			return false
		}
	}
	return true
}
