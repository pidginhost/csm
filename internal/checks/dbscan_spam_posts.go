package checks

import (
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
// posts forever.
var dbSpamScanBudget = 30 * time.Second

// spamPostCounts is what one scan knows about a site's cloaked spam posts.
type spamPostCounts struct {
	total map[string]int  // posts per keyword since the pass over the site began
	fresh map[string]bool // keywords this scan saw itself
	whole bool            // the pass read every matching post
}

// countWPSpamPosts reads every published post that mentions a spam keyword, in
// ID order, and counts the cloaked ones. A site that needs more time than one
// scan has continues from its saved position in the next scan. Counts travel
// with the position: the scan that ends the pass retires what it does not
// report, and may not have seen the spam itself.
func countWPSpamPosts(user string, creds wpDBCreds, prefix, postTypeExcl string) spamPostCounts {
	likes := make([]string, 0, len(dbSpamPatterns))
	for _, sp := range dbSpamPatterns {
		likes = append(likes, "post_content LIKE '"+mysqlEscapeForLike(sp.likeFragment)+"'")
	}
	selectPosts := fmt.Sprintf("SELECT ID, post_content FROM %sposts WHERE post_status='publish' AND post_type NOT IN (%s) AND (%s)",
		prefix, postTypeExcl, strings.Join(likes, " OR "))

	// Installs that share a database under different logins each make their
	// own pass. Continuing another's would leave both partial forever.
	position := loadSpamPosition(user, dbContentDedupKey(user, creds, prefix, "login="+creds.dbUser))
	counts := spamPostCounts{total: position.Hits, fresh: make(map[string]bool)}
	afterID, _ := strconv.ParseUint(position.LastPath, 10, 64)
	started := time.Now()
	defer func() { creds.queryState.addSpamTime(time.Since(started)) }()
	valid := true
	for {
		failures := creds.queryState.failureCount()
		rows := runMySQLQuery(creds, fmt.Sprintf("%s AND ID > %d ORDER BY ID LIMIT %d", selectPosts, afterID, dbSpamPageSize))
		if creds.queryState.failureCount() != failures || creds.queryState.isHalted() {
			// A canceled scan says nothing about the site. After any other
			// failure the next scan starts over: waiting at a page that keeps
			// failing would leave the posts before it unread.
			if creds.queryCtx == nil || creds.queryCtx.Err() == nil {
				clearSpamPosition(position)
			}
			return counts
		}
		pageStart := afterID
		for _, row := range rows {
			id, content, _ := splitSpamCandidate(row)
			postID, err := strconv.ParseUint(id, 10, 64)
			if err != nil || postID <= afterID {
				valid = false
				continue
			}
			afterID = postID
			for _, sp := range dbSpamPatterns {
				if contentHasSpamContext(content, sp) {
					counts.total[sp.keyword]++
					counts.fresh[sp.keyword] = true
				}
			}
		}
		if len(rows) < dbSpamPageSize || afterID == pageStart {
			break
		}
		if creds.queryState.spamTimeSpent()+time.Since(started) >= dbSpamScanBudget {
			markCheckIncomplete(creds.queryCtx, "db_content")
			creds.queryState.leavePostsRemaining()
			position.LastPath = strconv.FormatUint(afterID, 10)
			saveSpamPosition(position)
			return counts
		}
	}
	clearSpamPosition(position)
	if !valid {
		markCheckIncomplete(creds.queryCtx, "db_content")
	}
	counts.whole = valid
	return counts
}

// loadSpamPosition returns where the last scan of these posts stopped, or the
// start of a new pass.
func loadSpamPosition(user, scope string) store.ScanCursorRecord {
	check := "db_spam_injection:" + scope
	position := store.ScanCursorRecord{}
	if db := store.Global(); db != nil {
		saved, _, err := db.GetScanCursor(user, check)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db_content: reading the spam scan position for %s: %v\n", user, err)
		}
		position = saved
	}
	position.Account, position.Check = user, check
	if position.Hits == nil {
		position.Hits = make(map[string]int)
	}
	return position
}

func saveSpamPosition(position store.ScanCursorRecord) {
	db := store.Global()
	if db == nil {
		return
	}
	if err := db.PutScanCursor(position); err != nil {
		fmt.Fprintf(os.Stderr, "db_content: saving the spam scan position for %s: %v\n", position.Account, err)
	}
}

// clearSpamPosition makes the next scan start a new pass. Sites that fit in
// one scan never have a position to clear.
func clearSpamPosition(position store.ScanCursorRecord) {
	db := store.Global()
	if db == nil || position.LastPath == "" {
		return
	}
	if err := db.DeleteScanCursor(position.Account, position.Check); err != nil {
		fmt.Fprintf(os.Stderr, "db_content: clearing the spam scan position for %s: %v\n", position.Account, err)
	}
}
