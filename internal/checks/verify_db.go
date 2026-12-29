package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// Per-finding Re-check for the database-content family.
//
// These verifiers re-evaluate a single database finding against the live
// database and clear it only on confirmed evidence -- the row is gone, or its
// current value no longer matches the detector that raised it. The cardinal
// rule is the same as the filesystem re-checks: NEVER false-resolve. Clearing a
// db_* finding auto-dismisses a live database compromise, so any ambiguity
// (connection failure, query error, a site we can no longer locate, an
// unparseable finding) returns Checked:false and leaves the finding in place
// for a full account scan.
//
// Re-checks use each install's own login and endpoint (runDBVerifyQueryAs),
// as the scanner does. An account can turn its tables into views that run its
// SQL with the rights of the reader, so root must never read them. A shop's
// database can also live on another server, where root's same-named schema is
// not the shop's. A failed login only leaves the finding unchecked.

// dbVerifyTimeout bounds a single synchronous database re-check. All its
// queries share it: the site chooses the server, which can answer slowly or
// promise more rows forever.
var dbVerifyTimeout = 30 * time.Second

// validAccountName guards an account name parsed out of finding text before it
// is interpolated into a /home/<account>/... glob.
var validAccountName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

// messageAccountRe pulls account tokens out of WordPress finding messages.
var messageAccountRe = regexp.MustCompile(`(^|[,(])\s*account:\s*([A-Za-z][A-Za-z0-9_-]{0,31})([,)]|$)`)

// detailField returns the value of a "Key: value" line in a finding's Details
// block, or "" when the key is absent. The key match is case-sensitive and the
// value is whitespace-trimmed.
func detailField(details, key string) string {
	value, ok := detailFieldPresent(details, key)
	if !ok {
		return ""
	}
	return value
}

func detailFieldPresent(details, key string) (string, bool) {
	want := key + ":"
	for _, line := range strings.Split(details, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, want) {
			return strings.TrimSpace(line[len(want):]), true
		}
	}
	return "", false
}

// dbFindingAccount resolves the cPanel account a database finding belongs to.
// CMS, DB-object, and admin findings carry it as an "Account:" detail line; the
// WordPress content findings carry it only in the message "(account: <user>)".
func dbFindingAccount(message, details string) string {
	if a, ok := detailFieldPresent(details, "Account"); ok {
		return validFindingAccount(a)
	}
	matches := messageAccountRe.FindAllStringSubmatch(message, -1)
	if len(matches) > 0 {
		return matches[len(matches)-1][2]
	}
	return ""
}

func validFindingAccount(account string) string {
	account = strings.TrimSpace(account)
	if !validAccountName.MatchString(account) {
		return ""
	}
	return account
}

// runDBVerifyQueryAs runs a re-check query with an install's own database
// login and endpoint. It keeps the error, so a re-check can tell "query ran,
// zero rows" (the row is gone, safe to resolve) from "query failed" (it must
// not resolve).
func runDBVerifyQueryAs(creds wpDBCreds, query string, args ...any) ([]string, error) {
	ctx := creds.queryCtx
	if ctx == nil {
		ctx = context.Background()
	}
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dbVerifyTimeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := mysqlclient.PerAccountQuery(ctx, creds.siteLogin(), query, args...)
	if err != nil {
		return nil, err
	}
	return rows, ctx.Err()
}

// dbVerifyQueryError is the standard Checked:false result for a failed re-check
// query. The raw error is intentionally not surfaced to the operator (it can
// carry DSN/host internals); the generic guidance is enough to act on.
func dbVerifyQueryError() VerifyResult {
	return VerifyResult{Checked: false, Detail: "could not query the database (try again, or run an account scan)"}
}

// dbVerifyNotLocatable is the standard Checked:false result when the re-check
// cannot re-discover the install (site removed, DB renamed, config unreadable).
func dbVerifyNotLocatable(kind string) VerifyResult {
	return VerifyResult{Checked: false, Detail: fmt.Sprintf("could not locate the %s to re-check (run an account scan)", kind)}
}

// dbVerifyResolved clears a finding that no longer matches in any of sites,
// unless the search for them left out a folder. A site there can use the same
// database name on another server.
func dbVerifyResolved(sites []wpDBCreds, detail string) VerifyResult {
	if slices.ContainsFunc(sites, func(creds wpDBCreds) bool { return creds.moreSites }) {
		return VerifyResult{Checked: false, Detail: "the account has more folders than one search covers, so another site could still be affected (run an account scan)"}
	}
	return VerifyResult{Checked: true, Resolved: true, Detail: detail}
}

// findingNameMatch is the condition for the row a finding names. Findings keep
// the batch-escaped name without its outer spaces. Remove one occurrence
// and require whitespace on both sides. REPLACE would erase repeated names.
// Search and remove bytes in the same encoding. The server collation may
// ignore characters or equate names of different lengths. A failed search
// must yield NULL since INSERT at position zero leaves the input unchanged.
// The hex pattern covers Unicode whitespace even on MySQL 5.7.
func findingNameMatch(column, name string) (string, []any) {
	name = mysqlclient.BatchUnescape(name)
	raw := "CAST(CONVERT(" + column + " USING utf8mb4) AS BINARY)"
	return fmt.Sprintf("HEX(INSERT(%[1]s, NULLIF(LOCATE(?, %[1]s), 0), OCTET_LENGTH(?), '')) "+
			"REGEXP '^(09|0A|0B|0C|0D|20|C285|C2A0|E19A80|E2808[0-9A]|E280A[89F]|E2819F|E38080)*$'", raw),
		[]any{name, name}
}

// findWPVerifySites re-discovers the WordPress installs for account whose
// database matches dbName. Each entry is the login of one install with a table
// prefix a verifier should query. New findings carry an exact Table prefix
// detail. Older findings do not, so the fallback enumerates every prefix in
// that WordPress install, including active multisite secondary blogs. Installs
// can name one database on different servers, so each of them is returned.
// ok=false means the caller refuses to guess.
func findWPVerifySites(ctx context.Context, account, dbName, details string) ([]wpDBCreds, bool) {
	return wpVerifySites(ctx, account, dbName, detailField(details, "Table prefix"), true)
}

// A finding does not identify a server. If discovery missed a site or its
// login cannot be read, a clean namesake cannot clear the finding.
func wpVerifySites(ctx context.Context, account, dbName, targetPrefix string, includeBlogs bool) ([]wpDBCreds, bool) {
	if !validAccountName.MatchString(account) || dbName == "" ||
		(targetPrefix != "" && !validTablePrefix.MatchString(targetPrefix)) {
		return nil, false
	}
	inventory := lookupWPInstalls(ctx, account)
	if inventory.incomplete || len(inventory.unread) != 0 {
		return nil, false
	}

	var sites []wpDBCreds
	seen := make(map[mysqlclient.Creds]map[string]bool)
	for _, install := range inventory.installs {
		if ctx.Err() != nil {
			return nil, false
		}
		creds, err := readWPConfigCredsContext(ctx, install.ConfigPath)
		if err != nil || creds.dbName == "" {
			return nil, false
		}
		if creds.dbName != dbName {
			continue
		}
		base, ok := resolveTablePrefix(creds)
		if !ok {
			return nil, false
		}
		match := targetPrefix == base || (includeBlogs && creds.multisite && wpVerifyBlogPrefix(targetPrefix, base))
		if targetPrefix != "" && !match {
			continue
		}
		if creds.dbUser == "" {
			return nil, false
		}
		creds.queryCtx = ctx
		creds.moreSites = len(inventory.skipped) != 0
		login := creds.siteLogin()
		if seen[login] == nil {
			seen[login] = make(map[string]bool)
		}
		add := func(prefix string) {
			if !seen[login][prefix] {
				seen[login][prefix] = true
				creds.tablePrefix = prefix
				sites = append(sites, creds)
			} else if creds.multisite {
				// Two configurations can name one database. It holds a
				// network if either says so.
				for i := range sites {
					if sites[i].siteLogin() == login && sites[i].tablePrefix == prefix {
						sites[i].multisite = true
					}
				}
			}
		}
		if targetPrefix != "" {
			add(targetPrefix)
			continue
		}
		add(base)
		if includeBlogs && creds.multisite {
			prefixes, err := wpVerifyMultisitePrefixes(creds, base)
			if err != nil {
				return nil, false
			}
			for _, prefix := range prefixes {
				add(prefix)
			}
		}
	}
	return sites, len(sites) > 0
}

func wpVerifyBlogPrefix(prefix, base string) bool {
	if !strings.HasPrefix(prefix, base) || !strings.HasSuffix(prefix, "_") {
		return false
	}
	blogID := strings.TrimSuffix(strings.TrimPrefix(prefix, base), "_")
	return isAllDigits(blogID)
}

func wpVerifyMultisitePrefixes(creds wpDBCreds, basePrefix string) ([]string, error) {
	rows, err := runDBVerifyQueryAs(creds, fmt.Sprintf(
		"SELECT blog_id FROM `%sblogs` WHERE archived = 0 AND deleted = 0 AND spam = 0 AND blog_id != 1 ORDER BY blog_id LIMIT %d",
		basePrefix, maxWPSecondaryBlogs+1,
	))
	if err != nil {
		return nil, err
	}
	if len(rows) > maxWPSecondaryBlogs {
		return nil, errors.New("multisite blog list exceeds the scan limit")
	}
	var prefixes []string
	seen := make(map[string]bool, len(rows))
	for _, blogID := range rows {
		if err := creds.queryCtx.Err(); err != nil {
			return nil, err
		}
		if !validSecondaryBlogID(blogID) || seen[blogID] {
			return nil, errors.New("invalid multisite blog ID")
		}
		seen[blogID] = true
		prefixes = append(prefixes, fmt.Sprintf("%s%s_", basePrefix, blogID))
	}
	return prefixes, nil
}

// dbInjectionCoreOptions are the wp_options names that must never carry a
// <script> tag (mirrors the Path-2 core-option check in checkWPOptions).
var dbInjectionCoreOptions = map[string]bool{
	"siteurl": true, "home": true, "blogname": true,
	"blogdescription": true, "admin_email": true,
}

// verifyDBOptionsInjection re-reads the flagged wp_options row and resolves the
// finding when the option is gone or no longer carries an injected external
// script (mirrors checkWPOptions' two detection paths).
func verifyDBOptionsInjection(message, details string) VerifyResult {
	dbName := detailField(details, "Database")
	optName := detailField(details, "Option")
	if optName == "" {
		return VerifyResult{Checked: false, Detail: "could not parse the option name from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	sites, ok := findWPVerifySites(ctx, dbFindingAccount(message, details), dbName, details)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	match, args := findingNameMatch("option_name", optName)
	present := false
	matched := false
	for _, site := range sites {
		rows, err := runDBVerifyQueryAs(site,
			fmt.Sprintf("SELECT option_value FROM `%soptions` WHERE %s", site.tablePrefix, match), args...)
		if err != nil {
			return dbVerifyQueryError()
		}
		for _, row := range rows {
			if ctx.Err() != nil {
				return dbVerifyQueryError()
			}
			present = true
			if optionValueStillMalicious(optName, mysqlclient.BatchUnescape(row)) {
				matched = true
				break
			}
		}
	}
	if ctx.Err() != nil {
		return dbVerifyQueryError()
	}
	if !present {
		return dbVerifyResolved(sites, fmt.Sprintf("option %q is no longer present", optName))
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("option %q still contains injected content", optName)}
	}
	return dbVerifyResolved(sites, fmt.Sprintf("option %q no longer contains injected content", optName))
}

func optionValueStillMalicious(optName, value string) bool {
	if extractMaliciousScriptURL(value) != "" {
		return true
	}
	if dbInjectionCoreOptions[optName] && strings.Contains(strings.ToLower(value), "<script") {
		return true
	}
	return false
}

// verifyDBSiteurlHijack re-reads the flagged siteurl/home option and resolves
// when the option is gone or no longer matches either site-address check in
// checkWPOptions.
func verifyDBSiteurlHijack(message, details string) VerifyResult {
	dbName := detailField(details, "Database")
	optName := siteurlOptionFromDetails(details)
	if optName == "" {
		return VerifyResult{Checked: false, Detail: "could not parse the option name from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	sites, ok := findWPVerifySites(ctx, dbFindingAccount(message, details), dbName, details)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	present := false
	matched := false
	for _, site := range sites {
		rows, err := runDBVerifyQueryAs(site,
			fmt.Sprintf("SELECT option_value FROM `%soptions` WHERE option_name = ?", site.tablePrefix), optName)
		if err != nil {
			return dbVerifyQueryError()
		}
		for _, row := range rows {
			if ctx.Err() != nil {
				return dbVerifyQueryError()
			}
			present = true
			if siteurlValueStillMalicious(row) {
				matched = true
				break
			}
		}
	}
	if ctx.Err() != nil {
		return dbVerifyQueryError()
	}
	if !present {
		return dbVerifyResolved(sites, fmt.Sprintf("option %q is no longer present", optName))
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("option %q is still a poisoned site address", optName)}
	}
	return dbVerifyResolved(sites, fmt.Sprintf("option %q is no longer a poisoned site address", optName))
}

func siteurlValueStillMalicious(value string) bool {
	lower := strings.ToLower(value)
	if strings.Contains(lower, "eval(") || strings.Contains(lower, "<script") {
		return true
	}
	_, poisoned := siteURLPoisonReason(value)
	return poisoned
}

// siteurlOptionFromDetails extracts the option name from a site-address finding
// detail block whose body line is "<optName> = <value>". The detector only ever
// emits siteurl or home; any other shape returns "".
func siteurlOptionFromDetails(details string) string {
	for _, line := range strings.Split(details, "\n") {
		line = strings.TrimSpace(line)
		for _, opt := range []string{"siteurl", "home"} {
			if strings.HasPrefix(line, opt+" =") {
				return opt
			}
		}
	}
	return ""
}

// verifyDBPostInjection searches the published posts for the injected pattern
// again, the way the detector found it, and resolves the finding only when no
// post still matches (mirrors checkWPPosts' post-status, post-type, and
// external-script filters). The finding lists at most five example post IDs;
// re-reading only those resolved a finding whose injection sat in every other
// post once the examples were cleaned.
func verifyDBPostInjection(message, details string) VerifyResult {
	dbName := detailField(details, "Database")
	pattern := detailField(details, "Pattern")
	if pattern == "" {
		return VerifyResult{Checked: false, Detail: "could not parse the injected pattern from the finding"}
	}
	mp, ok := lookupMalwarePattern(pattern)
	if !ok {
		return VerifyResult{Checked: false, Detail: "finding pattern is not auto-verifiable"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	sites, ok := findWPVerifySites(ctx, dbFindingAccount(message, details), dbName, details)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	source, named := detailFieldPresent(details, "Source")
	if named && source != elementorMetaKey {
		return VerifyResult{Detail: "unknown source for the injected pattern"}
	}
	like := likeContains(mp.candidateToken())
	matched := false
nextSite:
	for _, site := range sites {
		if source == elementorMetaKey {
			ids, _, complete := wpElementorMalwareIDs(site, site.tablePrefix)
			if !complete {
				return dbVerifyQueryError()
			}
			for i, posts := range ids {
				if dbMalwarePatterns[i].pattern == pattern && len(posts) != 0 {
					matched = true
				}
			}
			continue
		}
		var afterID uint64
		for {
			rows, err := runDBVerifyQueryAs(site,
				fmt.Sprintf("SELECT ID, post_content, post_content_filtered FROM `%sposts` WHERE ID > ? AND post_status='publish' AND post_type NOT IN (%s) AND (%s OR %s) ORDER BY ID LIMIT %d",
					site.tablePrefix, nonScannablePostTypesSQLList(), mp.likePredicate("post_content", "?"), mp.likePredicate("post_content_filtered", "?"), dbVerifyPostSearchLimit),
				afterID, like, like)
			if err != nil || len(rows) > dbVerifyPostSearchLimit {
				return dbVerifyQueryError()
			}
			for _, row := range rows {
				if ctx.Err() != nil {
					return dbVerifyQueryError()
				}
				parts := strings.SplitN(row, "\t", 3)
				if len(parts) != 3 {
					return VerifyResult{Checked: false, Detail: "database returned an unexpected post row; finding was not resolved"}
				}
				id, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 64)
				if err != nil || id <= afterID {
					return VerifyResult{Checked: false, Detail: "database returned an invalid post ID; finding was not resolved"}
				}
				afterID = id
				for _, field := range parts[1:] {
					if postContentMatchesPattern(mp, mysqlclient.BatchUnescape(field)) {
						matched = true
						continue nextSite
					}
				}
			}
			if len(rows) < dbVerifyPostSearchLimit {
				break
			}
		}
	}
	if ctx.Err() != nil {
		return dbVerifyQueryError()
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: "an affected post still contains the injected pattern"}
	}
	return dbVerifyResolved(sites, "no affected post still contains the injected pattern")
}

func postContentMatchesPattern(mp dbMalwarePattern, content string) bool {
	return strings.Contains(strings.ToLower(content), strings.ToLower(mp.candidateToken())) && mp.confirmed(content, true)
}

// lookupMalwarePattern returns the dbMalwarePatterns entry for pattern.
func lookupMalwarePattern(pattern string) (dbMalwarePattern, bool) {
	for _, mp := range dbMalwarePatterns {
		if mp.pattern == pattern {
			return mp, true
		}
	}
	return dbMalwarePattern{}, false
}

// verifyDBSpamInjection re-runs the cloaked-spam scan for the finding's keyword
// against the site's published posts and resolves when no post still matches
// (mirrors checkWPPosts' three-layer spam filter).
func verifyDBSpamInjection(message, details string) VerifyResult {
	dbName := detailField(details, "Database")
	keyword := spamKeywordFromMessage(message)
	if keyword == "" {
		return VerifyResult{Checked: false, Detail: "could not parse the spam keyword from the finding"}
	}
	sp, ok := lookupSpamPattern(keyword)
	if !ok {
		return VerifyResult{Checked: false, Detail: "spam keyword is not auto-verifiable"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	sites, ok := findWPVerifySites(ctx, dbFindingAccount(message, details), dbName, details)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	matched := false
	for _, site := range sites {
		pager := spamPostPager{
			table: "`" + site.tablePrefix + "posts`",
			limit: dbVerifyPostSearchLimit,
			query: func(sql string) ([]string, error) { return runDBVerifyQueryAs(site, sql) },
		}
		found := false
		for done := false; !done && !found; {
			var err error
			done, err = pager.next(func(content string) bool {
				found = contentHasSpamContextUntil(ctx, content, sp)
				return !found && ctx.Err() == nil
			})
			// Only a complete read may resolve the finding.
			if err != nil || ctx.Err() != nil || (pager.skipped && !found) {
				return dbVerifyQueryError()
			}
		}
		matched = matched || found
	}
	if !matched {
		return dbVerifyResolved(sites, fmt.Sprintf("no published post still contains cloaked spam keyword %q", keyword))
	}
	return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("published posts still contain cloaked spam keyword %q", keyword)}
}

var spamKeywordRe = regexp.MustCompile(`cloaked spam keyword '([^']+)'`)

func spamKeywordFromMessage(message string) string {
	m := spamKeywordRe.FindStringSubmatch(message)
	if m == nil {
		return ""
	}
	return m[1]
}

func lookupSpamPattern(keyword string) (dbSpamPattern, bool) {
	for _, sp := range dbSpamPatterns {
		if sp.keyword == keyword {
			return sp, true
		}
	}
	return dbSpamPattern{}, false
}

// parsePostIDList parses a "1, 2, 3" comma list into a deduplicated slice of
// numeric IDs. Non-numeric tokens are dropped so a malformed finding can never
// inject into the IN clause.
func parsePostIDList(s string) []string {
	if s == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || !isAllDigits(tok) || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	return out
}

// dbVerifyPostSearchLimit bounds the rows a post re-check reads back; one
// surviving match is enough to keep the finding open.
const dbVerifyPostSearchLimit = 50

// likeContains builds a bound LIKE argument that matches rows containing s
// literally: LIKE wildcards and the escape character inside s are escaped so
// a pattern such as "base64_decode" cannot match "base64Xdecode".
func likeContains(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}
