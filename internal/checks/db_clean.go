package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// spamPostIDRe guards the ID list interpolated into DELETE statements.
var spamPostIDRe = regexp.MustCompile(`^[0-9]+$`)

// storedSessionsRe reads how many sessions a serialized session_tokens value
// holds. The sessions themselves can run far past the part CSM reads.
var storedSessionsRe = regexp.MustCompile(`^a:([0-9]{1,9}):\{`)

// DBCleanResult describes the outcome of a database cleanup operation.
type DBCleanResult struct {
	Account     string
	Database    string
	Action      string // "clean-option", "revoke-user", "delete-spam"
	Success     bool
	Message     string
	Details     []string // individual actions taken
	Diff        string   // terminal-safe unified diff for option previews
	BackupNames []string // names of backup options created
}

// DBCleanOption removes malicious script injections from a wp_option value.
// Creates a backup option before modifying. Returns a result describing
// what was done. If preview is true, reports what would be done without
// modifying the database.
func DBCleanOption(account, optionName string, preview bool) DBCleanResult {
	result := DBCleanResult{
		Account: account,
		Action:  "clean-option",
	}

	if !isValidOptionName(optionName) {
		result.Message = fmt.Sprintf("Invalid option name: %q", optionName)
		return result
	}

	creds, prefix, err := findCredsForAccount(account, "SELECT", "INSERT", "UPDATE")
	if err != nil {
		result.Message = err.Error()
		return result
	}
	result.Database = creds.dbName

	// Read current value.
	value, err := readOptionValue(creds, prefix, optionName)
	if err != nil {
		result.Message = fmt.Sprintf("Could not read option %q in %s", optionName, creds.dbName)
		return result
	}
	if value == "" {
		result.Message = fmt.Sprintf("Option %q not found or empty in %s", optionName, creds.dbName)
		return result
	}

	if preview && previewTooLarge([]byte(value)) {
		result.Message = fmt.Sprintf("PREVIEW failed for %q: %v", optionName, errPreviewTooLarge)
		return result
	}
	// Check for malicious content.
	maliciousURL := extractMaliciousScriptURL(value)
	if maliciousURL == "" {
		result.Message = fmt.Sprintf("No malicious external script found in %q", optionName)
		result.Details = append(result.Details, "Option exists but contains no confirmed malicious URLs")
		return result
	}

	cleaned, refusal := cleanOptionValue(optionName, value)
	if refusal != "" {
		result.Message = refusal
		return result
	}

	result.Details = append(result.Details, fmt.Sprintf("Malicious URL: %s", DisplayField(maliciousURL)))
	result.Details = append(result.Details, fmt.Sprintf("Original length: %d, Cleaned length: %d", len(value), len(cleaned)))

	if preview {
		diff, diffErr := renderChangeDiff(optionName, []byte(value), []byte(cleaned))
		if diffErr != nil {
			result.Message = fmt.Sprintf("PREVIEW failed for %q: %v", optionName, diffErr)
			return result
		}
		result.Diff = diff
		result.Message = fmt.Sprintf("PREVIEW: Would clean malicious script from %q", optionName)
		result.Success = true
		return result
	}

	// Backup and clean.
	backupName, err := writeCleanOption(creds, prefix, optionName, value, cleaned, nil)
	if backupName != "" {
		result.BackupNames = append(result.BackupNames, backupName)
		result.Details = append(result.Details, fmt.Sprintf("Backup saved as: %s", backupName))
	}
	if err != nil {
		result.Message = err.Error()
		return result
	}
	result.Message = fmt.Sprintf("Cleaned malicious script from %q", optionName)
	result.Success = true

	return result
}

// DBRevokeUser revokes WordPress sessions for a specific user and optionally
// demotes them to subscriber role. If preview is true, reports what would be
// done without modifying the database.
func DBRevokeUser(account string, userID int, demote, preview bool) DBCleanResult {
	result := DBCleanResult{
		Account: account,
		Action:  "revoke-user",
	}

	creds, prefix, err := findCredsForAccount(account, "SELECT", "UPDATE")
	if err != nil {
		result.Message = err.Error()
		return result
	}
	result.Database = creds.dbName

	ctx := context.Background()
	conn := creds.siteLogin()

	// Verify user exists.
	query := fmt.Sprintf(
		"SELECT user_login, user_email FROM %susers WHERE ID=%d LIMIT 1",
		prefix, userID)
	lines, err := mysqlclient.PerAccountQuery(ctx, conn, query)
	if err != nil {
		result.Message = fmt.Sprintf("Failed to read user: %v", err)
		return result
	}
	if len(lines) == 0 {
		result.Message = fmt.Sprintf("User ID %d not found in %s", userID, creds.dbName)
		return result
	}

	parts := strings.SplitN(lines[0], "\t", 2)
	login := parts[0]
	email := ""
	if len(parts) > 1 {
		email = parts[1]
	}
	result.Details = append(result.Details, fmt.Sprintf("User: %s (email: %s)", login, email))

	// Check current sessions.
	sessQuery := fmt.Sprintf(
		"SELECT LEFT(meta_value, 200) FROM %susermeta WHERE user_id=%d AND meta_key='session_tokens'",
		prefix, userID)
	sessLines, err := mysqlclient.PerAccountQuery(ctx, conn, sessQuery)
	if err != nil {
		result.Message = fmt.Sprintf("Failed to read sessions: %v", err)
		return result
	}
	sessionCount := 0
	if len(sessLines) > 0 {
		if m := storedSessionsRe.FindStringSubmatch(sessLines[0]); m != nil {
			sessionCount, _ = strconv.Atoi(m[1])
		}
	}
	result.Details = append(result.Details, fmt.Sprintf("Active sessions: %d", sessionCount))

	// CSM changes roles only. A super admin keeps every right without one.
	super := false
	if demote {
		super, err = verifyWPSuperAdmin(creds, "u.ID", strconv.Itoa(userID))
		if err != nil {
			result.Message = fmt.Sprintf("Failed to read network super admins: %v", err)
			return result
		}
		if super {
			result.Details = append(result.Details, "The user is a network super admin. CSM does not remove that right: use Network Admin or wp super-admin remove")
		}
	}

	if preview {
		msg := fmt.Sprintf("PREVIEW: Would revoke %d sessions for user %s (ID %d)", sessionCount, login, userID)
		if demote {
			msg += " and demote to subscriber"
		}
		result.Message = msg
		result.Success = true
		return result
	}

	// Revoke sessions.
	revokeQuery := fmt.Sprintf(
		"UPDATE %susermeta SET meta_value='' WHERE user_id=%d AND meta_key='session_tokens'",
		prefix, userID)
	if _, err := execSiteWrite(ctx, conn, revokeQuery); err != nil {
		result.Message = fmt.Sprintf("Failed to revoke sessions: %v", err)
		return result
	}
	result.Details = append(result.Details, "Sessions revoked")

	// Demote to subscriber.
	if demote {
		capQuery := fmt.Sprintf(
			"SELECT meta_key FROM %susermeta WHERE user_id=%d AND meta_key LIKE '%%capabilities'",
			prefix, userID)
		capLines, err := mysqlclient.PerAccountQuery(ctx, conn, capQuery)
		if err != nil {
			result.Message = fmt.Sprintf("Failed to read capabilities (sessions were revoked): %v", err)
			return result
		}
		// Each blog of a network holds its own role. Plugins and sites that
		// share the table store keys that only look like one.
		roleKey := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `(?:[0-9]+_)?capabilities$`)
		demoted := false
		for _, line := range capLines {
			capKey := mysqlclient.BatchUnescape(line)
			if !roleKey.MatchString(capKey) {
				continue
			}
			demoteQuery := fmt.Sprintf(
				"UPDATE %susermeta SET meta_value='a:1:{s:10:\"subscriber\";b:1;}' WHERE user_id=%d AND meta_key=?",
				prefix, userID)
			if _, err := execSiteWrite(ctx, conn, demoteQuery, capKey); err != nil {
				result.Message = fmt.Sprintf("Failed to demote user in %s (sessions were revoked): %v", capKey, err)
				return result
			}
			demoted = true
			result.Details = append(result.Details, fmt.Sprintf("Demoted to subscriber role (%s)", capKey))
		}
		if super {
			result.Message = fmt.Sprintf("User %s (ID %d) is still a network super admin (sessions were revoked)", login, userID)
			return result
		}
		if !demoted {
			result.Message = fmt.Sprintf("User %s (ID %d) was not demoted: no role found (sessions were revoked)", login, userID)
			return result
		}
	}

	result.Message = fmt.Sprintf("Revoked sessions for user %s (ID %d)", login, userID)
	result.Success = true
	return result
}

// DBDeleteSpam deletes published posts matching spam patterns from a WordPress
// database. Only deletes posts of type 'post' with status 'publish' to avoid
// touching pages, attachments, or plugin data. If preview is true, reports
// counts without deleting.
//
// Two restrictions keep a keyword match from destroying real content: the
// SQL LIKE result is re-tested Go-side on a word boundary, and only the
// patterns marked deletable are considered. Injections that live inside an
// otherwise legitimate page are out of scope here -- deleting the page
// would destroy the customer's own content, so those need the injected
// markup stripped instead.
func DBDeleteSpam(account string, preview bool) DBCleanResult {
	result := DBCleanResult{
		Account: account,
		Action:  "delete-spam",
	}

	creds, prefix, err := findCredsForAccount(account, "SELECT", "DELETE")
	if err != nil {
		result.Message = err.Error()
		return result
	}
	result.Database = creds.dbName

	// SQL LIKE narrows candidates; the Go word-boundary check decides. LIKE
	// alone matches "cialis" inside "specialist" and "pharma" inside a
	// conference name, so a substring-only hit must never reach a DELETE.
	// dbSpamPatterns is shared with the scanner so detection and deletion
	// can never drift apart again.
	conn := creds.siteLogin()
	spamIDs := make(map[string]struct{})
	var order []string
	var keywordCounts []string
	for _, sp := range dbSpamPatterns {
		if !sp.deletable {
			continue
		}
		query := "SELECT ID, CONCAT_WS(' ', post_title, post_content) FROM " + prefix +
			"posts WHERE post_type='post' AND post_status='publish' AND (post_content LIKE '" +
			sp.likeFragment + "' OR post_title LIKE '" + sp.likeFragment + "')"
		matched := 0
		rows, err := mysqlclient.PerAccountQuery(context.Background(), conn, query)
		if err != nil {
			result.Message = fmt.Sprintf("Failed to query spam posts for %q: %v", sp.keyword, err)
			return result
		}
		for _, line := range rows {
			id, text, ok := splitSpamCandidate(line)
			if !ok || len(spamKeywordMatchIndexes(sp, text)) == 0 {
				continue
			}
			matched++
			if _, seen := spamIDs[id]; !seen {
				spamIDs[id] = struct{}{}
				order = append(order, id)
			}
		}
		if matched > 0 {
			keywordCounts = append(keywordCounts,
				fmt.Sprintf("%s=%s", sp.keyword, formatSpamPostCount(matched)))
		}
	}

	if len(order) == 0 {
		result.Message = "No spam posts found"
		result.Success = true
		return result
	}
	result.Details = append(result.Details,
		"Matched "+formatCountedNoun(len(order), "unique post", "unique posts"),
		"Keyword match counts overlap when a post contains several keywords: "+
			strings.Join(keywordCounts, ", "))

	if preview {
		result.Message = "PREVIEW: Would delete " + formatSpamPostCount(len(order))
		result.Success = true
		return result
	}

	// Delete spam posts (and their revisions/meta) in batches.
	deleted := 0
	for i := 0; i < len(order); i += 100 {
		end := i + 100
		if end > len(order) {
			end = len(order)
		}
		idList := strings.Join(order[i:end], ",")

		affected, err := deleteSpamBatch(conn, prefix, idList)
		if err != nil {
			result.Message = fmt.Sprintf("Spam cleanup failed after deleting %s: %v",
				formatSpamPostCount(deleted), err)
			result.Details = append(result.Details,
				"Cleanup stopped at the first failed database statement; rerun it after fixing the database error.")
			return result
		}
		deleted += affected
	}

	result.Message = fmt.Sprintf("Deleted %s and %s metadata",
		formatSpamPostCount(deleted), spamPostPossessive(deleted))
	if notDeleted := len(order) - deleted; notDeleted > 0 {
		verb := "were"
		if notDeleted == 1 {
			verb = "was"
		}
		result.Message += fmt.Sprintf("; %s %s not deleted",
			formatCountedNoun(notDeleted, "candidate", "candidates"), verb)
	}
	result.Success = true
	return result
}

func deleteSpamBatch(conn mysqlclient.Creds, prefix, idList string) (int, error) {
	statements := []struct {
		action string
		query  string
	}{
		{
			action: "delete post metadata",
			query:  fmt.Sprintf("DELETE FROM %spostmeta WHERE post_id IN (%s)", prefix, idList),
		},
		{
			action: "delete post revisions",
			query: fmt.Sprintf(
				"DELETE FROM %sposts WHERE post_parent IN (%s) AND post_type='revision'",
				prefix, idList),
		},
	}
	for _, statement := range statements {
		if _, err := execSiteWrite(context.Background(), conn, statement.query); err != nil {
			return 0, fmt.Errorf("%s: %w", statement.action, err)
		}
	}

	affected, err := execSiteWrite(context.Background(), conn, fmt.Sprintf(
		"DELETE FROM %sposts WHERE ID IN (%s) AND post_type='post' AND post_status='publish'",
		prefix, idList))
	if err != nil {
		return 0, fmt.Errorf("delete posts: %w", err)
	}
	return int(affected), nil
}

func formatSpamPostCount(count int) string {
	return formatCountedNoun(count, "spam post", "spam posts")
}

func formatCountedNoun(count int, singular, plural string) string {
	noun := plural
	if count == 1 {
		noun = singular
	}
	return fmt.Sprintf("%d %s", count, noun)
}

func spamPostPossessive(count int) string {
	if count == 1 {
		return "its"
	}
	return "their"
}

// FormatDBCleanResult formats a DBCleanResult for terminal output.
func FormatDBCleanResult(r DBCleanResult) string {
	singleLine := func(s string) string {
		return strings.ReplaceAll(TerminalSafe(s), "\n", `\n`)
	}
	var sb strings.Builder

	status := "FAILED"
	if r.Success {
		status = "OK"
	}

	fmt.Fprintf(&sb, "[%s] %s - %s\n", status, r.Action, singleLine(r.Message))
	if r.Database != "" {
		fmt.Fprintf(&sb, "  Database: %s\n", DisplayField(r.Database))
	}
	for _, d := range r.Details {
		fmt.Fprintf(&sb, "  %s\n", singleLine(d))
	}
	sb.WriteString(r.Diff)
	return sb.String()
}

// --- helpers ---

// splitSpamCandidate splits an "ID\ttext" row from the spam candidate
// query. mysqlclient keeps each database row in one string and batch-escapes
// embedded controls; the bounded split also keeps literal tabs in test or
// alternate input from becoming extra columns. A nonnumeric ID is dropped
// rather than interpolated into a DELETE ... IN (...) list.
func splitSpamCandidate(line string) (id, text string, ok bool) {
	parts := strings.SplitN(line, "\t", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	id = strings.TrimSpace(parts[0])
	if !spamPostIDRe.MatchString(id) {
		return "", "", false
	}
	return id, mysqlclient.BatchUnescape(parts[1]), true
}

// The server enforces the site's permissions again on table writes.
// Stored object drops rely on this check for authorization.
var siteLoginCheck = mysqlclient.CheckLoginPrivileges

// Keep the verified server address for every subsequent site query.
func checkDatabaseOwner(creds *wpDBCreds, privileges ...string) error {
	addr, err := siteLoginCheck(context.Background(), creds.dbUser, creds.dbPass, creds.dbName, privileges...)
	if err != nil {
		return fmt.Errorf("cannot confirm that database %q belongs to this account: %w", creds.dbName, err)
	}
	creds.dbHost = addr
	return nil
}

// findCredsForAccount returns the database login of the account's main
// WordPress site, after proving that the login holds privileges there.
func findCredsForAccount(account string, privileges ...string) (wpDBCreds, string, error) {
	notFound := fmt.Errorf("No WordPress database found for account %q", account) //nolint:staticcheck // shown to the operator as a sentence.
	patterns := wpInstallConfigPaths(wpInstallsForAccount(context.Background(), "db_content", account))
	if len(patterns) == 0 {
		return wpDBCreds{}, "", notFound
	}
	sort.Strings(patterns)
	primary := filepath.Join(accountHomeDir(account), "public_html", "wp-config.php")
	if canonical, err := canonicalWPInstallPath(primary); err == nil {
		primary = canonical
	}
	selected := patterns[0]
	for _, path := range patterns {
		if path == primary {
			selected = path
			break
		}
	}

	// Select the site before reading it. A failure must not send cleanup to
	// the database of another site.
	creds, err := readWPConfigCreds(selected)
	prefix, ok := resolveTablePrefix(creds)
	if err != nil || creds.dbName == "" || !ok {
		return wpDBCreds{}, "", notFound
	}
	if err := checkDatabaseOwner(&creds, privileges...); err != nil {
		return wpDBCreds{}, "", err
	}
	creds.tablePrefix = prefix
	return creds, prefix, nil
}

// resolveTablePrefix returns the safe `wp_options`-style prefix for the
// parsed wp-config. Empty input defaults to "wp_". Anything outside
// [A-Za-z0-9_]+ returns ("", false) so callers refuse to interpolate
// attacker-controlled $table_prefix into root-credentialled MySQL.
func resolveTablePrefix(creds wpDBCreds) (string, bool) {
	prefix := creds.tablePrefix
	if prefix == "" {
		prefix = "wp_"
	}
	if !validTablePrefix.MatchString(prefix) {
		return "", false
	}
	return prefix, true
}

// runMySQLQueryRootWithError queries as administrator. It must never read an
// account's table or view, which can run SQL of the account.
func runMySQLQueryRootWithError(dbName, query string, args ...any) ([]string, error) {
	rows, err := mysqlclient.RootQuerySchema(context.Background(), dbName, query, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	var lines []string
	for _, line := range rows {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}
