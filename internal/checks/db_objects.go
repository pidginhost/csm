package checks

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

// DB persistence-mechanism scanner.
//
// Vanilla CMS installs (WordPress, Joomla, Drupal, Magento, OpenCart)
// ship zero triggers / events / stored procedures / stored functions.
// Any presence is operator-review territory at minimum, and a body
// matching known-malware patterns is critical -- attacker persistence
// often re-injects on the next INSERT after a file-level cleanup, so
// detection here closes a real gap.
//
// The scanner reuses the existing parseWPConfig + runMySQLQuery
// infrastructure from dbscan.go. When the multi-CMS adapter layer
// lands later, this file's helpers become reusable across CMSes by
// swapping the credential discovery, not the queries.
//
// Detection only, no auto-drop. Operators drop manually
// via `csm db-clean drop-object`.

// dbPersistenceMalwarePatterns supplements dbMalwarePatterns from
// dbscan.go with MySQL-specific persistence-attack signals. Lowercase
// for case-insensitive matching against SQL bodies.
var dbPersistenceMalwarePatterns = []string{
	"sys_exec",
	"lib_mysqludf_sys",
	"into outfile",
	"into dumpfile",
	"load_file(",
	"load data infile",
}

// magicTokenRegex extracts high-entropy activation tokens from trigger
// bodies that gate privileged actions on `display_name LIKE
// '%<token>%'`. Common display-name filters such as "%administrator%"
// must not escalate a merely unexpected trigger into Critical.
var magicTokenRegex = regexp.MustCompile(`(?i)display_name\s+like\s+['"]%([A-Za-z0-9_-]{10,32})%['"]`)

// validTablePrefix matches the character class WordPress accepts for
// $table_prefix (alphanumerics and underscore). Untrusted prefixes
// from a malformed wp-config.php fail this check, which keeps
// scanMagicTokenUsers from concatenating attacker-controlled data into
// its SQL literal.
var validTablePrefix = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// dbPersistenceMalwareRegexes catches multi-token shapes that no
// substring set can match cleanly: password-hash exfiltration reads.
// Role-escalation writes are in grantsAdministrator. Pre-compiled at package init time
// -- a regex parse error here is a build-time bug, not a runtime one.
//
// Patterns intentionally case-insensitive ((?i) prefix) and tolerant of
// whitespace / line breaks across MySQL trigger bodies.
var dbPersistenceMalwareRegexes = []*regexp.Regexp{
	// Password-hash exfil read: SELECT user_pass FROM <users-like>
	// table. Real WP code goes through wp_check_password() in PHP, never
	// raw SELECT user_pass from SQL.
	regexp.MustCompile(`(?i)select\s+user_pass\s+from\s+` + "`?" + `\w*users`),
}

// The parts of a statement that grantsAdministrator looks for. A value that is
// only compared with the administrator role grants nothing.
const (
	dbUsermetaTable = "(?:[`\"]?\\w+[`\"]?\\s*\\.\\s*)?[`\"]?\\w*usermeta\\b"
	dbUsermetaWrite = `(?:\b(?:insert|replace)\s+(?:(?:low_priority|delayed|high_priority|ignore)\s+)*(?:into\s+)?` + dbUsermetaTable +
		`|\bupdate\s[^;]*?\w*usermeta\b[^;]*?\bset\b` +
		"|\\bset\\s[^;]*?\\bnew\\s*\\.\\s*`?meta_value`?\\s*:?=)"
	// Closed backticks only: a name such as `x or y` must not read as a condition.
	dbSQLName    = "(?:\\w+|`\\w+`)"
	dbSQLOperand = `@{0,2}` + dbSQLName + `(?:\s*\.\s*` + dbSQLName + `)*`
	// In role data a quote that ends a name comes before a semicolon. Text that
	// starts so, or holds other quotes before the role, is part of a real grant.
	dbTextChars = `\w%:{}\\.*+?^$|()\[\]-`
	dbTextInner = `(?:[` + dbTextChars + `][;` + dbTextChars + `]*)?(?:"{1,2}administrator[;"` + dbTextChars + `]*)?`
	dbRoleText  = `(?:_\w+\s*)?(?:'` + dbTextInner + `'|"` + dbTextInner + `")`
	dbRoleConst = `(?:'[` + dbTextChars + `]*s:13:\\*"+administrator[;"` + dbTextChars + `]*'|"[` + dbTextChars + `]*s:13:\\*"+administrator[;"` + dbTextChars + `]*")`
	// The start of a statement, where SET names a variable and not a column.
	dbSetVariable = `(?:^\s*(?:begin\s+)?|(?:;|\b(?:then|else|loop|repeat)\b)\s*)set\s+`
	dbCompared    = `(?:[\s(]|\bnot\b|\bbinary\b)*`
	dbCollate     = `(?:\s+collate\s+\w+)?`
)

// dbSQLCall matches a function call with these arguments.
func dbSQLCall(arg string) string {
	return dbSQLOperand + `\s*\(\s*(?:` + arg + `(?:\s*(?:,|\b(?:using|as|in)\b)\s*` + arg + `)*)?\s*\)`
}

// dbRoleComparison matches text that only looks for a role. Its first group is
// not part of the comparison.
func dbRoleComparison() string {
	value := `(?:` + dbRoleText + `|` + dbSQLOperand + `)`
	for range 3 {
		value = `(?:` + dbSQLCall(value) + `|` + dbRoleText + `|` + dbSQLOperand + `)`
	}
	// A qualified name is a function of the account, which can return the role.
	call := `((?:[(,=<>!]|\b(?:select|then|else|return)\b)\s*)`
	return `(?i)(?:\bnot\s+)?(?:<=>|<>|!=|\b(?:like|regexp|rlike)\b)` + dbCompared + value +
		`|(?:\b(?:where|and|or|xor|on|having|if|elseif|when|not|while|until)\b|&&)` + dbCompared + value + dbCollate + `(?:\s*=\s*` + dbCompared + value + `)?` +
		`|\bin\s*\(\s*` + value + `(?:\s*,\s*` + value + `)*\s*\)` +
		`|\(\s*` + dbSQLOperand + dbCollate + `\s*=\s*` + dbCompared + value +
		`|` + call + `(?:(?:instr|locate|strcmp|field|find_in_set)\s*\(\s*` + value + `(?:\s*,\s*` + value + `)*\s*\)` +
		`|position\(\s*` + value + `\s+in\s+` + value + `\s*\)` +
		`|replace\s*\(\s*(?:` + dbSQLCall(dbSQLOperand) + `|` + dbSQLOperand + `)\s*,\s*` + dbRoleText + `\s*,)`
}

var (
	dbUsermetaWriteRe = regexp.MustCompile(`(?i)` + dbUsermetaWrite)
	dbRoleComparedRe  = regexp.MustCompile(dbRoleComparison())
	dbRoleVariableRe  = regexp.MustCompile("(?i)(?:\\bdeclare\\s+`?(\\w+)`?\\s[^;'\"]*|" + dbSetVariable + "`?(\\w+)`?\\s*:?=\\s*)" + dbRoleConst + `\s*;(?:\s|$)`)
	// Names here can have a spelling that the variable's own name does not show.
	dbHiddenVariableRe = regexp.MustCompile(`(?i)[^\x00-\x7f]|@\s*['"]|\bprepare\b`)
	dbRoleGrantRe      = regexp.MustCompile(`(?i)s:13:\\*"+administrator\\*"+|\bconcat\s*\([^)]*'"+administrator"+'`)
	// Any quoted administrator counts once an UPDATE sets the value.
	dbRoleUpdateRe = regexp.MustCompile("(?is)update\\s+`?\\w*usermeta`?\\s+set\\s+meta_value\\s*=.*?[\"`]administrator[\"`]")
	// The value of an existing administrator, found by comparing and then written.
	dbRoleCopyRe = regexp.MustCompile(`(?i)` + dbUsermetaWrite + `[^;]*?\bselect\b[^;]*?\bmeta_value\b[^;]*?\bfrom\b[^;]*?\w*usermeta\b[^;]*?"+administrator"+`)
	// The server runs what follows /*! and skips other comments.
	dbSQLExecutableComment = regexp.MustCompile(`/\*M?!\d*`)
	dbSQLComment           = regexp.MustCompile(`(?s)/\*.*?\*/|--\s[^\n]*|#[^\n]*`)
)

// inlineRoleVariables puts the role in place of a variable that holds it, so
// that a variable used only in comparisons grants nothing.
func inlineRoleVariables(sql string) string {
	if dbHiddenVariableRe.MatchString(sql) {
		return sql
	}
	// The body comes from the account: a few names are enough for real code, and
	// any further one keeps counting as a grant.
	for _, m := range dbRoleVariableRe.FindAllStringSubmatch(sql, 4) {
		name := m[1] + m[2]
		quoted := "`?" + name + "`?"
		for _, assigned := range []string{
			dbSetVariable + quoted + `\s*:?=\s*` + dbRoleConst,
			`\bdeclare\s+` + quoted + `\s[^;'"]*(?:` + dbRoleConst + `)?`,
		} {
			sql = regexp.MustCompile(`(?i)(?:`+assigned+`)\s*;(?:\s|$)`).ReplaceAllString(sql, "; ")
		}
		sql = regexp.MustCompile("(?i)`?\\b"+name+"\\b`?").ReplaceAllString(sql, `'s:13:"administrator"'`)
	}
	return sql
}

// grantsAdministrator reports whether body writes the WordPress administrator
// role into a usermeta table. A hit can drop the object, so promotion to any
// other role and code that only looks for the role must not match. The body is
// read with and without comments: a string can hold comment signs.
func grantsAdministrator(body string) bool {
	if !strings.Contains(strings.ToLower(body), "administrator") {
		return false
	}
	bare := dbSQLComment.ReplaceAllString(dbSQLExecutableComment.ReplaceAllString(body, " "), " ")
	for _, sql := range []string{body, bare} {
		inlined := inlineRoleVariables(sql)
		written := dbRoleComparedRe.ReplaceAllString(inlined, "$1 ")
		if dbRoleCopyRe.MatchString(inlined) || dbRoleUpdateRe.MatchString(written) ||
			dbUsermetaWriteRe.MatchString(sql) && dbRoleGrantRe.MatchString(written) {
			return true
		}
	}
	return false
}

// dbObjectKind names the four MySQL object types this scanner
// inspects. Used in finding categories and CLI subcommands.
type dbObjectKind string

const (
	dbObjectTrigger   dbObjectKind = "trigger"
	dbObjectEvent     dbObjectKind = "event"
	dbObjectProcedure dbObjectKind = "procedure"
	dbObjectFunction  dbObjectKind = "function"
)

// dbObjectAllKinds lists all valid kinds for the CLI's type validator.
var dbObjectAllKinds = []dbObjectKind{
	dbObjectTrigger, dbObjectEvent, dbObjectProcedure, dbObjectFunction,
}

// dbObjectFinding describes one detector hit before it is converted
// to an alert.Finding -- carrying the structured fields the CLI
// drop-object subcommand needs to look up the same row.
type dbObjectFinding struct {
	Server  string // managed address that supplied the definition
	Account string // empty when the owner of the schema is not proven
	Schema  string
	Kind    dbObjectKind
	Name    string
	Body    string
	IsMalw  bool // true: malware pattern hit; false: unexpected presence
}

// CheckDatabaseObjects scans every WordPress installation's database
// for triggers, events, procedures, and functions. Critical findings
// fire when the body matches a known-malware pattern; Warning
// findings fire when an object exists at all (vanilla CMSes ship
// none). The Detection.DBObjectScanning kill-switch silences both
// emit paths without disabling the manual drop-object CLI.
func CheckDatabaseObjects(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	if !dbObjectScanningEnabled(cfg) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var findings []alert.Finding
	wpConfigs, accounts := dbObjectWPConfigs(ctx)
	if len(wpConfigs) == 0 {
		return nil
	}

	allowlist := dbObjectAllowlistMap(cfg)
	var coverage dbObjectCoverage

	// Rank by mtime desc so recently touched WP installs are processed
	// first when the check timeout cuts iteration short.
	for _, wpConfig := range rankCMSConfigs(ctx, "db_objects", wpConfigs, accountScanMaxFiles(ctx, cfg)) {
		if ctx.Err() != nil {
			break
		}
		root := filepath.Dir(wpConfig)
		hits := scanInstallObjects(withScannedSite(ctx, root), wpConfig, accounts[wpConfig], allowlist, &coverage)
		findings = append(findings, hits...)
	}
	coverage.finish(ctx)
	return shareScopes(dropOwnedElsewhere(findings))
}

func scanInstallObjects(ctx context.Context, wpConfig, account string, allowlist map[string]bool, coverage *dbObjectCoverage) []alert.Finding {
	root := filepath.Dir(wpConfig)
	creds, complete := parseWPConfigChecked(wpConfig)
	if !complete || creds.dbName == "" {
		markCheckIncomplete(ctx, "db_objects")
		return nil
	}
	prefix, validPrefix := resolveTablePrefix(creds)
	if creds.dbUser == "" || !validPrefix {
		coverage.tokenGaps = append(coverage.tokenGaps, root)
	}
	creds.tablePrefix = prefix
	creds.queryCtx = ctx
	var installFindings []alert.Finding
	hits, err := dbObjectScanner(account, creds)
	if err != nil {
		markCheckIncomplete(ctx, "db_objects")
	}
	catalogScope, tokenScope := coverage.record(account, creds.dbName, root, err == nil)
	if len(hits) > 0 {
		// All catalog queries in a scan use one pinned server. Ignore the
		// site's DB_HOST for both proof and the subsequent user lookup.
		creds.dbHost = hits[0].Server
	}
	owned := make(map[string]bool)
	for i := range hits {
		privilege := dbObjectPrivilege(hits[i].Kind)
		if _, tested := owned[privilege]; !tested {
			owned[privilege] = ownsDBObjects(ctx, account, creds, hits[i].Kind)
		}
		if !owned[privilege] || ctx.Err() != nil {
			hits[i].Account = ""
		}
	}
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, "db_objects")
	}
	for _, h := range hits {
		if !h.IsMalw && allowsDBObject(allowlist, h) {
			continue
		}
		finding := h.toFinding()
		finding.CoverageScope = catalogScope
		installFindings = append(installFindings, finding)
	}
	// Retro-scan: when a trigger gates a privileged action on a
	// secret token in display_name, find users whose display_name
	// still carries the token. Zero matches is itself useful for
	// the incident report ("no evidence the backdoor fired").
	for _, h := range hits {
		if h.Kind != dbObjectTrigger || creds.dbUser == "" || !validPrefix {
			continue
		}
		tokens := magicTokensOf(h.Body)
		if len(tokens) == 0 {
			continue
		}
		if h.Account == "" || ctx.Err() != nil {
			// The token is part of the trigger's code.
			coverage.tokenGaps = append(coverage.tokenGaps, root)
			continue
		}
		tokenFindings, err := magicTokenScanner(ctx, account, creds, tokens)
		if err != nil {
			coverage.tokenGaps = append(coverage.tokenGaps, root)
		}
		for i := range tokenFindings {
			tokenFindings[i].CoverageScope = tokenScope
		}
		installFindings = append(installFindings, tokenFindings...)
	}
	return stampTenantIDIfEmpty(installFindings, account)
}

// Per-install scan boundaries. Tests replace them with inert scanners to
// prove ownership stamping for every finding name the check owns.
var (
	dbObjectScanner   = scanDBObjects
	magicTokenScanner = scanMagicTokenUsers
	magicTokensOf     = extractMagicTokens
)

// INFORMATION_SCHEMA runs none of the account's SQL, so an outdated login
// need not hide persistence objects. Bind the account's database name since
// the server's SQL mode determines how string literals are escaped.
func scanDBObjects(account string, creds wpDBCreds) ([]dbObjectFinding, error) {
	if creds.dbName == "" {
		return nil, nil
	}
	schema := creds.dbName
	server, err := mysqlclient.CatalogServer()
	if err != nil {
		return nil, err
	}
	admin := mysqlclient.RootSchema{Name: schema, CheckedServer: server}
	ctx := creds.queryCtx
	if ctx == nil {
		ctx = context.Background()
	}
	var hits []dbObjectFinding
	add := func(kind dbObjectKind, name, body string) {
		h := classifyDBObject(account, schema, kind, mysqlclient.BatchUnescape(name), body)
		h.Server = server
		hits = append(hits, h)
	}
	// TRIGGERS
	rows, err := admin.Query(ctx,
		`SELECT TRIGGER_NAME, ACTION_STATEMENT FROM INFORMATION_SCHEMA.TRIGGERS WHERE `+exactSchema("TRIGGER_SCHEMA"), schema, schema, schema)
	if err != nil {
		return hits, err
	}
	for _, row := range rows {
		name, body := splitTabRow(row)
		if name == "" {
			continue
		}
		add(dbObjectTrigger, name, body)
	}

	// EVENTS
	rows, err = admin.Query(ctx,
		`SELECT EVENT_NAME, EVENT_DEFINITION FROM INFORMATION_SCHEMA.EVENTS WHERE `+exactSchema("EVENT_SCHEMA"), schema, schema, schema)
	if err != nil {
		return hits, err
	}
	for _, row := range rows {
		name, body := splitTabRow(row)
		if name == "" {
			continue
		}
		add(dbObjectEvent, name, body)
	}

	// ROUTINES (procedures + functions)
	rows, err = admin.Query(ctx,
		`SELECT ROUTINE_NAME, ROUTINE_TYPE, ROUTINE_DEFINITION FROM INFORMATION_SCHEMA.ROUTINES WHERE `+exactSchema("ROUTINE_SCHEMA"), schema, schema, schema)
	if err != nil {
		return hits, err
	}
	for _, row := range rows {
		name, rtype, body := splitTabRow3(row)
		if name == "" {
			continue
		}
		kind := dbObjectProcedure
		if strings.EqualFold(rtype, "FUNCTION") {
			kind = dbObjectFunction
		}
		add(kind, name, body)
	}

	return hits, nil
}

// exactSchema matches a schema column with one name, bound three times. The first
// comparison lets the server look up the schema. By itself it can ignore case
// or a trailing space, and so match the database of another account.
func exactSchema(column string) string {
	return column + " = ? AND (BINARY " + column + " = BINARY ? OR (@@lower_case_table_names <> 0 AND BINARY LOWER(" + column + ") = BINARY LOWER(CONVERT(? USING utf8mb4))))"
}

// classifyDBObject decides whether a row matches the malware
// patterns (Critical) or merely exists (Warning).
func classifyDBObject(account, schema string, kind dbObjectKind, name, body string) dbObjectFinding {
	return dbObjectFinding{
		Account: account,
		Schema:  schema,
		Kind:    kind,
		Name:    name,
		Body:    body,
		IsMalw:  bodyHasMalwarePattern(body),
	}
}

// bodyHasMalwarePattern returns true when the SQL body matches any of
// the four classifier tiers:
//
//  1. dbMalwarePatterns / dbPersistenceMalwarePatterns: substring tokens
//     for OS-exec UDFs and file-IO sinks (sys_exec, INTO OUTFILE, etc.).
//  2. extractMagicTokens: high-entropy display_name activation gates.
//  3. grantsAdministrator: role-escalation writes.
//  4. dbPersistenceMalwareRegexes: multi-token shapes for password-hash
//     exfiltration reads.
//
// Substring matching stays case-insensitive via ToLower; the regex tier
// keeps its own `(?i)` flags so its semantics travel with the pattern.
func bodyHasMalwarePattern(body string) bool {
	body = normalizeDBPatternBody(body)
	lower := strings.ToLower(body)
	for _, p := range dbMalwarePatterns {
		if strings.Contains(lower, strings.ToLower(p.pattern)) {
			return true
		}
	}
	for _, p := range dbPersistenceMalwarePatterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	if len(extractMagicTokens(body)) > 0 || grantsAdministrator(body) {
		return true
	}
	for _, re := range dbPersistenceMalwareRegexes {
		if re.MatchString(body) {
			return true
		}
	}
	return false
}

func normalizeDBPatternBody(body string) string {
	repl := strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t")
	return repl.Replace(body)
}

// toFinding renders the structured hit into the alert.Finding shape
// the rest of the pipeline expects. Finding category encodes both
// kind and severity tier so operators can suppress per attack type.
func (h dbObjectFinding) toFinding() alert.Finding {
	check := fmt.Sprintf("db_unexpected_%s", h.Kind)
	severity := alert.Warning
	intro := "Unexpected"
	if h.IsMalw {
		check = fmt.Sprintf("db_malicious_%s", h.Kind)
		severity = alert.Critical
		intro = "Malicious"
	}
	// Both names appear in line-oriented metadata and in text searched
	// for account names and home directories. Keep unusual identifiers
	// reversible without letting them supply either.
	encoding := ""
	if url.QueryEscape(h.Schema) != h.Schema || url.QueryEscape(h.Name) != h.Name {
		h.Schema, h.Name = url.QueryEscape(h.Schema), url.QueryEscape(h.Name)
		encoding = "Identifiers: URL-encoded\n"
	}
	excerpt := h.Body
	if len(excerpt) > 240 {
		excerpt = excerpt[:240] + "..."
	}
	if h.Account == "" {
		return alert.Finding{
			Severity: severity,
			Check:    check,
			Message:  fmt.Sprintf("%s %s %s in database %s, owner not confirmed", intro, h.Kind, h.Name, h.Schema),
			Details: encoding + fmt.Sprintf("Schema: %s\nKind: %s\nName: %s\nA WordPress configuration names this database, but CSM could not confirm that it belongs to the same account. The code is not shown.",
				h.Schema, h.Kind, h.Name),
			Timestamp: time.Now(),
		}
	}
	return alert.Finding{
		Severity:  severity,
		Check:     check,
		Message:   fmt.Sprintf("%s %s %s in %s.%s", intro, h.Kind, h.Name, h.Account, h.Schema),
		Details:   fmt.Sprintf("Account: %s\n%sSchema: %s\nKind: %s\nName: %s\nBody: %s", h.Account, encoding, h.Schema, h.Kind, h.Name, excerpt),
		Timestamp: time.Now(),
	}
}

// allowlistKey shapes the suppression key:
// `<account>:<schema>:<type>:<name>`. Used for the Warning tier
// only -- Critical malware-pattern hits always fire.
func allowlistKey(h dbObjectFinding) string {
	return fmt.Sprintf("%s:%s:%s:%s", h.Account, h.Schema, h.Kind, h.Name)
}

// allowsDBObject applies the operator's list. Without a proven owner, the
// entry of any account for the same object counts.
func allowsDBObject(allowlist map[string]bool, h dbObjectFinding) bool {
	if h.Account != "" {
		return allowlist[allowlistKey(h)]
	}
	key := strings.TrimPrefix(allowlistKey(h), ":")
	for entry := range allowlist {
		if account, object, ok := strings.Cut(entry, ":"); ok && validAccountName.MatchString(account) && object == key {
			return true
		}
	}
	return false
}

func dbObjectAllowlistMap(cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	if cfg == nil {
		return out
	}
	for _, e := range cfg.Detection.DBObjectAllowlist {
		out[strings.TrimSpace(e)] = true
	}
	return out
}

// splitTabRow returns the first two tab-separated fields from a
// MySQL `-B -N` row. Empty strings if the row has fewer than two
// fields.
func splitTabRow(row string) (string, string) {
	parts := strings.SplitN(row, "\t", 2)
	if len(parts) < 2 {
		return "", ""
	}
	return parts[0], parts[1]
}

// splitTabRow3 returns the first three tab-separated fields. Used
// for ROUTINES which carries (name, type, body).
func splitTabRow3(row string) (string, string, string) {
	parts := strings.SplitN(row, "\t", 3)
	if len(parts) < 3 {
		return "", "", ""
	}
	return parts[0], parts[1], parts[2]
}

// dbObjectScanningEnabled resolves the tri-state cfg flag: nil and
// missing-config both mean default-on; an explicit *false means off.
func dbObjectScanningEnabled(cfg *config.Config) bool {
	if cfg == nil {
		return true
	}
	if cfg.Detection.DBObjectScanning == nil {
		return true
	}
	return *cfg.Detection.DBObjectScanning
}

// IsDBObjectKind reports whether s is one of the four valid kinds.
// Used by the CLI subcommand to validate user input before opening
// a connection.
func IsDBObjectKind(s string) bool {
	for _, k := range dbObjectAllKinds {
		if string(k) == s {
			return true
		}
	}
	return false
}

// extractMagicTokens returns the secret activation tokens referenced in
// a trigger body's `display_name LIKE '%<token>%'` clauses. The body
// classifier uses the same helper, and the user retro scan reuses the
// returned tokens to search the *_users table for matches. Tokens are
// deduplicated to keep query count bounded when a trigger references
// the same token across multiple branches.
//
// Returns nil for benign bodies so callers can skip MySQL entirely.
func extractMagicTokens(body string) []string {
	body = normalizeDBPatternBody(body)
	matches := magicTokenRegex.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	var out []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tok := m[1]
		if !validMagicToken(tok) {
			continue
		}
		if _, ok := seen[tok]; ok {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func validMagicToken(tok string) bool {
	if len(tok) < 10 || len(tok) > 32 {
		return false
	}
	hasUpper, hasLower, hasDigit := false, false, false
	for _, r := range tok {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '_' || r == '-':
		default:
			return false
		}
	}
	return hasUpper && hasLower && hasDigit
}

// scanMagicTokenUsers searches the WordPress users table for accounts
// whose display_name carries a backdoor activation token. A match is
// forensic evidence that the trigger fired against that user -- they
// may still be administrator, or the attacker may have demoted them
// after promotion. Either way the user requires manual review and is
// surfaced as Critical.
//
// The function is conservative about query construction. Tokens are
// guaranteed to be high-entropy [A-Za-z0-9_-]{10,32} strings by
// extractMagicTokens, and the table prefix is validated against
// [A-Za-z0-9_]+ before concatenation. Anything outside those character
// classes causes the scan to skip the query entirely rather than emit a
// half-built SQL statement against an untrusted prefix.
//
// The site's own login reads the table. It can be a view, which would run
// SQL of the account with the rights of the administrator.
func scanMagicTokenUsers(ctx context.Context, account string, creds wpDBCreds, tokens []string) ([]alert.Finding, error) {
	schema, tablePrefix := creds.dbName, creds.tablePrefix
	if len(tokens) == 0 || tablePrefix == "" || !validTablePrefix.MatchString(tablePrefix) {
		return nil, nil
	}
	var findings []alert.Finding
	for _, tok := range tokens {
		if !validMagicToken(tok) {
			continue
		}
		query := fmt.Sprintf(
			"SELECT ID, user_login, user_email, display_name FROM `%susers` WHERE display_name LIKE '%%%s%%'",
			tablePrefix, tok,
		)
		rows, err := mysqlclient.PerAccountQuery(ctx, creds.siteLogin(), query)
		if err != nil {
			return findings, err
		}
		for _, row := range rows {
			parts := strings.SplitN(row, "\t", 4)
			if len(parts) < 4 {
				continue
			}
			userID, userLogin, userEmail, displayName := parts[0], parts[1], parts[2], parts[3]
			findings = append(findings, alert.Finding{
				Severity:  alert.Critical,
				Check:     "db_magic_token_user",
				Message:   fmt.Sprintf("User %s (ID %s) carries backdoor activation token in %s.%susers", userLogin, userID, account, tablePrefix),
				Details:   fmt.Sprintf("Account: %s\nSchema: %s\nTable prefix: %s\nToken: %s\nUser ID: %s\nUser login: %s\nUser email: %s\nDisplay name: %s", account, schema, tablePrefix, tok, userID, userLogin, userEmail, displayName),
				Timestamp: time.Now(),
			})
		}
	}
	return findings, nil
}

// dbObjectWPConfigs lists the WordPress installs this check scans. Discovery is
// shared (wpinstalls.go): a subdomain or nested install carries the same
// injected objects as a primary one.
func dbObjectWPConfigs(ctx context.Context) ([]string, map[string]string) {
	installs := wpInstalls(ctx, "db_objects")
	wpConfigs := wpInstallConfigPaths(installs)
	accounts := make(map[string]string, len(installs))
	for _, install := range installs {
		accounts[install.ConfigPath] = install.Account
	}
	return wpConfigs, accounts
}
