package checks

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

// AutoRespondDBMalware processes database injection findings and takes
// automated action: reports the addresses in WordPress session tokens
// without blocking them, revokes compromised user sessions, and cleans
// confirmed malicious content from wp_options or stored database objects.
//
// Only acts on high-confidence findings:
//   - db_options_injection with confirmed malicious external script URLs
//   - db_siteurl_hijack (siteurl/home pointing to malicious content)
//   - db_malicious_trigger/event/procedure/function with structured metadata
//
// Does NOT act on:
//   - db_spam_injection (spam posts — needs manual review)
//   - db_post_injection (script in posts — too many FPs from page builders)
//   - db_options_injection without confirmed malicious URLs
func AutoRespondDBMalware(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	return AutoRespondDBMalwareWithPolicy(cfg, findings, nil)
}

// Database reads and backups can outlast the rule snapshot at dispatch.
// Once a write is refused, leave the rest of that response alone. Manual
// database commands have no automatic response policy.
type dbWritePolicy struct {
	cfg     *config.Config
	finding alert.Finding
	stopped bool
	paused  *alert.Finding
}

func (p *dbWritePolicy) mayWrite() bool {
	if p == nil {
		return true
	}
	if p.stopped {
		return false
	}
	if !ResponseDryRun(p.cfg) {
		p.stopped, p.paused = readResponseRules(suppressionDir(p.cfg)).suppressed(&p.finding, "")
		if !ResponseDryRun(p.cfg) {
			return !p.stopped
		}
	}
	p.stopped = true
	rememberResponsePreview(p.finding)
	return false
}

func (p *dbWritePolicy) appendPause(actions []alert.Finding) []alert.Finding {
	if p.paused != nil {
		return append(actions, *p.paused)
	}
	return actions
}

// previewsDatabase also keeps f for the responder until the host goes live.
func previewsDatabase(cfg *config.Config, f alert.Finding, remediate bool) bool {
	if !remediate || !ResponseDryRun(cfg) {
		return false
	}
	rememberResponsePreview(f)
	return true
}

func recordDatabasePreview(f alert.Finding, target, reason string) {
	RecordPreview(actionlog.Record{Op: "respond.database_cleanup", Target: target, Reason: reason, FindingID: alert.FindingID(f)})
}

func databaseResponseCheck(check string) bool {
	return check == "db_options_injection" || check == "db_siteurl_hijack" || maliciousDBObjectKind(check) != ""
}

// AutoRespondDBMalwareWithPolicy reports session addresses whether or not it
// may edit a database or revoke sessions. A caller's policy can veto the
// response, and the current rules can still stop it after a slow query.
func AutoRespondDBMalwareWithPolicy(cfg *config.Config, findings []alert.Finding, canRemediate func(alert.Finding) bool) []alert.Finding {
	if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.CleanDatabase {
		return nil
	}

	var actions []alert.Finding

	for _, f := range findings {
		if !databaseResponseCheck(f.Check) {
			continue
		}
		remediate := canRemediate == nil || canRemediate(f)
		if remediate && ResponseDryRun(cfg) {
			// A second reload during a query must not turn a preview
			// started with a stale live config into a write.
			if !cfg.AutoResponseDryRunEnabled() {
				preview := *cfg
				preview.AutoResponse.DryRun = new(true)
				cfg = &preview
			}
			remediate = !skipResponse(cfg, &f, "", &actions)
			if remediate {
				rememberResponsePreview(f)
			}
		}
		switch f.Check {
		case "db_options_injection":
			acts := handleMaliciousOption(cfg, f, remediate)
			actions = append(actions, acts...)
		case "db_siteurl_hijack":
			acts := handleSiteurlHijack(cfg, f, remediate)
			actions = append(actions, acts...)
		case "db_malicious_trigger", "db_malicious_event",
			"db_malicious_procedure", "db_malicious_function":
			if !remediate {
				continue
			}
			acts := handleMaliciousDBObject(cfg, f)
			actions = append(actions, acts...)
		}
	}

	return actions
}

// dbDropObjectFn is the seam through which handleMaliciousDBObject performs
// the backup-then-DROP. Overridden in tests so the routing and action
// emission can be exercised without a live MySQL server.
var dbDropObjectFn = dbDropObject

// handleMaliciousDBObject auto-cleans a confirmed malicious stored database
// object (trigger/event/procedure/function). Detection always fires; the
// DROP only runs when the operator has enabled auto_response.clean_database
// (checked by the caller). The object kind comes from the check name
// (db_malicious_<kind>); account/schema/name come from the finding details.
// DBDropObject records a SHOW CREATE backup in bbolt before dropping, so the
// action is reversible.
func handleMaliciousDBObject(cfg *config.Config, f alert.Finding) []alert.Finding {
	kind := maliciousDBObjectKind(f.Check)
	if kind == "" {
		return nil
	}
	account, schema, detailKind, name := parseDBObjectFindingDetails(f.Details)
	if account == "" || schema == "" || detailKind == "" || name == "" {
		return nil
	}
	if detailKind != kind {
		return nil
	}

	if previewsDatabase(cfg, f, true) {
		if dbDropObjectFn(account, schema, kind, name, true, nil).Success {
			recordDatabasePreview(f, fmt.Sprintf("%s %s.%s", kind, schema, name), f.Check+": would back up and drop it")
		}
		return nil
	}

	policy := &dbWritePolicy{cfg: cfg, finding: f}
	if !policy.mayWrite() {
		return policy.appendPause(nil)
	}
	res := dbDropObjectFn(account, schema, kind, name, false, policy)
	if policy.stopped {
		return policy.appendPause(nil)
	}
	if !res.Success {
		return []alert.Finding{{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-DB-CLEAN failed to drop %s %s.%s: %s", kind, schema, name, res.Message),
			Timestamp: time.Now(),
		}}
	}
	return []alert.Finding{{
		Severity:  alert.Warning,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-DB-CLEAN: Dropped malicious %s %s.%s (backup retained for restore)", kind, schema, name),
		Timestamp: time.Now(),
	}}
}

func maliciousDBObjectKind(check string) string {
	const prefix = "db_malicious_"
	if !strings.HasPrefix(check, prefix) {
		return ""
	}
	kind := strings.TrimPrefix(check, prefix)
	if !IsDBObjectKind(kind) {
		return ""
	}
	return kind
}

// parseDBObjectFindingDetails extracts the structured header fields a
// db_malicious_<kind> finding carries in its Details block. The SQL body is
// attacker-controlled and may contain lines that look like metadata, so parsing
// stops at Body and keeps the first value for each header key.
func parseDBObjectFindingDetails(details string) (account, schema, kind, name string) {
	encoded := false
	for _, line := range strings.Split(details, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Body:") {
			break
		}
		switch {
		case line == "Identifiers: URL-encoded":
			encoded = true
		case strings.HasPrefix(line, "Account: "):
			if account == "" {
				account = strings.TrimSpace(strings.TrimPrefix(line, "Account: "))
			}
		case strings.HasPrefix(line, "Schema: "):
			if schema == "" {
				schema = strings.TrimSpace(strings.TrimPrefix(line, "Schema: "))
			}
		case strings.HasPrefix(line, "Kind: "):
			if kind == "" {
				kind = strings.TrimSpace(strings.TrimPrefix(line, "Kind: "))
			}
		case strings.HasPrefix(line, "Name: "):
			if name == "" {
				name = strings.TrimSpace(strings.TrimPrefix(line, "Name: "))
			}
		}
	}
	if encoded {
		var schemaErr, nameErr error
		schema, schemaErr = url.QueryUnescape(schema)
		name, nameErr = url.QueryUnescape(name)
		if schemaErr != nil || nameErr != nil {
			return "", "", "", ""
		}
	}

	return
}

// handleMaliciousOption checks if a db_options_injection finding contains
// a confirmed malicious external script URL, and if so:
// 1. Reports the addresses of active WP sessions without blocking them
// 2. Revokes sessions for users with non-infra, non-private IPs only
// 3. Backs up and cleans the malicious content from the option
func handleMaliciousOption(cfg *config.Config, f alert.Finding, remediate bool) []alert.Finding {
	dbName, optionName := parseDBFindingDetails(f.Details)
	if dbName == "" || optionName == "" {
		return nil
	}

	// Validate option name — must be a plausible WP option name.
	if !isValidOptionName(optionName) {
		return nil
	}

	// Never act on CSM backup options — they preserve original malicious
	// content for recovery. Acting on them causes cascading backup loops.
	if strings.HasPrefix(optionName, "csm_backup_") {
		return nil
	}

	var actions []alert.Finding
	answered := make(map[string]bool)
	read := make(map[string]bool)
	var unread []string
	for _, site := range dbFindingSites(f, dbName) {
		if answered[site.dbHost] {
			continue
		}
		// Re-read the FULL option value from the database — the finding's
		// Details field only has a truncated 200-char preview.
		fullValue, err := readOptionValue(site.wpDBCreds, site.tablePrefix, optionName)
		if err != nil {
			unread = append(unread, site.dbHost)
			continue
		}
		read[site.dbHost] = true
		if fullValue == "" {
			continue
		}
		answered[site.dbHost] = true
		actions = append(actions, cleanMaliciousOption(cfg, f, site, optionName, fullValue, remediate)...)
	}
	// An old copy whose login fails is no news once another copy answered.
	if slices.ContainsFunc(unread, func(host string) bool { return !read[host] }) {
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-DB-CLEAN could not read option '%s', so a malicious script may still be in it (DB: %s)", optionName, dbName),
			Timestamp: time.Now(),
		})
	}
	return actions
}

func cleanMaliciousOption(cfg *config.Config, f alert.Finding, site dbFindingSite, optionName, fullValue string, remediate bool) []alert.Finding {
	var actions []alert.Finding
	creds, dbName := site.wpDBCreds, site.dbName

	// Only act on options with confirmed malicious external script URLs.
	maliciousURL := extractMaliciousScriptURL(fullValue)
	if maliciousURL == "" {
		return nil
	}

	// 1. Report the addresses of active WP sessions. They are not blocked:
	// the site owner's sessions are among them.
	suspiciousIPs, readErr := extractSuspiciousSessionIPs(creds, site.usersPrefix, cfg.InfraIPs)
	if len(suspiciousIPs) > 0 {
		actions = append(actions, sessionIPsNotice(suspiciousIPs,
			fmt.Sprintf("active WP session on compromised site, DB: %s", dbName), alert.CauseOf(f)))
	}
	preview := previewsDatabase(cfg, f, remediate)
	if preview {
		previewSessionRevoke(f, site, suspiciousIPs)
		if _, refusal := cleanOptionValue(optionName, fullValue); refusal == "" {
			recordDatabasePreview(f, fmt.Sprintf("option %s in %s.%soptions", optionName, dbName, site.tablePrefix),
				f.Check+": would remove the injected script")
		}
	}
	if !remediate || preview {
		if readErr != nil {
			actions = append(actions, sessionReadFailure(dbName))
		}
		return actions
	}

	// 2. Revoke sessions only for users with suspicious IPs.
	// This preserves the site admin's session if they're on an infra IP.
	policy := &dbWritePolicy{cfg: cfg, finding: f}
	revoked, failed, revokeErr := revokeCompromisedSessions(creds, site.usersPrefix, cfg.InfraIPs, policy)
	if readErr != nil || revokeErr != nil {
		actions = append(actions, sessionReadFailure(dbName))
	}
	if revoked > 0 {
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-DB-CLEAN: Revoked %d compromised WordPress sessions (DB: %s)", revoked, dbName),
			Timestamp: time.Now(),
		})
	}
	if len(failed) > 0 {
		actions = append(actions, sessionRevokeFailure(failed, dbName))
	}

	// 3. Back up the original value, then clean the malicious content.
	err := backupAndCleanOption(creds, site.tablePrefix, optionName, fullValue, maliciousURL, policy)
	if policy.stopped {
		return policy.appendPause(actions)
	}
	if err != nil {
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-DB-CLEAN could not clean option '%s', so a malicious script may still be in it: %v (DB: %s)", optionName, err, dbName),
			Timestamp: time.Now(),
		})
	} else {
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-DB-CLEAN: Removed malicious script from wp_options '%s' (DB: %s, URL: %s)", optionName, dbName, maliciousURL),
			Timestamp: time.Now(),
		})
	}

	return actions
}

// handleSiteurlHijack handles siteurl/home hijacking by revoking sessions
// and reporting their addresses. Does NOT modify siteurl/home values.
func handleSiteurlHijack(cfg *config.Config, f alert.Finding, remediate bool) []alert.Finding {
	dbName, _ := parseDBFindingDetails(f.Details)
	if dbName == "" {
		return nil
	}

	var actions []alert.Finding
	var unread []string
	optionName := siteurlOptionFromDetails(f.Details)
	answered := make(map[string]bool)
	for _, site := range dbFindingSites(f, dbName) {
		if answered[site.dbHost] {
			continue
		}
		value, err := readOptionValue(site.wpDBCreds, site.tablePrefix, optionName)
		if err != nil {
			unread = append(unread, site.dbHost)
			continue
		}
		answered[site.dbHost] = true
		// A stale finding or an invalid address alone cannot justify
		// ending sessions shared across the network.
		if !siteURLHasCode(value) {
			continue
		}
		done, err := revokeHijackedSessions(cfg, f, site, remediate)
		actions = append(actions, done...)
		if err != nil {
			actions = append(actions, sessionReadFailure(dbName))
		}
	}
	// An old copy whose login fails is no news once another copy answered.
	if slices.ContainsFunc(unread, func(host string) bool { return !answered[host] }) {
		actions = append(actions, sessionReadFailure(dbName))
	}
	return actions
}

// The error says that the sessions, or some of them, could not be read.
func revokeHijackedSessions(cfg *config.Config, f alert.Finding, site dbFindingSite, remediate bool) ([]alert.Finding, error) {
	var actions []alert.Finding
	creds, dbName := site.wpDBCreds, site.dbName

	suspiciousIPs, readErr := extractSuspiciousSessionIPs(creds, site.usersPrefix, cfg.InfraIPs)
	if len(suspiciousIPs) > 0 {
		actions = append(actions, sessionIPsNotice(suspiciousIPs,
			fmt.Sprintf("active session on hijacked site, DB: %s", dbName), alert.CauseOf(f)))
	}
	preview := previewsDatabase(cfg, f, remediate)
	if preview {
		previewSessionRevoke(f, site, suspiciousIPs)
	}
	if !remediate || preview {
		return actions, readErr
	}

	policy := &dbWritePolicy{cfg: cfg, finding: f}
	revoked, failed, revokeErr := revokeCompromisedSessions(creds, site.usersPrefix, cfg.InfraIPs, policy)
	if revoked > 0 {
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_response",
			Message:   fmt.Sprintf("AUTO-DB-CLEAN: Revoked %d sessions on hijacked site (DB: %s)", revoked, dbName),
			Timestamp: time.Now(),
		})
	}
	if len(failed) > 0 {
		actions = append(actions, sessionRevokeFailure(failed, dbName))
	}

	return policy.appendPause(actions), errors.Join(readErr, revokeErr)
}

func previewSessionRevoke(f alert.Finding, site dbFindingSite, ips []string) {
	if len(ips) == 0 {
		return
	}
	recordDatabasePreview(f, fmt.Sprintf("WordPress sessions in %s.%susermeta", site.dbName, site.usersPrefix),
		fmt.Sprintf("%s: would log out the users of %d addresses", f.Check, len(ips)))
}

func sessionReadFailure(dbName string) alert.Finding {
	return alert.Finding{
		Severity:  alert.Warning,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-DB-CLEAN could not read the WordPress sessions of a compromised site, so an attacker may still be logged in (DB: %s)", dbName),
		Timestamp: time.Now(),
	}
}

func sessionRevokeFailure(userIDs []string, dbName string) alert.Finding {
	// A shop can have thousands of customers logged in.
	named := strings.Join(userIDs[:min(len(userIDs), 10)], ", ")
	return alert.Finding{
		Severity:  alert.Warning,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-DB-CLEAN failed to revoke the sessions of %d WordPress users, who stay logged in (DB: %s, user IDs: %s)", len(userIDs), dbName, named),
		Timestamp: time.Now(),
	}
}

// sessionIPsNotice reports the addresses of WordPress sessions active on a
// compromised site. A session address cannot establish attacker attribution
// and may belong to the site owner. Keep the originating finding identity
// without setting address fields another responder could act on.
func sessionIPsNotice(ips []string, siteContext string, cause alert.Cause) alert.Finding {
	return alert.Finding{
		Severity:  alert.Warning,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-DB-CLEAN: %d addresses had sessions on a compromised site (%s); not blocked", len(ips), siteContext),
		Details:   "Session addresses: " + strings.Join(ips, ", "),
		Timestamp: time.Now(),
		Cause:     &cause,
	}
}

// --- URL analysis ---

// In a quoted address the browser drops tabs and line breaks. In an
// unquoted one they end the attribute.
const scriptAddress = `\s*=\s*(?:["']((?:https?:)?//[^"' \f<>]+)|((?:https?:)?//[^"'\s<>]+))`

var (
	scriptTagRe = regexp.MustCompile(`(?i)<script[^>]+`)
	scriptSrcRe = regexp.MustCompile(`(?i)src` + scriptAddress)
	// An SVG script loads href or xlink:href. Only the whole name counts.
	scriptHrefRe  = regexp.MustCompile(`(?i)[\s"'/](?:xlink:)?href` + scriptAddress)
	scriptStartRe = regexp.MustCompile(`(?i)<script[\s/]`)
	// A change of scheme can start an authority even without both slashes.
	browserURLRe = regexp.MustCompile(`(?i)^(?:(https?:)/*|//+)([^/].*)`)

	// A browser drops tabs and line breaks from an address.
	browserURLReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")
)

type scriptForm struct {
	includeStored bool
	storedSpaces  bool
}

func (form scriptForm) forTag(tag string) scriptForm {
	form.storedSpaces = form.storedSpaces || hasStoredSpaces(tag)
	return form
}

// scriptSrcURLs returns every external address the script tags in content
// load. Stored text is also read without its escapes, because JSON hides the
// quotes and line breaks of a tag.
func scriptSrcURLs(content string) []string {
	form := scriptForm{includeStored: true}
	urls := scriptURLs(content, form)
	if decoded := decodeStoredMarkup(content); decoded != content {
		urls = append(urls, scriptURLs(decoded, form)...)
		// In JSON, a doubled backslash can survive the same decoding
		// step that exposes the quotes around the address.
		if doubledSpaceRe.MatchString(content) {
			literal := storedMarkup(content, true)
			if literal != decoded && literal != content {
				// The quotes are now bare, but the retained escapes
				// can still split a name in nested JSON.
				form.storedSpaces = true
				urls = append(urls, scriptURLs(literal, form)...)
			}
		}
	}
	return urls
}

// plainScriptURLs leaves out what earlier releases could not read: escaped
// tags and the href of an SVG script.
func plainScriptURLs(content string) []string {
	return scriptURLs(content, scriptForm{})
}

func hasStoredSpaces(tag string) bool {
	return strings.Contains(tag, `\`) && !bareQuoteRe.MatchString(tag) && storedSpaceRe.MatchString(tag)
}

func appendScriptAddresses(urls []string, tag string, attr *regexp.Regexp, form scriptForm) []string {
	for _, match := range attr.FindAllStringSubmatch(tag, -1) {
		address := match[1] + match[2]
		if form.includeStored {
			// Match the tokenizer's reading of character references. A
			// raw numeric reference would end the host at the hash.
			address = html.UnescapeString(address)
		}
		urls = appendScriptURL(urls, address, form)
	}
	return urls
}

// scriptURLs returns the address of every src and *-src attribute. A lazy
// loader runs data-src, and a harmless one must not hide the src beside it.
// Earlier inventories only read src, and only the regex saw decoded slashes.
//
// The text is read twice. The page around a stored value decides
// where its tags start, so the first pass takes any "<script" up to the next
// bracket. The second reads it as a browser does, for a bracket inside a
// quoted value and an address written with entities, spaces, line breaks or
// backslashes.
func scriptURLs(content string, form scriptForm) []string {
	plain := unescapeStoredSlashes(content)
	tags := scriptTagRe.FindAllString(plain, -1)
	if len(tags) == 0 {
		return nil
	}
	var urls []string
	for _, tag := range tags {
		tagForm := form.forTag(tag)
		urls = appendScriptAddresses(urls, tag, scriptSrcRe, tagForm)
		if form.includeStored {
			urls = appendScriptAddresses(urls, tag, scriptHrefRe, tagForm)
		}
	}

	// A stored slash may separate the tag name from its attributes.
	// Keep the original reading too: a backslash followed by a slash
	// can itself introduce a host.
	if form.includeStored && plain != content {
		urls = appendScriptTags(urls, plain, form)
	}
	return appendScriptTags(urls, content, form)
}

// Stored fragments need not form a single HTML document. Tokenize each
// opening tag independently.
func appendScriptTags(urls []string, content string, form scriptForm) []string {
	starts := scriptStartRe.FindAllStringIndex(content, -1)
	consumed := 0
	for i, start := range starts {
		pos, end := start[0], len(content)
		if pos < consumed && i+1 < len(starts) {
			// A quoted value can swallow other fragments. Bound retries
			// to disjoint spans so broken quotes cannot force a rescan
			// of the entire remaining option for every candidate.
			end = starts[i+1][0]
			if !strings.Contains(content[pos:end], ">") {
				continue
			}
		}
		z := html.NewTokenizer(strings.NewReader(content[pos:end]))
		kind := z.Next()
		consumed = max(consumed, pos+len(z.Raw()))
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		tagForm := form.forTag(content[pos : pos+len(z.Raw())])
		_, more := z.TagName()
		for more {
			var key, value []byte
			key, value, more = z.TagAttr()
			name := string(key)
			if !strings.HasSuffix(name, "src") && (!form.includeStored || name != "href" && name != "xlink:href") {
				continue
			}
			urls = appendScriptURL(urls, string(value), tagForm)
		}
	}
	return urls
}

func appendScriptURL(urls []string, value string, form scriptForm) []string {
	address := strings.TrimFunc(browserURLReplacer.Replace(value), func(r rune) bool { return r <= ' ' })
	if escapedQuoteRe.MatchString(address) {
		return urls
	}
	normalized := strings.ReplaceAll(address, `\`, "/")
	match := browserURLRe.FindStringSubmatch(normalized)
	if match == nil {
		return urls
	}
	// Keep the earlier inventory's spelling for the upgrade comparison.
	if form.includeStored {
		match[2] = normalizeScriptAuthority(match[2])
	}
	// Spaces can occur before the @ in user info. Check the host itself.
	host := authorityHost(match[2])
	if strings.ContainsAny(host, " \f") {
		return urls
	}
	// A lone number can be a date folder when every slash is escaped.
	// Keep the browser's numeric host if even one slash is literal.
	escapedPath := singleStoredSlashRe.MatchString(address)
	numericHost := isAllDigits(host) && (!escapedPath || bareSlashRe.MatchString(address))
	// Without the page scheme these can also be relative paths.
	// Only infer a missing separator for an apparent hostname.
	if !strings.HasPrefix(normalized[len(match[1]):], "//") && !strings.Contains(host, ".") && !numericHost {
		return urls
	}
	// Stored paths and line breaks can look like a network address or
	// cut a host short. Keep the literal reading for real public hosts,
	// even when the decoded text names another one: a browser that gets
	// the text as it is loads this one.
	splitHost := form.storedSpaces && storedHostSpaceRe.MatchString(address)
	if (escapedPath || splitHost) && !numericHost && !isPublicHost(host) {
		return urls
	}
	return append(urls, match[1]+"//"+match[2])
}

// escapedSlashRe matches a forward slash behind one or more backslashes, the
// form every JSON-encoded and re-serialised option value takes.
var escapedSlashRe = regexp.MustCompile(`\\+/`)

// unescapeStoredSlashes restores the slashes of a URL stored inside a JSON or
// serialised option value. WordPress writes json_encode output straight into
// wp_options, so a stored payload reads "https:\/\/host\/payload.js"; without
// this the script matcher sees no "//" after the scheme and extracts nothing.
func unescapeStoredSlashes(value string) string {
	if !strings.Contains(value, `\/`) {
		return value
	}
	return escapedSlashRe.ReplaceAllString(value, "/")
}

var (
	// Only escapes in or next to the authority can affect the host.
	storedHostSpaceRe   = regexp.MustCompile(`^(?:\\+[nrt]|(?i:https?:)?[/\\]+[^/\\?#]*\\+[nrt])`)
	singleStoredSlashRe = regexp.MustCompile(`^\\+/[^/\\]`)
	bareSlashRe         = regexp.MustCompile(`[^\\]/`)
	doubledSpaceRe      = regexp.MustCompile(`\\\\[nrt]`)
	escapedQuoteRe      = regexp.MustCompile(`^\\+["']`)
	storedQuoteRe       = regexp.MustCompile(`\\+(["'])`)
	storedSpaceRe       = regexp.MustCompile(`\\+[nrt]`)
	// Keep each opening tag together, even across a quoted '>'. An
	// unfinished tag must not take in a later fragment.
	storedMarkupRe = regexp.MustCompile(`(?i)<script(?:[^<>"']|"[^"<]*"|'[^'<]*')*|[^<]+`)
	bareQuoteRe    = regexp.MustCompile(`[^\\]"`)
)

// browserHostProfile maps names as a browser does. The strict lookup profile
// refuses underscores and some hyphens, and would leave the name encoded.
var browserHostProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
)

// browserHostName returns the ASCII name a browser opens for host, without a
// single trailing root dot, or "" for a name that cannot be decoded.
func browserHostName(host string) string {
	name, err := browserHostProfile.ToASCII(host)
	if err != nil {
		return ""
	}
	// With STD3 rules off, check forbidden domain code points after mapping.
	// Otherwise an encoded or fullwidth separator can change the URL structure.
	for _, c := range name {
		if c <= ' ' || c == 0x7f || strings.ContainsRune(`#%/:<>?@[\]^|`, c) {
			return ""
		}
	}
	// Multiple dots carry empty labels. Repeated normalization must not
	// turn such a name into a different host.
	if strings.HasSuffix(name, "..") {
		return name
	}
	return strings.TrimSuffix(name, ".")
}

// The path test, reputation checks and inventory must see the same host.
// Decode only the host, never separators in user info, paths or queries.
func normalizeScriptAuthority(rest string) string {
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	start := strings.LastIndexByte(rest[:end], '@') + 1
	if strings.HasPrefix(rest[start:end], "[") {
		return rest
	}
	raw, _, _ := strings.Cut(rest[start:end], ":")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return rest
	}
	host := browserHostName(decoded)
	if host == "" {
		return rest
	}
	if ip := parseScriptIPv4(host); ip != nil {
		host = ip.String()
	}
	if host == raw {
		return rest
	}
	return rest[:start] + host + rest[start+len(raw):]
}

// Browsers allow a shorter IPv4 address whose last part fills the remaining
// octets. Leave a lone decimal number alone: it can be a year or date folder.
func parseScriptIPv4(host string) net.IP {
	if host == "" || host[0] < '0' || host[0] > '9' || !strings.Contains(host, ".") && !strings.HasPrefix(host, "0x") {
		return nil
	}
	parts := strings.SplitN(host, ".", net.IPv4len+1)
	if len(parts) > net.IPv4len {
		return nil
	}
	ip := make(net.IP, net.IPv4len)
	for i, part := range parts {
		base := 10
		if strings.HasPrefix(part, "0x") {
			base, part = 16, part[2:]
			// A hexadecimal prefix with no digits denotes zero in a URL.
			if part == "" {
				continue
			}
		} else if strings.HasPrefix(part, "0") {
			base = 8
		}
		last := i
		if i == len(parts)-1 {
			last = len(ip) - 1
		}
		n, err := strconv.ParseUint(part, base, 8*(last-i+1))
		if err != nil {
			return nil
		}
		for j := last; j >= i; j-- {
			ip[j] = byte(n & 0xff)
			n >>= 8
		}
	}
	return ip
}

// isPublicHost rejects folder and file names, such as "dev" or "app.min.js".
func isPublicHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	// A service can load scripts from its own private suffix too.
	// Only an unknown TLD falls back to a single non-ICANN label.
	return icann && suffix != host || !icann && strings.Contains(suffix, ".")
}

// Leave slashes for scriptURLs, which checks both readings of a leading
// escaped slash. Quotes and whitespace can be escaped at any JSON depth.
//
// White space is escaped only inside a string. A tag with a bare double quote
// is not in one, and a browser reads the backslash as part of a name.
func decodeStoredMarkup(value string) string {
	return storedMarkup(value, false)
}

func storedMarkup(value string, preserveDoubled bool) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	value = storedMarkupRe.ReplaceAllStringFunc(value, func(text string) string {
		if text[0] == '<' && !hasStoredSpaces(text) {
			return text
		}
		return storedSpaceRe.ReplaceAllStringFunc(text, func(escape string) string {
			if preserveDoubled && len(escape) > 2 {
				return escape[len(escape)-2:]
			}
			switch escape[len(escape)-1] {
			case 'n':
				return "\n"
			case 'r':
				return "\r"
			default:
				return "\t"
			}
		})
	})
	return storedQuoteRe.ReplaceAllString(value, "$1")
}

// knownSafeDomains are legitimate services that embed scripts in wp_options.
var knownSafeDomains = []string{
	"googletagmanager.com",
	"google-analytics.com",
	"googleapis.com",
	"gstatic.com",
	"google.com",
	"facebook.net",
	"facebook.com",
	"fbcdn.net",
	"connect.facebook.net",
	"chimpstatic.com",
	"mailchimp.com",
	"hotjar.com",
	"clarity.ms",
	"cloudflare.com",
	"cdnjs.cloudflare.com",
	"jquery.com",
	"jsdelivr.net",
	"unpkg.com",
	"wp.com",
	"wordpress.com",
	"gravatar.com",
	"tawk.to",
	"crisp.chat",
	"tidio.co",
	"intercom.io",
	"zendesk.com",
	"hubspot.com",
	"hubspot.net",
	"hs-scripts.com",
	"hs-analytics.net",
	"hsforms.com",
	"mautic.net",
	"pinterest.com",
	"twitter.com",
	"linkedin.com",
	"addthis.com",
	"sharethis.com",
	"recaptcha.net",
	"stripe.com",
	"paypal.com",
	"brevo-mail.com",
}

// extractMaliciousScriptURL finds a <script src="..."> URL in the content
// that is classified as an attacker script by isAttackerScriptURL.
//
// The classification uses an attack-indicator model (see url_reputation.go):
// a URL flags only when it shows attacker-characteristic markers (raw IP
// host, abused TLD, plaintext HTTP, known-bad exfil host, or no valid
// TLD). The previous allowlist-only model produced HIGH-severity findings
// for legitimate third-party widgets (OneTrust, Issuu, regional video
// embeds, regional tax-form widgets) whose domains were not on the
// allowlist; the attack-indicator model eliminates those false positives
// while still catching the injection patterns attackers actually use.
//
// knownSafeDomains is retained as a fast-path optimisation and operator-
// pre-approved list — see isAttackerScriptURL for the composition order.
func extractMaliciousScriptURL(content string) string {
	for _, address := range scriptSrcURLs(content) {
		if isAttackerScriptURL(address) {
			return address
		}
	}
	return ""
}

// isSafeScriptDomain checks if a script URL is from a known safe domain.
// Handles https://host, http://host, //host (protocol-relative), and
// host-with-port forms.
func isSafeScriptDomain(rawURL string) bool {
	_, rest, _ := strings.Cut(rawURL, "//")
	host := authorityHost(rest)

	for _, safe := range knownSafeDomains {
		if host == safe || strings.HasSuffix(host, "."+safe) {
			return true
		}
	}
	return false
}

// --- Validation ---

// validOptionNameRe allows alphanumeric, underscores, hyphens, colons, and dots.
// Rejects anything that could be SQL injection.
var validOptionNameRe = regexp.MustCompile(`^[a-zA-Z0-9_\-:.]+$`)

// isValidOptionName validates that an option name is safe for SQL interpolation.
func isValidOptionName(name string) bool {
	return len(name) > 0 && len(name) <= 191 && validOptionNameRe.MatchString(name)
}

// --- DB helpers ---

// parseDBFindingDetails extracts the database name and option name from
// a finding's Details field.
func parseDBFindingDetails(details string) (dbName, optionName string) {
	for _, line := range strings.Split(details, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Database: ") {
			dbName = strings.TrimPrefix(line, "Database: ")
		}
		if strings.HasPrefix(line, "Option: ") {
			optionName = strings.TrimPrefix(line, "Option: ")
		}
	}
	return
}

// dbFindingSite is the login of an install a database finding can come from.
// tablePrefix names the tables of the finding. A blog of a network has its own,
// but the network shares the user tables under usersPrefix.
type dbFindingSite struct {
	wpDBCreds
	usersPrefix string
}

// dbFindingSites returns every install whose configuration names the account,
// database and tables of the finding. Older findings lack a coverage scope.
// An old copy of a site can hold a login that no longer works, so
// callers try each. An unreadable copy must not stop the response for the
// others, which is why this does not refuse like wpVerifySites.
//
// Skips installs whose $table_prefix fails the safety check -- those values
// come straight from a cPanel-user-writable file and end up in SQL.
func dbFindingSites(f alert.Finding, dbName string) []dbFindingSite {
	account := dbFindingAccount(f.Message, f.Details)
	target := detailField(f.Details, "Table prefix")
	unit, _, _ := strings.Cut(f.CoverageScope, "\x00")

	// One finding needs its own account, not a search of every home.
	var installs []wpInstall
	if validAccountName.MatchString(account) && account != unknownAccount {
		installs = wpInstallsForAccount(context.Background(), "db_content", account)
	} else {
		installs = wpInstalls(context.Background(), "db_content")
	}
	var sites []dbFindingSite
	for _, path := range wpInstallConfigPaths(installs) {
		user := wpConfigUser(filepath.Dir(path))
		if account != "" && user != account {
			continue
		}
		creds := parseWPConfig(path)
		if creds.dbName != dbName {
			continue
		}
		base, ok := resolveTablePrefix(creds)
		if !ok {
			continue
		}
		// CheckDatabaseContent scopes each network by its base prefix
		// and server, even when the finding names a secondary blog.
		if unit != "" && unit != dbContentDedupKey(user, creds, base) {
			continue
		}
		creds.tablePrefix = base
		if target != "" && target != base {
			if !creds.multisite || !wpVerifyBlogPrefix(target, base) {
				continue
			}
			creds.tablePrefix = target
		}
		site := dbFindingSite{wpDBCreds: creds, usersPrefix: base}
		if !slices.Contains(sites, site) {
			sites = append(sites, site)
		}
	}
	return sites
}

// readOptionValue reads the full value of a wp_option from the database.
//
// mysqlclient returns mysql batch-mode output, where control bytes are rendered
// as escape sequences (a real newline becomes the two bytes "\n"). The value is
// unescaped back to its true bytes before returning so callers that write it
// back (the backup copy and the cleaned value) persist the original content
// rather than the escaped text, keeping PHP-serialized length prefixes valid.
//
// This path intentionally bypasses runMySQLQuery: that legacy scan helper trims
// each returned row before handing it to callers, but wp_options values may
// contain significant leading/trailing whitespace that must survive byte-for-
// byte when CSM writes the backup and cleaned option value.
func readOptionValue(creds wpDBCreds, prefix, optionName string) (string, error) {
	if !isValidOptionName(optionName) {
		return "", nil
	}
	query := fmt.Sprintf(
		"SELECT option_value FROM %soptions WHERE option_name='%s' LIMIT 1",
		prefix, escapeSQLString(optionName))
	lines, err := mysqlclient.PerAccountQuery(context.Background(), creds.siteLogin(), query)
	if err != nil || len(lines) == 0 {
		return "", err
	}
	return mysqlclient.BatchUnescape(lines[0]), nil
}

// extractSuspiciousSessionIPs reads WP session tokens and returns IPs that
// are NOT infra IPs, not private, and not loopback.
func extractSuspiciousSessionIPs(creds wpDBCreds, prefix string, infraIPs []string) ([]string, error) {
	query := fmt.Sprintf(
		"SELECT meta_value FROM %susermeta WHERE meta_key='session_tokens' AND meta_value != ''",
		prefix)
	lines, err := mysqlclient.PerAccountQuery(context.Background(), creds.siteLogin(), query)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var ips []string

	ipRe := regexp.MustCompile(`"ip";s:\d+:"([^"]+)"`)

	for _, line := range lines {
		matches := ipRe.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			ip := m[1]
			parsed := net.ParseIP(ip)
			if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
				continue
			}
			if isInfraIP(ip, infraIPs) {
				continue
			}
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}

	return ips, nil
}

// revokeCompromisedSessions clears session_tokens only for WP users whose
// sessions contain non-infra, non-private IPs. Returns the count of users
// revoked and the IDs of those the database refused to change, or an error
// when the sessions could not be read.
func revokeCompromisedSessions(creds wpDBCreds, prefix string, infraIPs []string, policy *dbWritePolicy) (revoked int, failed []string, err error) {
	// Get user IDs with active sessions.
	query := fmt.Sprintf(
		"SELECT user_id, meta_value FROM %susermeta WHERE meta_key='session_tokens' AND meta_value != ''",
		prefix)
	ctx := creds.queryCtx
	if ctx == nil {
		ctx = context.Background()
	}
	lines, err := mysqlclient.PerAccountQuery(ctx, creds.siteLogin(), query)
	if err != nil {
		return 0, nil, err
	}

	ipRe := regexp.MustCompile(`"ip";s:\d+:"([^"]+)"`)

	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		userID := strings.TrimSpace(parts[0])
		if !isAllDigits(userID) {
			continue
		}
		sessionData := parts[1]

		// Check if this user has any suspicious (non-infra, non-private) IPs.
		hasSuspicious := false
		matches := ipRe.FindAllStringSubmatch(sessionData, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			ip := m[1]
			parsed := net.ParseIP(ip)
			if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
				continue
			}
			if isInfraIP(ip, infraIPs) {
				continue
			}
			hasSuspicious = true
			break
		}

		if hasSuspicious {
			if !policy.mayWrite() {
				break
			}
			revokeQuery := fmt.Sprintf(
				"UPDATE %susermeta SET meta_value='' WHERE user_id=%s AND meta_key='session_tokens'",
				prefix, userID)
			if _, err := execSiteWrite(ctx, creds.siteLogin(), revokeQuery); err != nil {
				failed = append(failed, userID)
				continue
			}
			revoked++
		}
	}

	return revoked, failed, nil
}

// backupAndCleanOption saves the original value to a backup option, then
// removes malicious script injections from the option value. The error says
// why the option was left as it is.
func backupAndCleanOption(creds wpDBCreds, prefix, optionName, originalValue, maliciousURL string, policy *dbWritePolicy) error {
	if maliciousURL == "" {
		return errors.New("no malicious script found")
	}

	cleaned, refusal := cleanOptionValue(optionName, originalValue)
	if refusal != "" {
		return errors.New(strings.ToLower(refusal))
	}
	_, err := writeCleanOption(creds, prefix, optionName, originalValue, cleaned, policy)
	return err
}

// Removing literal markup would invalidate the byte counts in PHP strings.
var serializedOptionRe = regexp.MustCompile(`^[aOsCE]:[0-9]+:`)

func cleanOptionValue(name, value string) (cleaned, refusal string) {
	if serializedOptionRe.MatchString(strings.TrimSpace(value)) {
		return "", "Serialized option requires manual review"
	}
	cleaned = removeMaliciousScripts(value)
	if cleaned == value {
		return "", "Content unchanged after cleaning"
	}
	if optionInjectionRemains(name, cleaned) {
		return "", "Failed to remove all malicious scripts"
	}
	return cleaned, ""
}

func (c wpDBCreds) siteLogin() mysqlclient.Creds {
	return mysqlclient.Creds{User: c.dbUser, Password: c.dbPass, Host: c.dbHost, DBName: c.dbName}
}

var execSiteWrite = mysqlclient.PerAccountExec

func writeCleanOption(creds wpDBCreds, prefix, name, before, after string, policy *dbWritePolicy) (string, error) {
	ctx := creds.queryCtx
	if ctx == nil {
		ctx = context.Background()
	}
	conn := creds.siteLogin()
	const backupPrefix = "csm_backup_"
	suffix := "_" + rand.Text()
	backupName := backupPrefix + name[:min(len(name), 191-len(backupPrefix)-len(suffix))] + suffix
	insert := "INSERT INTO " + prefix + "options (option_name, option_value, autoload) VALUES (?, ?, 'no')"
	if !policy.mayWrite() {
		return "", errors.New("database response suppressed")
	}
	if _, err := execSiteWrite(ctx, conn, insert, backupName, before); err != nil {
		return "", errors.New("failed to back up option")
	}
	// A concurrent WordPress update wins, even if the option's collation
	// considers its new value equal to the one we previewed.
	update := "UPDATE " + prefix + "options SET option_value=? WHERE option_name=? AND BINARY option_value=?"
	if !policy.mayWrite() {
		return backupName, errors.New("database response suppressed")
	}
	rows, err := execSiteWrite(ctx, conn, update, after, name, before)
	if err != nil {
		return backupName, errors.New("failed to write cleaned option")
	}
	if rows != 1 {
		return backupName, errors.New("option changed before cleaning")
	}
	return backupName, nil
}

// A notice sink makes executable markup malicious regardless of URL
// reputation. Removing one known attacker URL must not permit a partial write
// while an ordinary HTTPS loader or inline script survives in the same row.
func optionInjectionRemains(option, value string) bool {
	if extractMaliciousScriptURL(value) != "" {
		return true
	}
	_, sink := pluginNoticeSinkOptions[strings.ToLower(strings.TrimSpace(option))]
	return sink && noticeExecutableMarker(value) != ""
}

// --- Script removal ---

// Cleanup needs a complete, empty script element. A quoted attribute
// may contain a greater-than sign, but never span another opening tag.
const literalScript = `<script[\s/](?:[^<>"']|"[^"<]*"|'[^'<]*')*>\s*</script\s*>`

var (
	maliciousScriptRe = regexp.MustCompile(`(?i)</style>\s*` + literalScript + `\s*<style>`)
	simpleScriptRe    = regexp.MustCompile(`(?i)` + literalScript)
	escapedMarkupRe   = regexp.MustCompile(`\\["'/]`)
)

// removeMaliciousScripts strips malicious <script> injections from content,
// preserving scripts that are not classified as attacker scripts.
//
// Uses the same isAttackerScriptURL predicate as extractMaliciousScriptURL
// so detection and removal stay semantically paired. If the detector
// would not flag a given URL as malicious, the remover must not strip
// it — otherwise an operator running DBCleanOption on an option that
// contains a real injection alongside a legitimate third-party embed
// (OneTrust, Issuu, regional widget) would silently lose the legitimate
// embed along with the attacker's script.
func removeMaliciousScripts(content string) string {
	remove := func(match string) string {
		// Editing escaped markup can invalidate its serialized container.
		if escapedMarkupRe.MatchString(match) || extractMaliciousScriptURL(match) == "" {
			return match
		}
		return ""
	}
	cleaned := maliciousScriptRe.ReplaceAllStringFunc(content, remove)
	cleaned = simpleScriptRe.ReplaceAllStringFunc(cleaned, remove)
	// Trim leftover spacing only in plain text. Whitespace around a
	// stored fragment can be part of its serialized value.
	if cleaned == content || escapedMarkupRe.MatchString(cleaned) {
		return cleaned
	}
	return strings.TrimSpace(cleaned)
}

// escapeSQLString escapes special characters for MySQL string interpolation.
func escapeSQLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	s = strings.ReplaceAll(s, "\x00", `\0`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\x1a", `\Z`)
	return s
}
