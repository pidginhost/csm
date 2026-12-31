package checks

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/cmsconfig"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// Malicious patterns in WordPress database content.
//
// requiresExternalScript: when true, a matching row is only reported if
// its content also contains a <script src=...> pointing at a domain NOT
// on the known-safe list. This filters out the legitimate analytics and
// widget embeds that site owners place in page content (Google Tag
// Manager, Google merchant badge, HubSpot, Mailchimp, etc.) without
// weakening detection of attacker-injected external loaders.
//
// confirm, when set, must also accept the content of a matching row.
type dbMalwarePattern struct {
	pattern                string
	severity               alert.Severity
	desc                   string
	requiresExternalScript bool
	confirm                func(content string) bool
}

// confirmed applies the pattern's post-filters to content that contains it.
// inPost selects the looser external-script filter for author-written content.
func (p dbMalwarePattern) confirmed(content string, inPost bool) bool {
	if p.confirm != nil && !p.confirm(content) {
		return false
	}
	if p.requiresExternalScript {
		if inPost {
			return hasMaliciousExternalScriptInPost(content)
		}
		return hasMaliciousExternalScript(content)
	}
	return true
}

// Keep the finding identity independent of the substring used to select rows.
func (p dbMalwarePattern) candidateToken() string {
	if p.pattern == fromCharCodePattern {
		return fromCharCodeToken
	}
	return p.pattern
}

func (p dbMalwarePattern) likePredicate(column, operand string) string {
	if p.pattern == fromCharCodePattern {
		// Binary CMS fields need a text charset for LOWER. A single-byte
		// charset preserves ASCII markers beside arbitrary serialized bytes.
		column = "LOWER(CONVERT(" + column + " USING latin1))"
	}
	return column + " LIKE " + operand
}

const scriptTagPattern = "<script"

// plainWriteRe matches a document.write of a date part or of quoted text
// that holds no markup or escape.
var plainWriteRe = regexp.MustCompile(`(?i)document\.write\(\s*(?:\(?new\s+Date(?:\(\s*\))?\)?\.get(?:FullYear|Year|Month|Date|Day|Hours|Minutes|Seconds)\(\s*\)|"[^"<>&%\\]*"|'[^'<>&%\\]*')\s*\)`)

// documentWriteAddsMarkup reports whether content writes anything else.
// Themes print the current year this way.
func documentWriteAddsMarkup(content string) bool {
	return strings.Contains(strings.ToLower(plainWriteRe.ReplaceAllLiteralString(content, "")), "document.write(")
}

var dbMalwarePatterns = []dbMalwarePattern{
	// The script-tag entry catches BOTH inline <script> blocks and
	// <script src=...> loaders as a fast LIKE pre-filter; the Go post-
	// filter (hasMaliciousExternalScript) verifies the presence of a
	// non-safe-domain external src before raising a finding. Inline
	// obfuscation without an external src is caught by the subsequent
	// code-pattern entries below.
	{scriptTagPattern, alert.High, "injected <script> tag with non-safe external src", true, nil},
	{"eval(", alert.High, "eval() in database content", false, nil},
	{"base64_decode", alert.High, "base64_decode in database content", false, nil},
	{"document.write(", alert.High, "document.write injection", false, documentWriteAddsMarkup},
	{fromCharCodePattern, alert.High, "JavaScript obfuscation (fromCharCode)", false, fromCharCodeHidesText},
	{".workers.dev", alert.Critical, "Cloudflare Workers exfiltration URL", false, nil},
	{"gist.githubusercontent.com", alert.Critical, "GitHub Gist payload URL", false, nil},
	{"pastebin.com/raw", alert.Critical, "Pastebin payload URL", false, nil},
}

// nonDocRootDirs are common account-data directories that are never candidate
// document roots during the home-directory walk. "www" is deliberately absent:
// where it is cPanel's alias for public_html the discovery walk collapses the
// symlink (canonicalWPInstallPath), and where it is a real directory it is a
// document root serving a real site.
var nonDocRootDirs = map[string]bool{
	"mail": true, "etc": true, "logs": true, "ssl": true, "tmp": true,
	"public_ftp": true, "cache": true, ".cagefs": true,
	"access-logs": true, "access_logs": true, "backups": true,
	"cgi-bin": true, "perl5": true, "spamassassin": true, "var": true,
}

// servedState records whether the panel currently serves a document root.
// A dormant install is not harmless -- it holds a live database and becomes
// public again the moment the domain is re-pointed -- but it is not being
// served to anyone today, and triage that cannot tell the two apart orders its
// queue wrongly in both directions.
type servedState int

const (
	// servedUnknown is the honest answer when the panel's domain map could not
	// be read. It is not "not served".
	servedUnknown servedState = iota
	servedByPanel
	notServed
)

// wpConfigPaths returns direct wp-config.php files at account document roots,
// each with whether the panel currently serves that root.
func wpConfigPaths(ctx context.Context) ([]string, map[string]servedState) {
	paths, served, _ := wpConfigPathsWithDomains(ctx)
	return paths, served
}

// wpConfigPathsWithDomains projects the shared install seam into the shapes
// CheckDatabaseContent works in. Discovery itself lives in wpinstalls.go, so
// this check, the object and overlap scanners, the core verifier and every
// fixer see the same installs.
func wpConfigPathsWithDomains(ctx context.Context) ([]string, map[string]servedState, map[string][]string) {
	installs, panelDomains := wpInstallsWithDomains(ctx, "db_content")
	paths := make([]string, 0, len(installs))
	served := make(map[string]servedState, len(installs))
	for _, in := range installs {
		paths = append(paths, in.ConfigPath)
		served[in.ConfigPath] = in.Served
	}
	return paths, served, panelDomains
}

// The shared vhost parser omits wildcard names because they cannot be used as
// an HTTP Host for exposure probes. They still declare a served document root
// and tenant ownership, so the database scan parses those rows separately.
func parseWildcardUserdataDomainRootsChecked(content string) ([]vhost, bool) {
	var out []vhost
	complete := true
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "*.") {
			continue
		}
		parsed, lineComplete := parseUserdataDomainRootsChecked(strings.TrimPrefix(line, "*.") + "\n")
		if !lineComplete || len(parsed) != 1 {
			complete = false
			continue
		}
		parsed[0].domain = "*." + parsed[0].domain
		parsed[0].rawDomain = rawPanelDomain(rawLine)
		out = append(out, parsed[0])
	}
	return out, complete
}

func docrootBelongsToCPanelUser(root, user string) bool {
	parts := strings.Split(filepath.Clean(root), string(filepath.Separator))
	for i, part := range parts {
		if isCPanelHomeBase(part) {
			return i+2 < len(parts) && parts[i+1] == user
		}
	}
	return false
}

func isCPanelHomeBase(name string) bool {
	if name == "home" {
		return true
	}
	if !strings.HasPrefix(name, "home") || len(name) == len("home") {
		return false
	}
	for _, r := range name[len("home"):] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

const maxWPSecondaryBlogs = 100

func spamCountLabel(n int, partial bool) string {
	if partial {
		return fmt.Sprintf("at least %d", n)
	}
	return strconv.Itoa(n)
}

const dbCoverageExampleLimit = 200

// dbScanCoverage counts why discovered installs could not be inspected and
// keeps one example path per reason. Multisite limits have their own detailed
// findings and are not counted again here.
//
// Independently completed databases retire their own previous findings.
type dbScanCoverage struct {
	discovered           int
	discoveryIncomplete  bool
	counts               map[string]int
	examples             map[string]string
	undecodable          string // quoted name and account behind incomplete_domains
	queryFailures        map[string]int
	queryFailureOverflow int
}

func (c *dbScanCoverage) record(reason, configPath string) {
	if c == nil {
		return
	}
	if c.counts == nil {
		c.counts = make(map[string]int, 5)
		c.examples = make(map[string]string, 5)
	}
	c.counts[reason]++
	if c.examples[reason] == "" {
		c.examples[reason] = configPath
	}
}

func (c *dbScanCoverage) skipped() int {
	if c == nil {
		return 0
	}
	var n int
	for _, v := range c.counts {
		n += v
	}
	return n
}

// summary renders the reason breakdown, or the empty string when nothing was
// attributed, including when discovery stops before reaching any install.
func (c *dbScanCoverage) summary() string {
	if c.skipped() == 0 {
		return ""
	}
	reasons := make([]string, 0, len(c.counts))
	for reason := range c.counts {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	var b strings.Builder
	fmt.Fprintf(&b, "%d of %d discovered installs could not be fully inspected.\n", c.skipped(), c.discovered)
	for _, reason := range reasons {
		// Account-controlled names must not forge reason lines or terminal
		// commands. Bound the escaped display so expansion cannot grow it.
		example := strconv.QuoteToASCII(c.examples[reason])
		example = truncateDB(example[1:len(example)-1], dbCoverageExampleLimit)
		fmt.Fprintf(&b, "%s=%d (example: %s)\n", reason, c.counts[reason], example)
	}
	if c.undecodable != "" {
		fmt.Fprintf(&b, "Domain name that cannot be decoded, for example: %s\n", c.undecodable)
	}
	b.WriteString(c.queryFailureSummary())
	if c.discoveryIncomplete {
		b.WriteString("Document-root discovery was incomplete; additional installs may be missing.\n")
	}
	return b.String()
}

// CheckDatabaseContent scans WordPress databases for injected malware,
// spam content, siteurl hijacking, and rogue admin accounts.
func CheckDatabaseContent(ctx context.Context, _ *config.Config, st *state.Store) []alert.Finding {
	ctx = withBaselineBatch(ctx, st)
	var findings []alert.Finding

	coverage := &dbScanCoverage{}
	installs, panelDomains := wpInstallsWithDomains(ctx, "db_content")
	coverage.discoveryIncomplete = checkHasGap(ctx, "db_content")
	if len(installs) == 0 {
		return appendDatabaseScanIncompleteFinding(ctx, nil, coverage)
	}
	// cPanel locks an account's database users when it suspends the account,
	// so every query against its installs fails with an access error. Such an
	// install is dropped before coverage is counted: leaving it in made the
	// scan permanently short of full coverage, with a warning no operator
	// action could clear while the account stayed suspended.
	// Query a shared database through a served site first. A dormant copy
	// found before a nested site would otherwise skip the ownership check.
	var served, other []wpInstall
	for _, in := range installs {
		if accountSuspended(wpConfigUser(in.DocRoot)) {
			continue
		}
		if in.Served == servedByPanel {
			served = append(served, in)
		} else {
			other = append(other, in)
		}
	}
	installs = slices.Concat(served, other)
	if len(installs) == 0 {
		return appendDatabaseScanIncompleteFinding(ctx, nil, coverage)
	}
	coverage.discovered = len(installs)
	domainOwnership := newPanelDomainOwnership(panelDomains)

	// Only read failures apply to every alias. The panel serves individual
	// sites, so each one has its own ownership coverage.
	seenDatabases := make(map[string]string, len(installs))
	unjudged := make(map[string]string)
	var domainAccount string
	completedScopes := make(map[string]bool)
	spamGroups := make(map[string]*spamScanGroup)
	// scopeRoots are the sites that lead to each database.
	scopeRoots := make(map[string][]string)
	for _, in := range installs {
		if ctx.Err() != nil {
			break
		}
		wpConfig, root := in.ConfigPath, in.DocRoot
		user := wpConfigUser(root)
		incompleteDomains := len(panelDomains[user]) > 0 && !domainOwnership.hasAccount(user)
		if in.Served == servedByPanel && incompleteDomains && domainAccount == "" {
			domainAccount = user
		}
		creds, err := readWPConfigCreds(wpConfig)
		if err != nil {
			coverage.record(configReadReason(err), wpConfig)
			markSiteUnread(ctx, "db_content", root)
			continue
		}
		if creds.dbName == "" || creds.dbUser == "" {
			// A missing login does not erase an otherwise known scope. Its
			// healthy alias must not retire findings this install could not
			// examine, regardless of which config discovery returned first.
			if prefix, ok := resolveTablePrefix(creds); creds.dbName != "" && ok {
				scope := dbContentDedupKey(user, creds, prefix)
				completedScopes[scope] = false
				scopeRoots[scope] = append(scopeRoots[scope], root)
			}
			coverage.record("missing_credentials", wpConfig)
			markSiteUnread(ctx, "db_content", root)
			continue
		}
		prefix, ok := resolveTablePrefix(creds)
		if !ok {
			coverage.record("unresolved_table_prefix", wpConfig)
			markSiteUnread(ctx, "db_content", root)
			continue
		}
		creds.tablePrefix = prefix
		creds.docrootServed = in.Served
		creds.panelDomains = domainOwnership
		scope := dbContentDedupKey(user, creds, prefix)
		scopeRoots[scope] = append(scopeRoots[scope], root)
		databaseKey := strings.Join([]string{
			user, creds.dbHost, creds.dbName, creds.dbUser, creds.dbPass, prefix,
			strconv.FormatBool(creds.multisite),
		}, "\x00")
		recordRead := func(reason string) {
			if reason != "" {
				coverage.record(reason, wpConfig)
				markSiteUnread(ctx, "db_content", root)
			} else if incompleteDomains {
				unjudged[root] = scope
			}
		}
		if reason, duplicate := seenDatabases[databaseKey]; duplicate {
			recordRead(reason)
			continue
		}
		// Isolate content-read gaps so an earlier install's failure cannot
		// mask this one's. The scanner keeps the outer context for multisite
		// limits, which already emit a separate account-specific finding.
		queryCtx, contentIncomplete := withIncompleteCheckCollector(ctx)
		creds.queryCtx = context.WithValue(queryCtx, wpAdminStoreKey{}, st)
		group := spamGroups[scope]
		if group == nil {
			group = loadSpamGroup(user, scope)
			spamGroups[scope] = group
		}
		creds.queryState = &dbQueryState{configPath: wpConfig, spamGroup: group}
		// Stamp each install's own slice before merging: the host-wide
		// summary appended below must never inherit an owner.
		installFindings := capPhantomAuthorFindings(wpInstallScanner(ctx, user, creds, prefix), maxPhantomAuthorsReported)
		if ctx.Err() != nil {
			group.interrupt()
		}
		multisiteLimited := false
		for i := range installFindings {
			installFindings[i].CoverageScope = scope
			if installFindings[i].Check == "db_content_scan_incomplete" {
				multisiteLimited = true
			}
		}
		findings = append(findings, stampTenantIDIfEmpty(installFindings, in.Account)...)
		var reason string
		switch {
		case creds.queryState.failed:
			reason = "query_failed"
		case creds.queryState.postsRemaining:
			reason = "posts_remaining"
		case contentIncomplete.contains("db_content"):
			reason = "incomplete_content"
		}
		scopeComplete := reason == "" && !multisiteLimited
		if prior, seen := completedScopes[scope]; seen {
			scopeComplete = scopeComplete && prior
		}
		completedScopes[scope] = scopeComplete
		coverage.recordQueryFailures(creds.queryState)
		seenDatabases[databaseKey] = reason
		recordRead(reason)
	}

	for scope, group := range spamGroups {
		if !group.settle() && completedScopes[scope] {
			completedScopes[scope] = false
			for _, root := range scopeRoots[scope] {
				delete(unjudged, root)
				markSiteUnread(ctx, "db_content", root)
				coverage.record("incomplete_content", filepath.Join(root, "wp-config.php"))
			}
		}
	}
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, "db_content")
		return findings
	}
	for i := range findings {
		scope := findings[i].CoverageScope
		findings[i].CoverageScope = state.UnitScope(scope, scopeRoots[scope]...)
	}
	// Only foreign addresses need the panel map. Freeze coverage for all
	// other findings before adding the sites whose domains are uncertain.
	if len(unjudged) > 0 || panelDomains == nil && coverage.discoveryIncomplete {
		snapshotDatabaseCoverage(ctx, "db_content", dbReadCoverage, completedScopes, scopeRoots)
		if panelDomains == nil {
			// An unreadable owner or document root invalidates the entire
			// ownership map, even for databases we could read.
			clear(completedScopes)
		}
		for _, in := range installs {
			scope, ok := unjudged[in.DocRoot]
			if !ok {
				continue
			}
			// A dormant alias cannot clear a served site's address if
			// we could not read that site's config to recover its scope.
			delete(completedScopes, scope)
			if in.Served == servedByPanel {
				markSiteUnread(ctx, "db_content", in.DocRoot)
				coverage.record("incomplete_domains", in.ConfigPath)
			}
		}
	}
	// Match the example path when possible. A read failure can take
	// precedence on every affected site, leaving no domain example path.
	if path := coverage.examples["incomplete_domains"]; path != "" {
		domainAccount = wpConfigUser(filepath.Dir(path))
	}
	if domainAccount != "" {
		name := undecodableDomain(panelDomains[domainAccount])
		coverage.undecodable = fmt.Sprintf("%s (account: %s)", quotedDomainExample(name), domainAccount)
	}
	recordUnreadUnits(ctx, "db_content", scopeRoots)
	recordCompletedCoverageScopes(ctx, "db_content", completedScopes)
	return appendDatabaseScanIncompleteFinding(ctx, findings, coverage)
}

// wpInstallScanner is the per-install scan boundary. Tests replace it with
// an inert scanner to prove ownership stamping for every finding name
// without driving each SQL scanner.
var wpInstallScanner = scanWPInstall

// scanWPInstall runs every content, user and multisite scanner for one
// discovered install and returns the unstamped findings.
func scanWPInstall(ctx context.Context, user string, creds wpDBCreds, prefix string) []alert.Finding {
	var installFindings []alert.Finding

	// Always scan the main-site (or single-site) tables. In
	// multisite, blog ID 1 keeps the unprefixed names; in a
	// single-site install these are the only tables.
	installFindings = append(installFindings, scanWPBlog(user, creds, prefix, prefix)...)

	// wp_users / wp_usermeta are network-wide in multisite, so
	// the user-table scan runs once regardless of the layout.
	admins := checkWPUsers(user, creds.withQueryStage("users"), prefix)
	installFindings = append(installFindings, admins...)

	// Multisite: enumerate active secondary blog IDs and scan
	// each one's wp_<N>_options / wp_<N>_posts. Spam, archived,
	// and deleted blogs are excluded -- their content is
	// already operator-suppressed at the WP level, and most
	// hosts have stale ones we'd otherwise alert on
	// indefinitely.
	if creds.multisite {
		installFindings = append(installFindings, checkWPSuperAdmins(user, creds.withQueryStage("super_admins"), prefix, admins...)...)
		installFindings = append(installFindings, scanMultisiteSecondaryBlogs(ctx, user, creds, prefix)...)
		// Last: a timeout of this wide query ends the scan of the install.
		installFindings = append(installFindings, checkWPBlogAdmins(user, creds.withQueryStage("blog_admins"), prefix)...)
	}
	return installFindings
}

// scanWPBlog runs checks whose tables belong to one blog. usersPrefix stays
// separate because multisite blogs share the network-wide users table.
func scanWPBlog(user string, creds wpDBCreds, sitePrefix, usersPrefix string) []alert.Finding {
	var findings []alert.Finding
	findings = append(findings, checkWPOptions(user, creds.withQueryStage("options"), sitePrefix)...)
	findings = append(findings, checkWPPosts(user, creds.withQueryStage("posts"), sitePrefix)...)
	findings = append(findings, checkWPStoredCode(user, creds.withQueryStage("stored_code"), sitePrefix)...)
	findings = append(findings, checkWPSpamTaxonomy(user, creds.withQueryStage("taxonomy"), sitePrefix)...)
	findings = append(findings, checkWPHiddenLinks(user, creds.withQueryStage("hidden_links"), sitePrefix)...)
	findings = append(findings, checkWPCloakConfig(user, creds.withQueryStage("cloak_config"), sitePrefix)...)
	// Rate change rather than vocabulary: the next kit will use different
	// words, but it will still publish a flood onto a long-quiet site.
	findings = append(findings, checkWPPostVolumeBurst(user, creds.withQueryStage("post_burst"), sitePrefix)...)
	findings = append(findings,
		checkWPPhantomAuthors(user, creds.withQueryStage("phantom_authors"), sitePrefix, usersPrefix, maxPhantomAuthorsReported)...)
	return findings
}

func wpConfigUser(path string) string {
	if home := wpInstallAccountRoot(filepath.Join(path, "wp-config.php")); home != "" {
		return filepath.Base(home)
	}
	return "unknown"
}

// dbContentHostCoverageDedupKey is the identity of the host-wide coverage
// summary. Its Details carry per-reason counts and examples that shift between
// cycles while the same degradation persists. The multisite limit warning keeps
// its own per-install identity.
const dbContentHostCoverageDedupKey = "install_coverage"

func appendDatabaseScanIncompleteFinding(ctx context.Context, findings []alert.Finding, coverage *dbScanCoverage) []alert.Finding {
	// Account scans run without the scheduled runner's coverage collectors.
	// The panel still tells us when we could not judge a served address.
	if coverage.undecodable == "" && !checkHasGap(ctx, "db_content") {
		return findings
	}
	// A multisite-limit warning covers only its own network. Suppress the
	// generic fallback only when no other coverage gaps need reporting.
	if coverage.skipped() == 0 && !coverage.discoveryIncomplete {
		for _, finding := range findings {
			if finding.Check == "db_content_scan_incomplete" {
				return findings
			}
		}
	}
	return append(findings, alert.Finding{
		Severity: alert.Warning,
		Check:    "db_content_scan_incomplete",
		Message:  "WordPress database scan could not inspect every discovered install",
		Details:  databaseScanIncompleteDetails(coverage),
		DedupKey: dbContentHostCoverageDedupKey,
	})
}

// databaseScanIncompleteDetails names what was skipped and why when the scan
// got far enough to attribute a cause, and falls back to the generic sentence
// when no install-specific cause was recorded.
func databaseScanIncompleteDetails(coverage *dbScanCoverage) string {
	const retained = "Findings without complete database coverage are retained."
	if summary := coverage.summary(); summary != "" {
		return summary + retained
	}
	return "A document-root record, wp-config.php file, or database query could not be read safely. " + retained
}

// scanMultisiteSecondaryBlogs queries wp_blogs for active blog IDs other than 1
// and runs the per-blog scans against each. The user-table scan does not
// iterate because WP shares wp_users / wp_usermeta across the entire network
// by default. A site-specific user table only exists on configurations that
// override that, which we ignore here for v1. The phantom-author scan does
// iterate each posts table, but joins it to that shared users table.
//
// blog_id=1 is excluded because its tables are unprefixed and were
// already scanned by the caller.
func scanMultisiteSecondaryBlogs(ctx context.Context, user string, creds wpDBCreds, prefix string) []alert.Finding {
	query := fmt.Sprintf(
		"SELECT blog_id FROM %sblogs WHERE archived = 0 AND deleted = 0 AND spam = 0 AND blog_id != 1 ORDER BY blog_id LIMIT %d",
		prefix, maxWPSecondaryBlogs+1,
	)
	rows := runMySQLQuery(creds.withQueryStage("multisite_discovery"), query)
	var findings []alert.Finding
	truncated := len(rows) > maxWPSecondaryBlogs
	if truncated {
		rows = rows[:maxWPSecondaryBlogs]
	}
	seen := make(map[string]bool, len(rows))
	for i, blogID := range rows {
		if ctx.Err() != nil {
			return findings
		}
		if !validSecondaryBlogID(blogID) || seen[blogID] {
			markCheckIncomplete(creds.queryCtx, "db_content")
			markCheckIncomplete(ctx, "db_content")
			continue
		}
		seen[blogID] = true
		sitePrefix := fmt.Sprintf("%s%s_", prefix, blogID)
		if creds.queryState != nil {
			creds.queryState.blogsLeft = len(rows) - i
		}
		findings = append(findings, scanWPBlog(user, creds, sitePrefix, prefix)...)
	}
	if truncated {
		markCheckIncomplete(ctx, "db_content")
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "db_content_scan_incomplete",
			Message:  fmt.Sprintf("WordPress multisite database scan reached its %d-site safety limit (account: %s)", maxWPSecondaryBlogs, user),
			Details: dbContentFindingDetails(creds, prefix,
				"The network has more active secondary sites than one scheduled scan can safely inspect."),
			DedupKey: dbContentDedupKey(user, creds, prefix,
				"The network has more active secondary sites than one scheduled scan can safely inspect."),
		})
	}
	return findings
}

func validSecondaryBlogID(id string) bool {
	n, err := strconv.ParseUint(id, 10, 64)
	return err == nil && n != 1 && strconv.FormatUint(n, 10) == id
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type wpDBCreds struct {
	dbName      string
	dbUser      string
	dbPass      string
	dbHost      string
	tablePrefix string
	// docrootServed records whether the panel serves this install's document
	// root, so a finding says whether it is reachable today.
	docrootServed servedState
	// panelDomains is the panel's domain ownership map. The foreign-host
	// check needs every account, not just this one, so a more-specific domain
	// delegated to another tenant wins over this account's parent domain.
	panelDomains *panelDomainOwnership
	// queryCtx carries the deadline for a scan or a finding re-check.
	// Without one the per-query timeout below still applies.
	queryCtx context.Context
	// queryOwner identifies the CMS check whose coverage depends on a query.
	// WordPress callers use the default owner when this is empty.
	queryOwner string
	// queryState is shared by the sequential queries for one install.
	// Coverage failures and an unusable connection are tracked separately.
	queryState *dbQueryState
	queryStage string
	// multisite is set when wp-config.php declares
	// `define('MULTISITE', true)`. In multisite, the main blog
	// (ID 1) keeps the unprefixed table names and secondary blogs
	// live under `wp_<N>_options` / `wp_<N>_posts`. CheckDatabaseContent
	// scans both layouts when this is set; a single-site install
	// (multisite=false) skips the wp_blogs lookup and per-site
	// iteration entirely.
	multisite bool
	// moreSites is set when the search for the account's sites reached a
	// limit, so another site can hold what this one does not.
	moreSites bool
}

// parseWPConfig extracts database credentials from wp-config.php.
func parseWPConfig(path string) wpDBCreds {
	creds, complete := parseWPConfigChecked(path)
	if !complete {
		return wpDBCreds{}
	}
	return creds
}

func parseWPConfigChecked(path string) (wpDBCreds, bool) {
	creds, err := readWPConfigCreds(path)
	return creds, err == nil
}

// WPConfigDatabase returns the database and table prefix WordPress uses. The
// error is cmsconfig.ErrUndecidable when the file does not settle them.
func WPConfigDatabase(path string) (schema, prefix string, err error) {
	creds, err := readWPConfigCreds(path)
	return creds.dbName, creds.tablePrefix, err
}

// QueryWPSite reads a WordPress site's tables with the site's own login, on
// the server CSM administers. Its tables can be views that run SQL of the
// account with the rights of the reader, so root must not read them. The
// configuration must still name the expected database and tables.
func QueryWPSite(ctx context.Context, configPath, schema, tablePrefix, query string) ([]string, error) {
	creds, err := readWPConfigCreds(configPath)
	if err != nil {
		return nil, err
	}
	prefix, ok := resolveTablePrefix(creds)
	if !ok || prefix != tablePrefix || creds.dbName != schema {
		return nil, errors.New("the site's database or table prefix changed during capture")
	}
	return mysqlclient.AdminServerQuery(ctx, creds.siteLogin(), query)
}

// readWPConfigCreds returns the login and tables WordPress uses. A file that
// does not settle all of them returns cmsconfig.ErrUndecidable: callers clean
// and drop database objects, some of them as root.
func readWPConfigCreds(path string) (wpDBCreds, error) {
	return readWPConfigCredsContext(context.Background(), path)
}

func readWPConfigCredsContext(ctx context.Context, path string) (wpDBCreds, error) {
	core, stop := cmsconfig.Path(""), "wp-settings.php"
	// WordPress may live in a folder below its configuration.
	var snapshot cmsSnapshot
	dir, err := snapshot.wordPressBeside(path)
	if err != nil {
		return wpDBCreds{}, err
	}
	if dir != "" {
		core, stop = cmsconfig.Path(dir+"/"), filepath.Join(dir, stop)
	}
	config, err := snapshot.eval(ctx, path, cmsconfig.Options{
		Consts: []string{
			"DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST",
			"MULTISITE", "SUBDOMAIN_INSTALL", "VHOST", "SUNRISE",
		},
		Preset: map[string]cmsconfig.Value{"ABSPATH": core},
		Vars:   map[string]cmsconfig.Value{"table_prefix": {}},
		Stop:   stop,
	})
	if errors.Is(err, errCMSConfigTooLarge) {
		return wpDBCreds{}, errAccountFileTooLarge
	}
	if err != nil {
		return wpDBCreds{}, err
	}
	var text configText
	creds := wpDBCreds{
		dbName:      text.get(config.Const("DB_NAME"), ""),
		dbUser:      text.get(config.Const("DB_USER"), ""),
		dbPass:      text.get(config.Const("DB_PASSWORD"), ""),
		dbHost:      text.get(config.Const("DB_HOST"), "localhost"),
		tablePrefix: text.get(config.Var("table_prefix"), ""),
	}
	if creds.dbHost == "" {
		creds.dbHost = "localhost"
	}
	// WordPress finds no host in a bare path and uses its default socket.
	if strings.HasPrefix(creds.dbHost, "/") {
		_, socket, _ := strings.Cut(creds.dbHost, ":/")
		creds.dbHost = "localhost"
		if socket != "" {
			creds.dbHost += ":/" + socket
		}
	}
	if creds.tablePrefix == "" && config.Var("table_prefix").Defined() {
		// Callers read an empty prefix as the default one.
		text.err = cmsconfig.ErrUndecidable
	}
	// As in is_multisite(): MULTISITE decides, then any of the others.
	if network := config.Const("MULTISITE"); network.Defined() {
		if creds.multisite, err = network.Bool(); err != nil {
			text.err = err
		}
	} else {
		for _, name := range []string{"SUBDOMAIN_INSTALL", "VHOST", "SUNRISE"} {
			v := config.Const(name)
			if _, err := v.Bool(); err != nil {
				text.err = err
			}
			creds.multisite = creds.multisite || v.Defined()
		}
	}
	if text.err != nil {
		return wpDBCreds{}, text.err
	}
	return creds, nil
}

// runMySQLQuery executes a MySQL query via the in-process database/sql
// driver and returns each row tab-joined, matching the legacy
// `mysql -N -B -e <query>` output shape so existing tab-split callers
// keep working unchanged. Returns nil on any open / query / scan
// error (the legacy implementation swallowed errors the same way).
// Var so tests can serve canned rows without a live database.
var runMySQLQuery = func(creds wpDBCreds, query string) []string {
	if creds.queryState != nil && creds.queryState.halted {
		return nil
	}
	parent := creds.queryCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	rows, err := mysqlclient.PerAccountQuery(ctx, mysqlclient.Creds{
		User:     creds.dbUser,
		Password: creds.dbPass,
		Host:     creds.dbHost,
		DBName:   creds.dbName,
	}, query)
	// The spam search asks again for fewer posts, and reports any it cannot read.
	if creds.queryStage == "spam_posts" && errors.Is(err, mysqlclient.ErrResultTooLarge) {
		creds.queryState.spamTooLarge = true
		return nil
	}
	// Elementor also limits the query itself. Its share running out
	// says nothing about whether the server can answer other checks.
	if creds.queryStage == "elementor" && parent.Err() != nil {
		markCheckIncomplete(parent, "db_content")
		return nil
	}
	if err != nil {
		creds.queryState.record(creds.queryStage, err)
		markCheckIncomplete(creds.queryCtx, creds.queryCheck())
		return nil
	}
	// Trimming a row can shift an empty ID into the next column. Dropping
	// a blank row can hide a blog or make a full page look like EOF.
	switch creds.queryStage {
	case "spam_posts", "elementor", "multisite_discovery", "admin_list", "super_admins", "blog_admins":
		return rows
	}
	out := make([]string, 0, len(rows))
	for _, line := range rows {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c wpDBCreds) queryCheck() string {
	if c.queryOwner != "" {
		return c.queryOwner
	}
	return "db_content"
}

// siteURLPoisonReason reports why a siteurl/home value cannot be a real site
// address, and whether it is one at all. WordPress concatenates this value to
// build every asset URL it emits, so an attacker who rewrites it makes the
// address it names load on every page without touching a single file.
//
// The test is the URL's shape, not its host. Hosting a site under a domain
// that is not served locally is ordinary -- sites move, staging lives
// elsewhere, and a theme demo keeps its vendor address -- so a host check
// would report dozens of healthy installs. Shape does not have that problem:
// a site address is an origin plus an optional subdirectory. A backslash, a
// query string, a fragment, a script for a path, or a non-web scheme cannot
// appear in one.
func siteURLPoisonReason(value string) (string, bool) {
	// MySQL query rows preserve batch-mode escaping. Parse the stored bytes,
	// not the escaped transport form, or control characters can look like an
	// ordinary path and evade the shape checks below.
	value = strings.TrimSpace(mysqlclient.BatchUnescape(value))
	if value == "" {
		return "", false
	}
	if strings.ContainsRune(value, '\\') {
		return "address carries a backslash", true
	}
	u, err := url.Parse(value)
	if err != nil {
		return "value is not a URL", true
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return "scheme is not http or https", true
	}
	if u.Hostname() == "" {
		return "no host", true
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "port is outside the valid range", true
		}
	}
	if u.RawQuery != "" || strings.Contains(value, "?") {
		return "address carries a query string", true
	}
	if u.Fragment != "" || strings.Contains(value, "#") {
		return "address carries a fragment", true
	}
	if isScriptPath(u.Path) {
		return "address resolves to a script", true
	}
	return "", false
}

// isScriptPath reports whether a URL path's final segment names a client- or
// server-side script. A site address always ends at a directory.
func isScriptPath(path string) bool {
	segment := path
	if i := strings.LastIndex(segment, "/"); i >= 0 {
		segment = segment[i+1:]
	}
	segment = strings.ToLower(segment)
	if isExecutablePHPName(segment) {
		return true
	}
	switch filepath.Ext(segment) {
	case ".js", ".mjs", ".cjs",
		".asp", ".aspx", ".ashx", ".asmx",
		".jsp", ".jspx", ".cfm",
		".cgi", ".pl", ".py", ".rb":
		return true
	default:
		return false
	}
}

func siteURLHasCode(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(lower, "eval(") || strings.Contains(lower, "<script")
}

// checkWPOptions checks for siteurl/home hijacking and injected JavaScript.
func checkWPOptions(user string, creds wpDBCreds, prefix string) []alert.Finding {
	var findings []alert.Finding
	foreignByOption := make(map[string]*alert.Finding, 2)
	if creds.queryState == nil {
		creds.queryState = new(dbQueryState)
	}

	// Check siteurl and home for hijacking
	query := fmt.Sprintf(
		"SELECT option_name, option_value FROM %soptions WHERE option_name IN ('siteurl', 'home', 'admin_email') LIMIT 10",
		prefix)
	lines := runMySQLQuery(creds, query)

	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		// WordPress's default option_name collation is case-insensitive, so a
		// differently-cased row can satisfy get_option("siteurl") and this SQL
		// query. Keep the Go-side security check consistent with that lookup.
		optName := strings.ToLower(strings.TrimSpace(parts[0]))

		if optName == "siteurl" || optName == "home" {
			if siteURLHasCode(parts[1]) {
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "db_siteurl_hijack",
					Message:  fmt.Sprintf("WordPress %s contains malicious code (account: %s)", optName, user),
					Details: dbContentFindingDetails(creds, prefix,
						fmt.Sprintf("%s = %s", optName, truncateDB(parts[1], 200))),
					DedupKey: dbContentDedupKey(user, creds, prefix,
						fmt.Sprintf("%s = %s", optName, truncateDB(parts[1], 200))),
				})
			} else if reason, bad := siteURLPoisonReason(parts[1]); bad {
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "db_siteurl_invalid",
					Message:  fmt.Sprintf("WordPress %s is not a site address (account: %s): %s", optName, user, reason),
					Details: dbContentFindingDetails(creds, prefix,
						fmt.Sprintf("%s = %s\nWordPress builds every asset URL from this value, so the address it names is loaded on every page.",
							optName, truncateDB(parts[1], 200))),
					DedupKey: dbContentDedupKey(user, creds, prefix,
						"reason="+reason,
						fmt.Sprintf("%s = %s\nWordPress builds every asset URL from this value, so the address it names is loaded on every page.",
							optName, truncateDB(parts[1], 200))),
				})
			} else if foreign := foreignSiteURLFinding(user, creds, prefix, optName, parts[1]); foreign != nil {
				// siteurl and home commonly hold the same address. Emit one stable
				// condition per blog, preferring siteurl regardless of row order.
				if current := foreignByOption[optName]; current == nil || foreign.Details < current.Details {
					foreignByOption[optName] = foreign
				}
			}
		}
	}
	for _, option := range []string{"siteurl", "home"} {
		if foreign := foreignByOption[option]; foreign != nil {
			findings = append(findings, *foreign)
			break
		}
	}

	// Path 1: External script URLs in any option — only flag non-safe domains.
	batch := baselineBatch(creds.queryCtx)
	// Database names can repeat across accounts and database servers.
	// Keep the previous inventory until this installation is rebaselined.
	site := dbContentDedupKey(user, creds, prefix)
	if batch == nil {
		if db := store.Global(); db != nil {
			site = db.ExternalScriptInventorySite(site, externalScriptSiteKey(creds.dbName, prefix))
		}
	}
	retireMissing := batch.ScriptInventory(site)
	storedKnown := store.Global().StoredScriptsKnown(site)
	pagesKnown := store.Global().ScriptPagesKnown(site)
	firstSeen := storeFirstSeen(creds.queryCtx, site)
	var staged [][2]string
	if batch != nil {
		firstSeen = func(option, host string, _ bool) bool {
			staged = append(staged, [2]string{option, host})
			return false
		}
	}
	before := len(findings)
	inspect := func(optName, optValue string, firstPage bool) bool {
		if len(findings)-before >= maxOptionScriptFindings {
			return false
		}
		// Skip CSM backup options — they preserve the original malicious
		// content for recovery and should not be re-detected/re-cleaned.
		if strings.HasPrefix(optName, "csm_backup_") {
			return true
		}

		maliciousURL := extractMaliciousScriptURL(mysqlclient.BatchUnescape(optValue))
		if maliciousURL == "" {
			// A page older releases never read is inventory only.
			limit := 0
			if firstPage || pagesKnown {
				limit = maxOptionScriptFindings - (len(findings) - before)
			}
			findings = append(findings, newExternalScriptFindings(user, creds, prefix, optName, optValue, storedKnown, limit, firstSeen)...)
		} else {
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "db_options_injection",
				Message:  fmt.Sprintf("Malicious script injection in wp_options '%s' (account: %s)", optName, user),
				Details: dbContentFindingDetails(creds, prefix,
					fmt.Sprintf("Option: %s", optName),
					fmt.Sprintf("Malicious URL: %s", maliciousURL),
					fmt.Sprintf("Content preview: %s", truncateDB(optValue, 200))),
				DedupKey: dbContentDedupKey(user, creds, prefix,
					fmt.Sprintf("Option: %s", optName),
					fmt.Sprintf("Malicious URL: %s", maliciousURL),
					fmt.Sprintf("Content preview: %s", truncateDB(optValue, 200))),
			})
		}
		return len(findings)-before < maxOptionScriptFindings
	}
	// All blogs in a network share query failures. A regular scan only
	// needs this blog's src query to run and succeed.
	state := creds.queryState
	failed, failures := state.failed, state.failureCount()
	srcEnded := eachWPOption(creds, prefix, "option_value LIKE '%<script%src%'", inspect)
	srcComplete := !state.halted && state.failed == failed && state.failureCount() == failures
	// An SVG script loads href instead. Asked separately, so that a large
	// result here cannot cost the rows above.
	svgEnded := eachWPOption(creds, prefix,
		`option_value LIKE '%<svg%<script%href%' AND option_value NOT LIKE '%<script%src%' AND option_name NOT LIKE 'csm\_backup\_%'`, inspect)
	if batch != nil {
		// A partial batch must not silently acknowledge a new host
		// against the last completed inventory.
		if svgEnded && !state.failed {
			for _, seen := range staged {
				_ = batch.RecordExternalScript(site, seen[0], seen[1])
			}
			_ = batch.FinishExternalScripts(site, srcEnded)
			// Unread rows may hold hosts. Keep their earlier references.
			if srcEnded {
				retireMissing()
			}
		}
	} else if srcComplete {
		// A site can hold more SVG scripts than a scan reads, or too large
		// ones, for good. That must not hold back reports of new hosts.
		if sdb := store.Global(); sdb != nil && !keepsScriptInventory(creds.queryCtx, sdb, site) {
			allRows := srcEnded && svgEnded && !state.halted && state.failureCount() == failures
			_ = sdb.FinishExternalScriptBaseline(site, allRows, time.Now())
		}
	}

	// Path 1b: Plugin status options that WordPress renders as admin
	// notices. These are queried by name because the generic script lookup
	// above caps its result set and requires a src attribute, while an
	// injection here may be inline. The option's identity is the verdict,
	// so neither host reputation nor the first-seen baseline applies.
	findings = append(findings, checkWPPluginNotices(user, creds, prefix)...)

	// Path 2: Inline script/code injection in core WP options that should
	// NEVER contain JavaScript (siteurl, home, blogname, blogdescription).
	coreOpts := "siteurl', 'home', 'blogname', 'blogdescription', 'admin_email"
	codePatterns := "<script"
	query = fmt.Sprintf(
		"SELECT option_name, LEFT(option_value, 500) FROM %soptions WHERE option_name IN ('%s') AND option_value LIKE '%%%s%%'",
		prefix, coreOpts, codePatterns)
	lines = runMySQLQuery(creds, query)

	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: alert.Critical,
			Check:    "db_options_injection",
			Message:  fmt.Sprintf("Malicious content in core wp_option '%s' (account: %s)", parts[0], user),
			Details: dbContentFindingDetails(creds, prefix,
				fmt.Sprintf("Option: %s", parts[0]),
				fmt.Sprintf("Content preview: %s", truncateDB(parts[1], 200))),
			DedupKey: dbContentDedupKey(user, creds, prefix,
				fmt.Sprintf("Option: %s", parts[0]),
				fmt.Sprintf("Content preview: %s", truncateDB(parts[1], 200))),
		})
	}

	return findings
}

const (
	wpMalwarePageSize = 20
	maxWPPostExamples = 5
)

// maxOptionScriptFindings bounds what one flooded options table reports in a
// scan. The rest follow once these are cleaned.
const maxOptionScriptFindings = 100

// dbRowPageBudget bounds the time one site takes from the others to page
// through rows that only Go can judge. A site chooses its server, which can
// promise more rows forever.
var dbRowPageBudget = 30 * time.Second

func (c wpDBCreds) rowPageDeadline() (time.Time, func()) {
	state, started := c.queryState, time.Now()
	share := state.blogShare(dbRowPageBudget-state.rowTime, c.multisite)
	return started.Add(share), func() { state.rowTime += time.Since(started) }
}

// rowPager starts one paged search. The returned function reports whether
// time is left for another page, and marks the scan incomplete when not.
func (c wpDBCreds) rowPager() (more func() bool, stop func()) {
	deadline, stop := c.rowPageDeadline()
	return func() bool {
		if time.Now().Before(deadline) {
			return true
		}
		markCheckIncomplete(c.queryCtx, "db_content")
		return false
	}, stop
}

// eachWPOption hands every option that matches where to visit, in ID order,
// until visit returns false. It reports whether it read the last one.
func eachWPOption(creds wpDBCreds, prefix, where string, visit func(name, value string, firstPage bool) bool) bool {
	more, stop := creds.rowPager()
	defer stop()
	var last uint64
	cursor := ""
	for {
		rows := runMySQLQuery(creds, fmt.Sprintf("SELECT option_name, option_value, option_id FROM %soptions WHERE %s%s ORDER BY option_id LIMIT %d",
			prefix, where, cursor, wpMalwarePageSize))
		largest := last
		for _, row := range rows {
			parts := strings.SplitN(row, "\t", 3)
			if len(parts) < 2 {
				continue
			}
			if len(parts) == 3 {
				if id, err := strconv.ParseUint(parts[2], 10, 64); err == nil {
					largest = max(largest, id)
				}
			}
			if !visit(parts[0], parts[1], cursor == "") {
				markCheckIncomplete(creds.queryCtx, "db_content")
				return false
			}
		}
		if len(rows) < wpMalwarePageSize {
			return true
		}
		if largest <= last {
			markCheckIncomplete(creds.queryCtx, "db_content")
			return false
		}
		if !more() {
			return false
		}
		last = largest
		cursor = fmt.Sprintf(" AND option_id > %d", last)
	}
}

// filtered reports whether only Go can tell a candidate row from a harmless
// one, so that a page of candidates proves nothing about the rows after it.
func (p dbMalwarePattern) filtered() bool {
	return p.requiresExternalScript || p.confirm != nil
}

func wpPostMalwareSelect(index int, prefix, postTypeExcl string, afterID uint64) string {
	mp := dbMalwarePatterns[index]
	projection := "'_content_not_required', NULL"
	var cursor, order string
	if mp.filtered() {
		projection = "post_content, post_content_filtered"
		order = " ORDER BY ID"
		if afterID > 0 {
			cursor = fmt.Sprintf(" AND ID > %d", afterID)
		}
	}
	like := "'%" + mysqlEscapeForLike(mp.candidateToken()) + "%'"
	return fmt.Sprintf("SELECT %d AS pattern_index, ID, %s FROM %sposts WHERE post_status='publish' AND post_type NOT IN (%s)%s AND (%s OR %s)%s LIMIT %d",
		index, projection, prefix, postTypeExcl, cursor, mp.likePredicate("post_content", like),
		mp.likePredicate("post_content_filtered", like), order, wpMalwarePageSize)
}

func wpPostMalwareIDs(creds wpDBCreds, prefix, postTypeExcl string) [][]string {
	more, stop := creds.rowPager()
	defer stop()
	confirmedByPattern := make([][]string, len(dbMalwarePatterns))
	type page struct {
		rows   int
		lastID uint64
	}
	read := func(rows []string, afterID uint64) []page {
		pages := make([]page, len(dbMalwarePatterns))
		for _, row := range rows {
			parts := strings.SplitN(row, "\t", 4)
			if len(parts) < 3 {
				markCheckIncomplete(creds.queryCtx, "db_content")
				continue
			}
			i, err := strconv.Atoi(parts[0])
			if err != nil || i < 0 || i >= len(dbMalwarePatterns) {
				markCheckIncomplete(creds.queryCtx, "db_content")
				continue
			}
			mp := dbMalwarePatterns[i]
			postID := strings.TrimSpace(parts[1])
			if mp.filtered() {
				id, err := strconv.ParseUint(postID, 10, 64)
				if err != nil || id <= afterID {
					markCheckIncomplete(creds.queryCtx, "db_content")
					continue
				}
				pages[i].lastID = max(pages[i].lastID, id)
				pages[i].rows++
			}
			ids := confirmedByPattern[i]
			if postID == "" || len(ids) == maxWPPostExamples || slices.Contains(ids, postID) {
				continue
			}
			for _, field := range parts[2:] {
				if mp.confirmed(mysqlclient.BatchUnescape(field), true) {
					confirmedByPattern[i] = append(ids, postID)
					break
				}
			}
		}
		return pages
	}

	// Keep each pattern's independent LIMIT, but send the bounded selects as
	// one UNION. On a host with hundreds of installs this avoids one database
	// connection and round trip per signature without letting a noisy pattern
	// consume every candidate slot for the others.
	malwareSelects := make([]string, 0, len(dbMalwarePatterns))
	for i := range dbMalwarePatterns {
		malwareSelects = append(malwareSelects, "("+wpPostMalwareSelect(i, prefix, postTypeExcl, 0)+")")
	}
	pages := read(runMySQLQuery(creds, strings.Join(malwareSelects, " UNION ALL ")), 0)
	for i, page := range pages {
		// A page of harmless candidates cannot clear the remaining posts.
		for page.rows >= wpMalwarePageSize && len(confirmedByPattern[i]) < maxWPPostExamples && more() {
			page = read(runMySQLQuery(creds, wpPostMalwareSelect(i, prefix, postTypeExcl, page.lastID)), page.lastID)[i]
		}
	}
	return confirmedByPattern
}

type wpPostSource struct {
	metaKey      string
	attackerHost bool
}

func wpPostInjectionFindings(user string, creds wpDBCreds, prefix string, source wpPostSource, confirmedByPattern [][]string) []alert.Finding {
	var findings []alert.Finding
	for i, confirmedIDs := range confirmedByPattern {
		if len(confirmedIDs) == 0 {
			continue
		}
		mp := dbMalwarePatterns[i]
		lines := []string{
			fmt.Sprintf("Affected post IDs: %s", strings.Join(confirmedIDs, ", ")),
			fmt.Sprintf("Pattern: %s", mp.pattern),
		}
		message := fmt.Sprintf("WordPress posts contain %s (account: %s, %d posts)", mp.desc, user, len(confirmedIDs))
		if source.metaKey == elementorMetaKey {
			// A page can carry the same pattern in both places. Cleaning
			// one does not clear the finding for the other.
			lines = append(lines, "Source: "+source.metaKey)
			desc := strings.TrimSuffix(mp.desc, " in database content")
			if mp.requiresExternalScript {
				desc = "an external script from an unknown host"
				// Booking, review and form widgets often use unfamiliar hosts.
				if !source.attackerHost {
					mp.severity = alert.Warning
				}
			}
			message = fmt.Sprintf("Elementor page data contains %s (account: %s)", desc, user)
		}
		findings = append(findings, alert.Finding{
			Severity: mp.severity,
			Check:    "db_post_injection",
			Message:  message,
			Details:  dbContentFindingDetails(creds, prefix, lines...),
			DedupKey: dbContentDedupKey(user, creds, prefix, lines...),
		})
	}
	return findings
}

// checkWPPosts checks post content for injected scripts and malware.
//
// Two classes of false positive are suppressed compared to a naive LIKE-
// based scan:
//
//   - post_types used for plugin-managed storage (form submissions,
//     revisions, templates, minified bundles) are excluded via the
//     shared nonScannablePostTypes denylist. See dbscan_filters.go for
//     the rationale and the full list.
//
//   - Patterns that match too broadly at the SQL layer (the bare
//     <script substring, and bare-word spam keywords like "cialis")
//     are post-filtered in Go against word-boundary regexes and the
//     known-safe-domain list. Legitimate analytics embeds and
//     substring coincidences ("specialist" containing "cialis") no
//     longer produce findings.
//
// The denylist is defense-in-depth: custom post_types created by a
// theme or plugin remain in scope, so attackers cannot evade by
// inventing a new post_type value.
func checkWPPosts(user string, creds wpDBCreds, prefix string) []alert.Finding {
	if creds.queryState == nil {
		creds.queryState = new(dbQueryState)
	}
	confirmed := wpPostMalwareIDs(creds, prefix, nonScannablePostTypesSQLList())
	findings := wpPostInjectionFindings(user, creds, prefix, wpPostSource{}, confirmed)

	// Spam keyword scan. Three-layer filter:
	//
	//   1. SQL LIKE as a fast server-side pre-filter (reduces rows).
	//   2. Word-boundary regex in contentHasSpamContext (rejects
	//      substring false positives like "specialist" / "cialis").
	//   3. SEO-context requirement in contentHasSpamContext: a keyword
	//      hit only counts when accompanied by CSS cloaking, an
	//      injection fingerprint, or an external anchor whose URL
	//      path contains the keyword. Bare prose mentions (industry
	//      verticals, advisor bios, product catalogs listing a
	//      pharmaceutical supply chain) do not fire.
	//
	// The context requirement catches the real attack pattern — hidden
	// off-screen div with external commercial link — while leaving
	// legitimate content silent. See spam_context.go for the full
	// signal catalog.
	spamPosts, whole := countWPSpamPosts(user, creds, prefix)
	for _, sp := range dbSpamPatterns {
		n := spamPosts[sp.keyword]
		if n == 0 {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "db_spam_injection",
			// Reporting a partial count as exact understates the scale, and
			// scale is what decides whether an operator looks.
			Message: fmt.Sprintf("WordPress posts contain cloaked spam keyword '%s' (%s posts, account: %s)",
				sp.keyword, spamCountLabel(n, !whole), user),
			Details: dbContentFindingDetails(creds, prefix),
			// The pattern is the identity; the count is not. Spam grows between
			// scans, and that is the same finding, not a new one.
			DedupKey: dbContentDedupKey(user, creds, prefix, "keyword="+sp.keyword),
		})
	}

	return append(findings, checkWPElementor(user, creds, prefix)...)
}

// dbContentDedupKey pins a database-content finding's identity to the database
// it was found in, the account using it, and what was found there. Callers
// include stable distinctions from Message as well as Details, excluding
// observation-only changes such as site age and document-root served state.
//
// The document-root note is deliberately excluded. It reports what the panel's
// domain map said during this scan, not anything the scan found in the
// database, and that map read fails transiently -- when it does the note
// disappears, the default Message+Details identity changes with it, and the
// store keeps a second copy of a finding that never changed.
func dbContentDedupKey(user string, creds wpDBCreds, prefix string, lines ...string) string {
	identity := make([]byte, 0, 128)
	appendField := func(value string) {
		identity = binary.BigEndian.AppendUint64(identity, uint64(len(value)))
		identity = append(identity, value...)
	}
	appendField(user)
	appendField(creds.dbHost)
	appendField(creds.dbName)
	appendField(prefix)
	for _, line := range lines {
		appendField(line)
	}
	digest := sha256.Sum256(identity)
	return fmt.Sprintf("db-content:%x", digest[:12])
}

// dbContentFindingDetails renders a database-content finding's details. The
// document-root note it adds is scan-time context, not part of what was found,
// so every caller supplies a DedupKey that excludes this note.
func dbContentFindingDetails(creds wpDBCreds, prefix string, lines ...string) string {
	out := []string{
		fmt.Sprintf("Database: %s", creds.dbName),
		fmt.Sprintf("Table prefix: %s", prefix),
	}
	if note := docrootServedNote(creds.docrootServed); note != "" {
		out = append(out, note)
	}
	out = append(out, lines...)
	return strings.Join(out, "\n")
}

// wpInstallAdminGrace is how far after the first user registration an
// admin account still counts as created by the site install itself.
// Softaculous and similar installers register the initial admin (and any
// setup-wizard co-admins) within moments of creating the users table, so
// those accounts are the install, not a takeover. Anything later is a
// change to an existing site and stays alert-worthy.
const wpInstallAdminGrace = 15 * time.Minute

const wpRegisteredLayout = "2006-01-02 15:04:05"

func parseWPRegistered(value string) (time.Time, error) {
	return time.Parse(wpRegisteredLayout, strings.TrimSpace(value))
}

// wpInstallEraAdmin reports whether an admin registration timestamp falls
// within the install grace of the site's first user registration. Fails
// open: unparseable timestamps never suppress.
func wpInstallEraAdmin(registered, firstRegistered string) bool {
	reg, err := parseWPRegistered(registered)
	if err != nil {
		return false
	}
	first, err := parseWPRegistered(firstRegistered)
	if err != nil {
		return false
	}
	diff := reg.Sub(first)
	return diff >= 0 && diff <= wpInstallAdminGrace
}

// checkWPUsers checks for rogue admin accounts: created recently, or absent
// when this site was first scanned.
func checkWPUsers(user string, creds wpDBCreds, prefix string) []alert.Finding {
	var findings []alert.Finding

	// Find admin users created in the last 7 days. Missing registration
	// timestamps stay in scope so the suppression fails open.
	// MIN(user_registered) rides along as the install marker, but any NULL
	// invalidates that marker. EXISTS keeps duplicate capability metadata
	// from consuming the bounded result.
	query := fmt.Sprintf(
		"SELECT u.ID, u.user_login, u.user_email, u.user_registered, "+
			"(SELECT CASE WHEN COUNT(*) <> COUNT(user_registered) "+
			"THEN NULL ELSE MIN(user_registered) END FROM %susers) FROM %susers u "+
			"WHERE EXISTS (SELECT 1 FROM %susermeta m "+
			"WHERE m.user_id = u.ID AND m.meta_key = '%scapabilities' "+
			"AND m.meta_value LIKE '%%administrator%%') "+
			"AND (u.user_registered >= DATE_SUB(NOW(), INTERVAL 7 DAY) "+
			"OR u.user_registered IS NULL "+
			"OR CAST(u.user_registered AS CHAR) = '0000-00-00 00:00:00') "+
			"ORDER BY (u.user_registered IS NULL OR "+
			"CAST(u.user_registered AS CHAR) = '0000-00-00 00:00:00') DESC, "+
			"u.user_registered DESC "+
			"LIMIT 10",
		prefix, prefix, prefix, prefix)
	lines := runMySQLQuery(creds, query)

	// Administrators already reported here at least as severe as a new one.
	var reported []string
	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 5)
		if len(parts) < 3 {
			continue
		}
		if wpInstallEraAdmin(safeGet(parts, 3), safeGet(parts, 4)) {
			continue
		}
		registered := safeGet(parts, 3)
		message := fmt.Sprintf("New WordPress admin account created in last 7 days: %s (account: %s)", parts[1], user)
		if _, err := parseWPRegistered(registered); err != nil {
			message = fmt.Sprintf("WordPress admin account has a missing or invalid registration timestamp: %s (account: %s)", parts[1], user)
		}

		severity := alert.Critical
		details := fmt.Sprintf("Database: %s\nTable prefix: %s\nUser ID: %s\nLogin: %s\nEmail: %s\nRegistered: %s",
			creds.dbName, prefix, parts[0], parts[1], parts[2], registered)

		// A stable session pattern can support the legitimate developer or agency
		// case, but session metadata is not authoritative. Downgrade -- never
		// suppress -- so a forged session record cannot hide the account.
		loginIPs := wpAdminLoginIPs(creds, prefix, parts[0])
		distinct := uniqueStrings(loginIPs)
		switch {
		case len(loginIPs) == 0:
			details += "\nSession-token IP evidence: none recorded."
		case len(loginIPs) >= wpEstablishedLoginSessions && len(distinct) == 1:
			severity = alert.Warning
			details += fmt.Sprintf("\nSession-token IP evidence: %d stored sessions from a single IP (%s) -- consistent with a stable operator login pattern, but not proof the account is legitimate. Verify with the account owner before acting.",
				len(loginIPs), distinct[0])
		default:
			details += fmt.Sprintf("\nSession-token IP evidence: %d stored sessions from %d IP(s): %s",
				len(loginIPs), len(distinct), strings.Join(firstN(distinct, 5), ", "))
		}

		findings = append(findings, alert.Finding{
			Severity: severity,
			Check:    "db_rogue_admin",
			Message:  message,
			Details:  details,
		})
		if severity >= alert.High {
			reported = append(reported, parts[0])
		}
	}

	// Check for admin users with suspicious email patterns
	query = fmt.Sprintf(
		"SELECT u.user_login, u.user_email FROM %susers u "+
			"INNER JOIN %susermeta m ON u.ID = m.user_id "+
			"WHERE m.meta_key = '%scapabilities' AND m.meta_value LIKE '%%administrator%%' "+
			"LIMIT 50",
		prefix, prefix, prefix)
	lines = runMySQLQuery(creds, query)

	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		email := strings.ToLower(parts[1])
		if disposableEmail(email) {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "db_suspicious_admin_email",
				Message:  fmt.Sprintf("WordPress admin '%s' has disposable email (account: %s)", parts[0], user),
				Details:  fmt.Sprintf("Database: %s\nTable prefix: %s\nEmail: %s", creds.dbName, prefix, email),
			})
		}
	}

	// A timeout listing every administrator must not cost the earlier
	// checks their results.
	return append(findings, checkWPNewAdmins(user, creds, prefix, reported)...)
}

// wpAdminStoreKey carries the store with the known administrators in the query
// context of a scan. Without one only the registration dates are checked.
type wpAdminStoreKey struct{}

// checkWPNewAdmins compares the administrators with those known for this site,
// as on the other CMSs. The registration date is no evidence: whoever inserts
// an account in the database also writes its date.
func checkWPNewAdmins(user string, creds wpDBCreds, prefix string, reported []string) []alert.Finding {
	if creds.queryCtx == nil {
		return nil
	}
	known, _ := creds.queryCtx.Value(wpAdminStoreKey{}).(*state.Store)
	if known == nil {
		return nil
	}
	creds.tablePrefix = prefix
	if creds.queryState == nil {
		creds.queryState = new(dbQueryState)
	}
	// Only this list decides whether it can be the reference. A site whose
	// other tables never answer would otherwise never get one. A halted
	// connection answers with no rows at all.
	earlier := creds.queryState.failed
	creds.queryState.failed = creds.queryState.halted
	rows, complete := runCMSQuery(creds.withQueryStage("admin_list"), fmt.Sprintf(
		"SELECT u.ID, u.user_login, u.user_email, u.user_registered FROM %susers u "+
			"WHERE u.ID IN (SELECT m.user_id FROM %susermeta m "+
			"WHERE m.meta_key = '%scapabilities' AND m.meta_value LIKE '%%administrator%%')",
		prefix, prefix, prefix))
	creds.queryState.failed = creds.queryState.failed || earlier
	rows = slices.DeleteFunc(rows, func(row string) bool {
		if strings.Count(row, "\t") == 3 {
			return false
		}
		complete = false
		creds.queryState.failed = true
		markCheckIncomplete(creds.queryCtx, creds.queryCheck())
		return true
	})

	inv := loadCMSAdminInventory(known, user, creds, "wordpress")
	reportedKeys := make(map[string]bool, len(reported))
	for _, id := range reported {
		reportedKeys[inv.findingKey("id="+id)] = true
	}
	added := inv.findings("db_rogue_admin", rows, complete, func(fields []string) (string, string) {
		return fmt.Sprintf("WordPress administrator account on %s: %s", user, fields[0]),
			fmt.Sprintf("Account: %s\nUser ID: %s\nLogin: %s\nEmail: %s\nRegistered: %s\nReview: confirm this is a legitimate site administrator.",
				user, fields[0], safeGet(fields, 1), safeGet(fields, 2), safeGet(fields, 3))
	}, nil)
	return slices.DeleteFunc(added, func(f alert.Finding) bool { return reportedKeys[f.DedupKey] })
}

// disposableEmail reports an address at a disposable or temporary mail domain.
func disposableEmail(email string) bool {
	email = strings.ToLower(email)
	for _, domain := range []string{
		"tempmail", "guerrillamail", "mailinator", "throwaway",
		"yopmail", "sharklasers", "trashmail", "maildrop",
	} {
		if strings.Contains(email, domain) {
			return true
		}
	}
	return false
}

func safeGet(parts []string, idx int) string {
	if idx < len(parts) {
		return parts[idx]
	}
	return ""
}

func truncateDB(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// wpEstablishedLoginSessions is the number of stored login sessions from a
// single stable IP that is strong enough to downgrade the finding for review.
const wpEstablishedLoginSessions = 5

// parseSessionTokenIPs extracts structurally valid login source IPs from a
// WordPress session_tokens usermeta blob in session order.
func parseSessionTokenIPs(serialized string) []string {
	var ips []string
	for i := 0; i < len(serialized); {
		key, next, ok := parsePHPSerializedStringAt(serialized, i)
		if !ok {
			if serialized[i] == 's' && i+1 < len(serialized) && serialized[i+1] == ':' {
				return nil
			}
			i++
			continue
		}
		if key != "ip" {
			i = next
			continue
		}

		value, afterValue, ok := parsePHPSerializedStringAt(serialized, next)
		if !ok {
			return nil
		}
		addr, err := netip.ParseAddr(value)
		if err == nil {
			ips = append(ips, addr.Unmap().String())
		}
		i = afterValue
	}
	return ips
}

// parsePHPSerializedStringAt reads one PHP s:<length>:"<value>"; token. Using
// the declared byte length prevents a forged token-looking fragment inside a
// session's attacker-controlled user-agent string from being treated as a key.
func parsePHPSerializedStringAt(serialized string, start int) (string, int, bool) {
	if start < 0 || start+2 > len(serialized) ||
		serialized[start] != 's' || serialized[start+1] != ':' {
		return "", start, false
	}

	lengthStart := start + 2
	lengthEnd := lengthStart
	for lengthEnd < len(serialized) &&
		serialized[lengthEnd] >= '0' && serialized[lengthEnd] <= '9' {
		lengthEnd++
	}
	if lengthEnd == lengthStart || lengthEnd+2 > len(serialized) ||
		serialized[lengthEnd] != ':' || serialized[lengthEnd+1] != '"' {
		return "", start, false
	}

	valueLen, err := strconv.Atoi(serialized[lengthStart:lengthEnd])
	if err != nil {
		return "", start, false
	}
	valueStart := lengthEnd + 2
	if valueLen > len(serialized)-valueStart {
		return "", start, false
	}
	valueEnd := valueStart + valueLen
	if valueEnd+2 > len(serialized) ||
		serialized[valueEnd] != '"' || serialized[valueEnd+1] != ';' {
		return "", start, false
	}
	return serialized[valueStart:valueEnd], valueEnd + 2, true
}

// wpAdminLoginIPs returns source IPs encoded in an admin's stored login
// sessions. The caller treats this forgeable metadata only as downgrade
// evidence and never uses it to suppress the finding.
func wpAdminLoginIPs(creds wpDBCreds, prefix, userID string) []string {
	if !wpNumericID(userID) {
		return nil
	}
	q := fmt.Sprintf(
		"SELECT meta_value FROM %susermeta WHERE user_id = %s AND meta_key = 'session_tokens' LIMIT 1",
		prefix, userID)
	serialized := mysqlclient.BatchUnescape(strings.Join(runMySQLQuery(creds, q), ""))
	return parseSessionTokenIPs(serialized)
}

// wpNumericID guards the user id (a prior query row value) before it is
// interpolated into the session lookup.
func wpNumericID(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// firstN caps a slice for display in finding details.
func firstN(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

// docrootServedNote states whether this install is reachable today. Both
// answers change how a finding should be queued: a dormant install is not
// serving anyone right now, and a served one is. Silence when the panel's map
// could not be read -- claiming either would be a guess.
func docrootServedNote(state servedState) string {
	switch state {
	case servedByPanel:
		return "Document root: served by the panel, so this is live now."
	case notServed:
		return "Document root: not currently served. The database is still live " +
			"and the content publishes again the moment a domain is pointed here."
	default:
		return ""
	}
}
