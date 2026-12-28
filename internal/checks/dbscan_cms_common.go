package checks

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

// cmsScanRowLimit bounds every non-WordPress CMS content, settings and
// admin query, and the WordPress administrator list. The WordPress scanner
// caps each of its other selects; these adapters used to pull whole tables
// through the mysql client.
const cmsScanRowLimit = 200

// One extra row distinguishes a complete result at the cap from a truncated
// query. Failed or partial queries must not establish an administrator baseline.
func runCMSQuery(creds wpDBCreds, query string) ([]string, bool) {
	if creds.queryState == nil {
		creds.queryState = new(dbQueryState)
	}
	markIncomplete := func(halt bool) {
		creds.queryState.failed = true
		creds.queryState.halted = creds.queryState.halted || halt
		markCheckIncomplete(creds.queryCtx, creds.queryCheck())
	}
	if creds.queryCtx != nil && creds.queryCtx.Err() != nil {
		markIncomplete(true)
		return nil, false
	}
	rows := runMySQLQuery(creds, fmt.Sprintf("%s LIMIT %d", query, cmsScanRowLimit+1))
	if creds.queryCtx != nil && creds.queryCtx.Err() != nil {
		markIncomplete(true)
		return nil, false
	}
	if len(rows) > cmsScanRowLimit {
		rows = rows[:cmsScanRowLimit]
		// Overflow leaves the connection usable. Do not let one large
		// result hide threats in the installation's other tables.
		markIncomplete(false)
	}
	return rows, !creds.queryState.failed
}

type cmsScanKey struct{}

// Keep the panel's view of site ownership through ranking and the database
// scan, even for an individual check running outside the shared scan cycle.
func withCMSInventory(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	// Direct matches belong to this check, including both Magento passes.
	// Other adapters share the directory inventory but may see different links.
	ctx = context.WithValue(ctx, siteAliasScopesKey{}, new(siteAliasScopes))
	return context.WithValue(ctx, cmsScanKey{}, lookupCMSInventory(ctx, AccountFromContext(ctx)))
}

// Direct probes run independently of the nested directory budget. A large
// site cannot push a known home layout out of discovery.
func cmsDiscover(ctx context.Context, owner string, patterns ...string) []string {
	scope := AccountFromContext(ctx)
	if ctx.Err() != nil || (scope != "" && (!validAccountName.MatchString(scope) || accountHomeDir(scope) == "")) {
		markCheckIncomplete(ctx, owner)
		return nil
	}
	var out []string
	var markers []string
	var direct wpDiscovery
	for _, p := range patterns {
		marker := ""
		if parts := strings.SplitN(p, "/", 3); len(parts) == 3 {
			marker = parts[2]
			markers = append(markers, marker)
		}
		if scope != "" {
			p = scope + strings.TrimPrefix(p, "*")
		}
		expanded, err := accountScanPatterns(p)
		if err != nil {
			markCheckIncomplete(ctx, owner)
		}
		for _, path := range expanded {
			if ctx.Err() != nil {
				markCheckIncomplete(ctx, owner)
				return nil
			}
			// One root's matches cannot cover another root's discovery error.
			matches, err := scanGlob(path)
			if err != nil {
				markCheckIncomplete(ctx, owner)
			}
			for _, match := range matches {
				if ctx.Err() != nil {
					markCheckIncomplete(ctx, owner)
					return nil
				}
				if marker != "" {
					match = cmsDirectMarker(&direct, match, marker)
					if match == "" {
						continue
					}
				}
				out = append(out, match)
			}
		}
	}
	var limited bool
	if len(markers) > 0 {
		rememberDirectSiteAliases(ctx, direct.aliases)
		index, _ := ctx.Value(cmsScanKey{}).(*cmsInventory)
		if index == nil {
			index = lookupCMSInventory(ctx, scope)
		}
		limited = len(index.base.skipped) != 0
		markers = uniqueStrings(markers)
		for _, marker := range markers {
			coverage, files := index.discovery(ctx, marker)
			coverage.aliases = mergeSiteAliases(coverage.aliases, direct.aliases)
			coverage.unread = append(coverage.unread, direct.unread...)
			coverage.apply(ctx, owner)
			out = append(out, files...)
		}
	}
	// Many direct names can lead to one site. Visit its aliases just once.
	out = uniqueStrings(out)
	if limited {
		for _, path := range out {
			for _, marker := range markers {
				if root, matched := strings.CutSuffix(path, "/"+marker); matched {
					markDiscoveredSite(ctx, owner, root)
					break
				}
			}
		}
	}
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, owner)
		return nil
	}
	return out
}

// A home alias (often www) can duplicate the panel's canonical root.
func cmsDirectMarker(d *wpDiscovery, path, marker string) string {
	root := strings.TrimSuffix(path, "/"+marker)
	info, err := osFS.Lstat(root)
	if err != nil {
		d.addUnread(root)
		return ""
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := d.resolve(filepath.Join(root, filepath.Base(marker)))
		if resolveErr != nil || filepath.Dir(resolved) == wpInstallAccountRoot(path) || InJailMount(resolved) {
			d.addUnread(root)
			return ""
		}
		root = filepath.Dir(resolved)
	}
	// A glob can cross links in the account or the CMS's fixed suffix.
	info, err = cmsMarkerInfo(root, marker)
	if err != nil || !info.Mode().IsRegular() {
		d.addUnread(root)
		return ""
	}
	return filepath.Join(root, marker)
}

// unknownAccount labels a site whose account is not known.
const unknownAccount = "unknown"

// A folder named home inside a site is not an account boundary. Re-checks
// get the account from the finding, so use the same owner as attribution.
func cmsAccount(ctx context.Context, path string) (string, bool) {
	if account, ok := installOwner(path); ok {
		return account, true
	}
	// The panel may already serve a numbered volume that the account
	// registry does not yet list. Only trust roots the panel verified.
	if index, ok := ctx.Value(cmsScanKey{}).(*cmsInventory); ok {
		for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			if home := index.mapped[dir]; home != "" {
				return filepath.Base(home), true
			}
		}
	}
	return unknownAccount, false
}

// cmsDropSuspended removes installs owned by a suspended account before their
// configuration is read or counted against the scan file limit. The account's
// database user is locked, so scanning it only leaves the check incomplete.
func cmsDropSuspended(ctx context.Context, paths []string) []string {
	kept := paths[:0:0]
	for _, path := range paths {
		if owner, owned := cmsAccount(ctx, path); owned && accountSuspended(owner) {
			continue
		}
		kept = append(kept, path)
	}
	return kept
}

func rankCMSConfigs(ctx context.Context, owner string, paths []string, maxFiles int) []string {
	ranked := rankPathsByMtimeDesc(ctx, paths, maxFiles)
	if len(ranked) < len(paths) || ctx.Err() != nil {
		markCheckIncomplete(ctx, owner)
	}
	return ranked
}

// scanCMSInstalls runs scan on every install of one CMS that patterns
// discover, skipping suspended accounts. Installs are ranked by mtime desc so
// recently touched ones are processed first when the check timeout cuts
// iteration short.
func scanCMSInstalls(ctx context.Context, cfg *config.Config, store *state.Store, check string,
	scan func(context.Context, string, *state.Store) []alert.Finding, patterns ...string) []alert.Finding {
	ctx = withCMSInventory(ctx)
	var findings []alert.Finding

	configs := cmsDropSuspended(ctx, cmsDiscover(ctx, check, patterns...))
	if len(configs) == 0 {
		return nil
	}

	for _, path := range rankCMSConfigs(ctx, check, configs, accountScanMaxFiles(ctx, cfg)) {
		if ctx.Err() != nil {
			return findings
		}
		root := cmsSiteRoot(path, patterns[0])
		findings = append(findings, scanSite(ctx, root, func(ctx context.Context) []alert.Finding {
			return scan(ctx, path, store)
		})...)
	}
	return shareScopes(findings)
}

// cmsSiteRoot is the document root of a configuration file found by pattern,
// whose first two parts are the account and the document root.
func cmsSiteRoot(path, pattern string) string {
	return strings.TrimSuffix(path, "/"+strings.SplitN(pattern, "/", 3)[2])
}

// cmsAdminFindings reports CMS administrator rows. With a store, the first
// complete pass records every admin id for the install and stays quiet;
// from then on only an id not seen before is reported, once, as a High
// finding. Without a store (ad-hoc runs, tests) it keeps the historical
// per-row visibility Warning. describe renders the message tail and the
// details for one row's tab-separated fields; fields[0] is the id.
func cmsAdminFindings(store *state.Store, cms, check, account string, creds wpDBCreds, rows []string, complete bool, describe func(fields []string) (message, details string)) []alert.Finding {
	return loadCMSAdminInventory(store, account, creds, cms).findings(check, rows, complete, describe, nil)
}

// cmsAdminEscalation may raise a newly seen administrator's finding above
// High. event names why, in the message and details, and gives the finding
// its own identity so it is not filtered as a repeat of an earlier one.
type cmsAdminEscalation func(fields []string) (sev alert.Severity, event string, ok bool)

const cmsAdminSeenPrefix = "_cmsadmin:v2:"

// Secondary blogs share one inventory across all hosts. The separate
// record of IDs covered by other roles still belongs to the host.
func cmsAdminKey(account string, creds wpDBCreds, cms string, lines ...string) string {
	if cms == wpBlogsCMS {
		creds.dbHost = ""
	}
	return dbContentDedupKey(account, creds, creds.tablePrefix, append([]string{"cms-admin=" + cms}, lines...)...)
}

// cmsAdminSeenKey is the store key recording that an administrator id has
// been seen in this installation.
func cmsAdminSeenKey(account string, creds wpDBCreds, cms, id string) string {
	return cmsAdminSeenPrefix + cmsAdminKey(account, creds, cms, "id="+id)
}

func adminGeneration(marker string) string {
	if marker == "" || marker == "1" {
		return "seen"
	}
	return marker
}

// Keep the marker and the IDs on the same generation throughout a comparison.
// The blog check also uses this generation for users with another role.
type cmsAdminInventory struct {
	store               *state.Store
	account, cms        string
	creds               wpDBCreds
	server, historyHost string
	// historyAccount labels the account in the keys of the recorded list.
	historyAccount     string
	marker, generation string
}

func (inv cmsAdminInventory) findingKey(lines ...string) string {
	creds := inv.creds
	creds.dbHost = inv.server
	return cmsAdminKey(inv.account, creds, inv.cms, lines...)
}

func (inv cmsAdminInventory) historyKey(lines ...string) string {
	creds := inv.creds
	creds.dbHost = inv.historyHost
	return cmsAdminKey(inv.historyAccount, creds, inv.cms, lines...)
}

func (inv cmsAdminInventory) adminInventoryKey() string {
	return "_cmsadmin_baseline:v2:" + inv.historyKey()
}

// Relabeled sites may share a pre-upgrade list. Treat it as read-only.
// The delivery check compares against the value in this account's own key.
type cmsAdminReference struct {
	identity, previous, value string
	found                     bool
}

func (inv cmsAdminInventory) reference(prefix, field string) cmsAdminReference {
	old := inv.historyKey(field)
	identity := old
	if inv.historyAccount != inv.account {
		identity = inv.findingKey(field)
	}
	value, found := inv.store.GetRaw(prefix + identity)
	ref := cmsAdminReference{identity: identity, previous: value, value: value, found: found}
	if !found && identity != old {
		ref.value, ref.found = inv.store.GetRaw(prefix + old)
	}
	return ref
}

func loadCMSAdminInventory(store *state.Store, account string, creds wpDBCreds, cms string) cmsAdminInventory {
	hosts := mysqlclient.DatabaseHostNames(creds.dbHost)
	inv := cmsAdminInventory{store: store, account: account, cms: cms, creds: creds, server: hosts[0], historyHost: hosts[0], historyAccount: account}
	if store != nil {
		if !inv.readHistory() && !store.Baselining() && cms != wpBlogsCMS {
			inv.findEarlierInventory(hosts)
		}
		inv.generation = adminGeneration(inv.marker)
		if inv.marker == "" && (store.Baselining() || cms == wpBlogsCMS) {
			inv.generation = rand.Text()
		}
	}
	return inv
}

func (inv *cmsAdminInventory) readHistory() bool {
	inv.historyHost, inv.historyAccount = inv.server, inv.account
	key := inv.adminInventoryKey()
	if inv.cms == wpBlogsCMS {
		inv.marker, _ = inv.store.GetRaw(key)
		return inv.marker != ""
	}
	choice, ok := inv.store.GetRaw(key + ":host")
	if !ok {
		return false
	}
	// A baseline can commit a new generation while a live scan
	// selects an older list. The link applies only to the generation
	// under which the choice was made.
	current, _ := inv.store.GetRaw(key)
	prior, linked, alias := strings.Cut(choice, "\t")
	if !alias || prior != current {
		inv.marker = current
		return current != ""
	}
	linked, earlier, relabeled := strings.Cut(linked, "\t")
	host, err := strconv.Unquote(linked)
	if err != nil {
		return false
	}
	if relabeled {
		inv.historyAccount = earlier
	}
	inv.historyHost = host
	inv.marker, _ = inv.store.GetRaw(inv.adminInventoryKey())
	return inv.marker != ""
}

// The old keys hash the whole identity, including the host and ID. Keep
// using the configured spelling if it has a list, even when another
// spelling has its own older list. Pin either choice so a later spelling
// change cannot silently switch the history again. Lists of sites outside
// /home were stored without an account.
func (inv *cmsAdminInventory) findEarlierInventory(hosts []string) {
	accounts := []string{inv.account}
	// WordPress already used the account home. Only the other adapters
	// used the old path label, and only outside /home was it missing.
	if inv.account != unknownAccount && inv.creds.queryCheck() != "db_content" {
		var root string
		if ctx := inv.creds.queryCtx; ctx != nil {
			root, _ = ctx.Value(scannedSiteKey{}).(string)
		}
		if root == "" {
			root = accountHomeDir(inv.account)
		}
		if root != "" && extractUser(root) == unknownAccount {
			accounts = append(accounts, unknownAccount)
		}
	}
	scanReferenceMu.Lock()
	defer scanReferenceMu.Unlock()
	inv.historyHost, inv.historyAccount = inv.server, inv.account
	key := inv.adminInventoryKey()
	choice, _ := inv.store.GetRaw(key)
	if inv.readHistory() {
		return
	}
	for _, account := range accounts {
		for _, host := range append([]string{inv.creds.dbHost}, hosts...) {
			inv.historyHost, inv.historyAccount = host, account
			if inv.marker, _ = inv.store.GetRaw(inv.adminInventoryKey()); inv.marker == "" {
				continue
			}
			if host != inv.server || account != inv.account {
				// A PHP string can contain bytes JSON would replace.
				choice += "\t" + strconv.Quote(host)
			}
			if account != inv.account {
				choice += "\t" + account
			}
			inv.store.SetRaw(key+":host", choice)
			return
		}
	}
	inv.historyHost, inv.historyAccount = inv.server, inv.account
}

// Two first scans may have read different lists or used different host
// spellings. Publish one inventory and compare the other against it.
func (inv *cmsAdminInventory) startInventory(rows []string) bool {
	scanReferenceMu.Lock()
	defer scanReferenceMu.Unlock()
	if inv.readHistory() {
		inv.generation = adminGeneration(inv.marker)
		return false
	}
	for _, row := range rows {
		id, _, _ := strings.Cut(row, "\t")
		key := cmsAdminSeenPrefix + inv.historyKey("id="+id)
		if inv.cms == wpBlogsCMS && strings.HasSuffix(row, "\t1") {
			key = cmsAdminSeenKey(inv.account, inv.creds, wpBlogsCoveredCMS, id)
		}
		inv.store.SetRaw(key, inv.generation)
	}
	marker := inv.generation
	if marker == "seen" {
		marker = "1"
	}
	key := inv.adminInventoryKey()
	inv.store.SetRaw(key, marker)
	if inv.cms != wpBlogsCMS {
		inv.store.SetRaw(key+":host", marker)
	}
	return true
}

// Read the marker after the ID. If the inventory changed while the query
// ran, the value may already belong to the replacement. recordScanReference
// checks for a subsequent change of the ID itself at delivery.
func (inv cmsAdminInventory) recordCMSAdmin(key, previous string) {
	if marker, _ := inv.store.GetRaw(inv.adminInventoryKey()); marker == inv.marker {
		recordScanReference(inv.creds.queryCtx, inv.store, key, previous, inv.generation, true)
	}
}

func (inv cmsAdminInventory) findings(check string, rows []string, complete bool,
	describe func(fields []string) (message, details string), escalate cmsAdminEscalation) []alert.Finding {
	account, creds, cms := inv.account, inv.creds, inv.cms
	for _, row := range rows {
		id, _, _ := strings.Cut(row, "\t")
		if !isAllDigits(id) {
			complete = false
			markCheckIncomplete(creds.queryCtx, creds.queryCheck())
		}
	}
	if inv.store != nil && inv.marker == "" && (!complete || inv.startInventory(rows)) {
		return nil
	}
	var findings []alert.Finding
	seenIDs := make(map[string]bool, len(rows))
	for _, row := range rows {
		fields := strings.Split(row, "\t")
		if !isAllDigits(fields[0]) || seenIDs[fields[0]] {
			continue
		}
		seenIDs[fields[0]] = true
		if inv.store != nil {
			ref := inv.reference(cmsAdminSeenPrefix, "id="+fields[0])
			if ref.found && ref.value == inv.generation {
				continue
			}
			if complete {
				inv.recordCMSAdmin(cmsAdminSeenPrefix+ref.identity, ref.previous)
			}
		}
		message, details := describe(fields)
		details = dbContentFindingDetails(creds, creds.tablePrefix,
			"Database host: "+creds.dbHost, details)
		dedupKey := inv.findingKey("id=" + fields[0])
		if inv.store == nil {
			findings = append(findings, alert.Finding{
				Severity: alert.Warning,
				Check:    check,
				Message:  message,
				Details:  details,
				DedupKey: dedupKey,
			})
			continue
		}
		finding := alert.Finding{
			Severity: alert.High,
			Check:    check,
			Message:  "New " + message,
			Details:  details + "\nThis administrator was not present when the install was baselined.",
			DedupKey: dedupKey,
		}
		if escalate != nil {
			if sev, event, ok := escalate(fields); ok {
				finding.Severity = sev
				finding.Message += " (" + event + ")"
				finding.Details += "\nEvent: " + event
				finding.DedupKey = inv.findingKey("id="+fields[0], "event="+event)
			}
		}
		// The network, its blogs and the main site keep separate baselines
		// but report a shared administrator only once, even through
		// different logins.
		reportKey := cmsAdminSeenPrefix + dedupKey
		if cms == wpBlogsCMS && duplicateAdminReport(creds.queryCtx, reportKey, finding.Severity) {
			continue
		}
		if cms == "wordpress-network" || cms == wpBlogsCMS {
			main := creds
			main.dbHost = inv.server
			reportKey = cmsAdminSeenKey(account, main, "wordpress", fields[0])
		}
		if !duplicateAdminReport(creds.queryCtx, reportKey, finding.Severity) {
			findings = append(findings, finding)
		}
	}
	return findings
}

// Aliases can read the same account before a scan delivers its findings.
// Always record each complete list, but only report a higher severity again.
func duplicateAdminReport(ctx context.Context, key string, severity alert.Severity) bool {
	if ctx == nil {
		return false
	}
	claims, _ := ctx.Value(checkClaimsKey{}).(*checkClaims)
	if claims == nil {
		return false
	}
	if previous, ok := claims.newAdmins[key]; ok && previous >= severity {
		return true
	}
	if claims.newAdmins == nil {
		claims.newAdmins = make(map[string]alert.Severity)
	}
	claims.newAdmins[key] = severity
	return false
}
