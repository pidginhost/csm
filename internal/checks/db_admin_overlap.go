package checks

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// adminEmailRetention bounds how far back an admin observation stays
// relevant for overlap detection. A contractor email seen six months
// ago on one account and never since is not actionable signal -- the
// access likely lapsed. The window is a deliberate balance against the
// alternative of evicting on every scan, which would lose overlaps when
// scans run asynchronously across customer accounts.
const adminEmailRetention = 90 * 24 * time.Hour

// adminEmailDefaultMinAccounts is the default threshold for emitting
// the cross-account overlap finding. Matches the most common
// compromise pattern on shared hosting: a contractor administering two
// or more customer cPanels.
const adminEmailDefaultMinAccounts = 2

// CheckAdminEmailOverlap records every WordPress administrator email
// encountered during an account scan into a server-wide bbolt bucket,
// then emits a Warning finding for each email whose owner list now
// spans the configured minimum number of distinct accounts. The
// detection surface is shared-hosting credential leakage: a single
// compromised contractor account is one credential disclosure away
// from administrator access on every site they touch.
//
// The check is silent when the bbolt store is unavailable (early
// daemon startup, test harness without state injection) -- it can't
// observe overlap without persistence between scans, and falling
// silent is better than a misleading partial result.
func CheckAdminEmailOverlap(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	db := store.Global()
	if db == nil {
		markCheckIncomplete(ctx, "admin_overlap")
		return nil
	}
	now := time.Now()

	wpConfigs := adminOverlapWPConfigs(ctx)
	for _, wpConfig := range wpConfigs {
		if ctx.Err() != nil {
			return nil
		}
		account := wpConfigUser(filepath.Dir(wpConfig))
		creds, complete := parseWPConfigChecked(wpConfig)
		if !complete {
			markSiteUnread(ctx, "admin_overlap", filepath.Dir(wpConfig))
			continue
		}
		if creds.dbName == "" {
			markSiteUnread(ctx, "admin_overlap", filepath.Dir(wpConfig))
			continue
		}
		prefix, ok := resolveTablePrefix(creds)
		if !ok {
			markSiteUnread(ctx, "admin_overlap", filepath.Dir(wpConfig))
			continue
		}
		creds.tablePrefix = prefix
		emails, err := adminEmailsForSite(ctx, creds, prefix)
		if err != nil {
			// Use what was read: the list of super admins can fail alone.
			markSiteUnread(ctx, "admin_overlap", filepath.Dir(wpConfig))
		}
		if len(emails) > maxAdminEmailsPerSite {
			markSiteUnread(ctx, "admin_overlap", filepath.Dir(wpConfig))
			emails = emails[:maxAdminEmailsPerSite]
		}
		for _, email := range emails {
			if ctx.Err() != nil {
				return nil
			}
			email = strings.TrimSpace(email)
			if email == "" {
				continue
			}
			if err := db.RecordAdminEmail(email, account, creds.dbName, now); err != nil {
				markCheckIncomplete(ctx, "admin_overlap")
			}
		}
	}

	min := adminEmailDefaultMinAccounts
	if cfg != nil && cfg.Detection.AdminOverlapMinAccounts > 0 {
		min = cfg.Detection.AdminOverlapMinAccounts
	}
	overlaps, err := db.OverlappingAdminEmails(min, adminEmailRetention)
	if err != nil {
		markCheckIncomplete(ctx, "admin_overlap")
		return nil
	}
	if len(overlaps) == 0 {
		return nil
	}
	overlaps = filterTrustedAdminOverlaps(overlaps, cfg)
	return buildAdminOverlapFindings(overlaps, wpConfigs...)
}

// maxAdminEmailsPerSite bounds one site, because recording an address writes
// to disk and an account can add administrators without end.
const maxAdminEmailsPerSite = 1000

// Keep blank rows until the caller checks the SQL limit. Even a discarded
// address consumes a row and may displace a real administrator.
func adminEmailsForSite(ctx context.Context, creds wpDBCreds, prefix string) ([]string, error) {
	query := fmt.Sprintf(
		"SELECT DISTINCT LOWER(u.user_email) FROM `%susers` u "+
			"JOIN `%susermeta` um ON u.ID = um.user_id "+
			"WHERE um.meta_key = '%scapabilities' AND um.meta_value LIKE '%%administrator%%' LIMIT %d",
		prefix, prefix, prefix, maxAdminEmailsPerSite+1,
	)
	emails, err := mysqlclient.AdminServerQuery(ctx, creds.siteLogin(), query)
	if err != nil || !creds.multisite {
		return emails, err
	}
	// First, so that the limit on one site cannot drop them.
	super, err := mysqlclient.AdminServerQuery(ctx, creds.siteLogin(),
		fmt.Sprintf("%s LIMIT %d", wpSuperAdminQuery(prefix, "LOWER(u.user_email)"), maxAdminEmailsPerSite+1))
	// DISTINCT applies to each query separately. Two users can share
	// an address, which must consume only one slot in the site's limit.
	return uniqueStrings(append(super, emails...)), err
}

// buildAdminOverlapFindings collapses each overlap entry into a single Warning
// finding. The sorted, de-duplicated account set feeds both operator-facing
// text and the explicit identity, so input order and multiple schemas owned by
// one account cannot change the finding key.
func buildAdminOverlapFindings(overlaps map[string][]store.AdminEmailEntry, configs ...string) []alert.Finding {
	homes := wpAccountHomes(configs)
	emails := make([]string, 0, len(overlaps))
	for email := range overlaps {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	out := make([]alert.Finding, 0, len(emails))
	for _, email := range emails {
		owners := overlaps[email]
		accountSet := make(map[string]struct{}, len(owners))
		for _, o := range owners {
			accountSet[o.Account] = struct{}{}
		}
		accounts := make([]string, 0, len(accountSet))
		for a := range accountSet {
			accounts = append(accounts, a)
		}
		sort.Strings(accounts)
		details := strings.Builder{}
		fmt.Fprintf(&details, "Email: %s\nAccounts: %s\n", email, strings.Join(accounts, ", "))
		for _, o := range owners {
			fmt.Fprintf(&details, "- %s (schema %s, last seen %s)\n", o.Account, o.Schema, o.LastSeen.Format(time.RFC3339))
		}
		out = append(out, alert.Finding{
			Severity: alert.Warning,
			Check:    "admin_cross_account_overlap",
			// The overlap itself is the identity: this email on this set of
			// accounts. Details carry each account's last-seen time, and
			// Finding.Key() hashes Details, so without an explicit key every
			// scan minted a new finding for an unchanged overlap.
			DedupKey:      adminOverlapDedupKey(email, accounts),
			CoverageScope: accountsScope(accounts, homes),
			Message:       fmt.Sprintf("Admin email %s appears on %d accounts: %s", email, len(accounts), strings.Join(accounts, ", ")),
			Details:       details.String(),
			Timestamp:     time.Now(),
		})
	}
	return out
}

// adminOverlapDedupKey identifies one overlap by its substance: the shared
// email and the set of accounts carrying it. An email that spreads to another
// account is a new situation and gets its own key; the same overlap re-observed
// on the next scan keeps this one. accounts is already sorted and de-duplicated
// by the caller.
func adminOverlapDedupKey(email string, accounts []string) string {
	identity := strings.Join(append([]string{email}, accounts...), "\x00")
	digest := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("admin-overlap:%x", digest[:12])
}

func filterTrustedAdminOverlaps(overlaps map[string][]store.AdminEmailEntry, cfg *config.Config) map[string][]store.AdminEmailEntry {
	if cfg == nil || (len(cfg.Detection.AdminOverlapTrustedEmails) == 0 && len(cfg.Detection.AdminOverlapTrustedDomains) == 0) {
		return overlaps
	}
	out := make(map[string][]store.AdminEmailEntry, len(overlaps))
	for email, owners := range overlaps {
		if trustedAdminOverlapEmail(email, cfg) {
			continue
		}
		out[email] = owners
	}
	return out
}

func trustedAdminOverlapEmail(email string, cfg *config.Config) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	for _, trusted := range cfg.Detection.AdminOverlapTrustedEmails {
		if email == strings.ToLower(strings.TrimSpace(trusted)) {
			return true
		}
	}
	domain := adminEmailDomain(email)
	if domain == "" {
		return false
	}
	for _, trusted := range cfg.Detection.AdminOverlapTrustedDomains {
		if domain == strings.ToLower(strings.TrimSpace(trusted)) {
			return true
		}
	}
	return false
}

func adminEmailDomain(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return email[at+1:]
}

// adminOverlapWPConfigs lists the WordPress installs this check compares.
// Overlap between a primary site and a subdomain install is the shape this
// check exists to catch, so both must be discovered.
func adminOverlapWPConfigs(ctx context.Context) []string {
	installs := wpInstalls(ctx, "admin_overlap")
	out := make([]string, 0, len(installs))
	for _, in := range installs {
		out = append(out, in.ConfigPath)
	}
	return out
}
