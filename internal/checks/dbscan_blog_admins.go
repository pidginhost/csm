package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

// maxWPBlogAdmins bounds the administrators of secondary blogs one scan reads.
// The account decides how many there are, and each one is recorded.
const maxWPBlogAdmins = 1000

// wpBlogAdminCondition matches a row u of the users table that administers a
// secondary blog. The network keeps the roles of all its blogs in one table.
func wpBlogAdminCondition(prefix string) string {
	return fmt.Sprintf(
		"u.ID IN (SELECT m.user_id FROM `%susermeta` m WHERE m.meta_key LIKE '%s%%capabilities' "+
			"AND CONVERT(m.meta_key USING utf8mb4) REGEXP '^%s[0-9]+_capabilities$' "+
			"AND m.meta_value LIKE '%%administrator%%')",
		prefix, prefix, prefix)
}

// wpSignupQuery reads whether anyone can start a blog on the network. Two
// networks can share the tables, so all of them must be closed.
func wpSignupQuery(prefix string) string {
	return fmt.Sprintf(
		"SELECT CASE WHEN COUNT(*) > 0 AND SUM(CAST(s.meta_value AS BINARY) = 'none') = COUNT(*) THEN 'closed' "+
			"WHEN SUM(CAST(s.meta_value AS BINARY) IN ('user', 'blog', 'all')) > 0 THEN 'open' ELSE 'unknown' END "+
			"FROM `%ssitemeta` s WHERE s.meta_key = 'registration'",
		prefix)
}

// checkWPBlogAdmins reports new administrators of the secondary blogs of a
// network that is closed to public sign-up. With open sign-up everyone who
// starts a blog is its administrator. Call it only for multisite.
//
// The account controls the setting, so the first scan that finds a closed
// network open still compares the administrators, and reports the change.
func checkWPBlogAdmins(user string, creds wpDBCreds, prefix string) []alert.Finding {
	if creds.queryCtx == nil {
		return nil
	}
	known, _ := creds.queryCtx.Value(wpAdminStoreKey{}).(*state.Store)
	if known == nil {
		return nil
	}
	creds.tablePrefix = prefix
	signup := strings.Join(runMySQLQuery(creds, wpSignupQuery(prefix)), "\n")
	closed := signup == "closed"
	if !closed && signup != "open" {
		markCheckIncomplete(creds.queryCtx, creds.queryCheck())
		if signup != "unknown" {
			return nil
		}
	}
	const cms = "wordpress-blogs"
	baselineKey := cmsAdminBaselineKey(user, creds, cms)
	marker, _ := known.GetRaw(baselineKey)
	if !closed && marker == "" {
		if known.Baselining() {
			// Accept the open network, or the next scan reports it.
			known.SetRaw(baselineKey, "")
		}
		return nil
	}

	rows, complete := readWPNetworkAdmins(creds, prefix, wpBlogAdminCondition(prefix),
		wpMainAdminCondition(prefix)+" OR "+wpSuperAdminCondition(prefix), maxWPBlogAdmins)
	// Whoever runs the main site or the network is known from those lists,
	// also after losing that role. Nothing is reported for them here, so this
	// is kept per host: a server the account chose must not make an ID known.
	rows = slices.DeleteFunc(rows, func(row string) bool {
		id, _, _ := strings.Cut(row, "\t")
		key := cmsAdminSeenKey(user, creds, "wordpress-blogs-covered", id)
		value, seen := known.GetRaw(key)
		covered := strings.HasSuffix(row, "\t1")
		if covered && complete && !seen {
			recordScanReference(creds.queryCtx, known, key, value, "1", true)
		}
		return covered || seen
	})
	findings := cmsAdminFindingsEscalated(known, cms, "db_rogue_admin", user, creds, rows, complete, func(fields []string) (string, string) {
		return fmt.Sprintf("WordPress network blog administrator on %s: %s", user, fields[0]),
			fmt.Sprintf("Account: %s\nUser ID: %s\nLogin: %s\nEmail: %s\nRegistered: %s\nRole: administrator of a secondary blog",
				user, fields[0], fields[1], fields[2], fields[3])
	}, func(fields []string) (alert.Severity, string, bool) {
		return alert.Critical, "registered in the last 7 days or without a valid date",
			fields[5] == "1" && !wpInstallEraAdmin(fields[3], fields[4])
	})
	if closed {
		return findings
	}

	if complete {
		recordScanReference(creds.queryCtx, known, baselineKey, marker, "", true)
	}
	if !duplicateAdminReport(creds.queryCtx, baselineKey, alert.Warning) {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "db_rogue_admin",
			Message:  fmt.Sprintf("WordPress network on %s is no longer closed to public sign-up", user),
			Details: dbContentFindingDetails(creds, prefix, "Database host: "+creds.dbHost, "Account: "+user,
				"New administrators of its blogs are not reported while sign-up is open. Confirm that the site owner changed this setting."),
			DedupKey: dbContentDedupKey(user, creds, prefix, "network-signup=open"),
		})
	}
	return findings
}

// verifyWPBlogAdmin reports whether a user still administers a secondary blog.
func verifyWPBlogAdmin(site wpDBCreds, userID string) (bool, error) {
	if !site.multisite {
		return false, nil
	}
	rows, err := runDBVerifyQueryAs(site, fmt.Sprintf(
		"SELECT u.ID FROM `%susers` u WHERE u.ID = ? AND %s",
		site.tablePrefix, wpBlogAdminCondition(site.tablePrefix)), userID)
	return len(rows) > 0, err
}
