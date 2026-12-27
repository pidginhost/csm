package checks

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

// maxWPBlogAdmins bounds the administrators of secondary blogs one scan reads.
// The account decides how many there are, and each one is recorded.
const maxWPBlogAdmins = 1000

const wpBlogsCMS = "wordpress-blogs"
const wpBlogsCoveredCMS = "wordpress-blogs-covered"
const wpSignupEvent = "network sign-up no longer closed"

// wpBlogAdminCondition matches a row u of the users table that administers a
// secondary blog. Match validSecondaryBlogID: blog 1 has no number in
// its key, and WordPress never pads a number with leading zeros.
func wpBlogAdminCondition(prefix string) string {
	// With canonical decimal IDs and a fixed prefix and suffix, comparing
	// length then bytes checks the unsigned range without a lossy SQL cast.
	lastKey := prefix + strconv.FormatUint(math.MaxUint64, 10) + "_capabilities"
	return fmt.Sprintf(
		"u.ID IN (SELECT m.user_id FROM `%susermeta` m WHERE m.meta_key LIKE '%s%%capabilities' "+
			"AND CONVERT(m.meta_key USING utf8mb4) COLLATE utf8mb4_bin REGEXP '^%s([2-9]|[1-9][0-9]+)_capabilities$' "+
			"AND (CHAR_LENGTH(m.meta_key), CAST(CONVERT(m.meta_key USING utf8mb4) AS BINARY)) <= (%d, '%s') "+
			"AND LOCATE(CAST(':\"administrator\";' AS BINARY), CAST(CONVERT(m.meta_value USING utf8mb4) AS BINARY)) > 0)",
		prefix, prefix, prefix, len(lastKey), lastKey)
}

// wpSignupQuery reads whether anyone can start a blog on the network. Two
// networks can share the tables, so all of them must be closed.
func wpSignupQuery(prefix string) string {
	return fmt.Sprintf(
		"SELECT CASE WHEN COUNT(*) = 0 OR COUNT(CASE WHEN CAST(s.meta_value AS BINARY) "+
			"IN ('none', 'user', 'blog', 'all') THEN 1 END) <> COUNT(*) THEN 'unknown' "+
			"WHEN SUM(CAST(s.meta_value AS BINARY) = 'none') = COUNT(*) THEN 'closed' ELSE 'open' END "+
			"FROM `%ssitemeta` s WHERE s.meta_key = 'registration'",
		prefix)
}

// Two first scans may have read different lists. Publish one inventory and
// compare the other against it. Each closure gets a new generation so an
// earlier opening delivered late cannot clear it.
func (inv *cmsAdminInventory) startWPBlogInventory(rows []string) bool {
	scanReferenceMu.Lock()
	defer scanReferenceMu.Unlock()
	if marker, _ := inv.store.GetRaw(inv.adminInventoryKey()); marker != "" {
		inv.marker, inv.generation = marker, adminGeneration(marker)
		return false
	}
	for _, row := range rows {
		id, _, _ := strings.Cut(row, "\t")
		cms := wpBlogsCMS
		if strings.HasSuffix(row, "\t1") {
			cms = wpBlogsCoveredCMS
		}
		inv.store.SetRaw(cmsAdminSeenKey(inv.account, inv.creds, cms, id), inv.generation)
	}
	inv.store.SetRaw(inv.adminInventoryKey(), inv.generation)
	return true
}

// checkWPBlogAdmins reports new administrators of the secondary blogs of a
// network that is closed to public sign-up. With open sign-up everyone who
// starts a blog is its administrator. Call it only for multisite.
//
// The account controls the setting, so the first scan that finds a closed
// network open still compares the administrators, and reports the change.
func checkWPBlogAdmins(user string, creds wpDBCreds, prefix string) []alert.Finding {
	if creds.queryCtx == nil || creds.queryCtx.Err() != nil {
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
	// Only an opening needs the earlier marker. It may retire that
	// inventory on delivery, but never a replacement.
	var inv cmsAdminInventory
	if !closed {
		inv = loadCMSAdminInventory(known, user, creds, wpBlogsCMS)
		if inv.marker == "" {
			if known.Baselining() {
				// Accept the open network, or the next scan reports it.
				known.SetRaw(inv.adminInventoryKey(), "")
			}
			return nil
		}
	}

	rows, complete := readWPNetworkAdmins(creds, prefix, wpBlogAdminCondition(prefix),
		wpMainAdminCondition(prefix)+" OR "+wpSuperAdminCondition(prefix), maxWPBlogAdmins)
	if creds.queryCtx.Err() != nil {
		return nil
	}
	if closed {
		inv = loadCMSAdminInventory(known, user, creds, wpBlogsCMS)
		if inv.marker == "" && (!complete || inv.startWPBlogInventory(rows)) {
			return nil
		}
	}
	// Whoever runs the main site or the network is known from those lists,
	// also after losing that role. Nothing is reported for them here, so this
	// is kept per host: a server the account chose must not make an ID known.
	rows = slices.DeleteFunc(rows, func(row string) bool {
		id, _, _ := strings.Cut(row, "\t")
		key := cmsAdminSeenKey(user, creds, wpBlogsCoveredCMS, id)
		value, _ := known.GetRaw(key)
		covered := strings.HasSuffix(row, "\t1")
		if covered && complete && value != inv.generation {
			inv.recordCMSAdmin(key, value)
		}
		return covered || value == inv.generation
	})
	findings := inv.findings("db_rogue_admin", rows, complete, func(fields []string) (string, string) {
		return fmt.Sprintf("WordPress network blog administrator on %s: %s", user, fields[0]),
			fmt.Sprintf("Account: %s\nUser ID: %s\nLogin: %s\nEmail: %s\nRegistered: %s\nRole: administrator of a secondary blog",
				user, fields[0], fields[1], fields[2], fields[3])
	}, func(fields []string) (alert.Severity, string, bool) {
		_, err := parseWPRegistered(fields[3])
		return alert.Critical, "registered in the last 7 days or without a valid date",
			err != nil || fields[5] == "1" && !wpInstallEraAdmin(fields[3], fields[4])
	})
	if closed {
		return findings
	}

	if complete {
		recordScanReference(creds.queryCtx, known, inv.adminInventoryKey(), inv.marker, "", true)
	}
	if !duplicateAdminReport(creds.queryCtx, inv.adminInventoryKey(), alert.Warning) {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "db_rogue_admin",
			Message:  fmt.Sprintf("WordPress network on %s is no longer closed to public sign-up", user),
			Details: dbContentFindingDetails(creds, prefix, "Database host: "+creds.dbHost, "Account: "+user, "Event: "+wpSignupEvent,
				"New administrators of its blogs are not reported while sign-up is open. Confirm that the site owner changed this setting."),
			DedupKey: cmsAdminKey(user, creds, wpBlogsCMS, "network-signup=open"),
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
