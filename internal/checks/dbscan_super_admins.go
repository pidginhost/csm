package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

// maxWPSuperAdmins bounds the super admins one scan reads. Real networks have
// a few.
const maxWPSuperAdmins = 100

// wpSuperAdminCondition matches a row u of the users table that the network
// lists as super admin. Such a user controls every blog and needs no role.
// WordPress compares logins exactly, so compare bytes: MySQL ignores a COLLATE
// clause inside LOCATE. That also keeps tables with different collations
// comparable.
func wpSuperAdminCondition(prefix string) string {
	return fmt.Sprintf(
		"EXISTS (SELECT 1 FROM `%ssitemeta` s WHERE s.meta_key = 'site_admins' "+
			"AND LOCATE(CAST(CONCAT(':\"', CONVERT(u.user_login USING utf8mb4), '\";') AS BINARY), "+
			"CAST(CONVERT(s.meta_value USING utf8mb4) AS BINARY)) > 0)",
		prefix)
}

func wpMainAdminCondition(prefix string) string {
	return fmt.Sprintf(
		"EXISTS (SELECT 1 FROM `%susermeta` m WHERE m.user_id = u.ID "+
			"AND m.meta_key = '%scapabilities' AND m.meta_value LIKE '%%administrator%%')",
		prefix, prefix)
}

// readWPNetworkAdmins lists the users that match condition, at most limit of
// them, and reports whether that is all of them. Each row holds the ID, login,
// address and registration date, the date of the first user, and whether the
// user is recent and matches covered. Covered users come last, so the limit
// cannot displace the others.
func readWPNetworkAdmins(creds wpDBCreds, prefix, condition, covered string, limit int) (valid []string, complete bool) {
	if creds.queryState == nil {
		creds.queryState = new(dbQueryState)
	}
	before := creds.queryState.failureCount()
	rows := runMySQLQuery(creds, fmt.Sprintf(
		"SELECT u.ID, u.user_login, u.user_email, u.user_registered, "+
			"(SELECT CASE WHEN COUNT(*) <> COUNT(user_registered) "+
			"THEN NULL ELSE MIN(user_registered) END FROM `%susers`), "+
			"(u.user_registered IS NULL OR CAST(u.user_registered AS CHAR) = '0000-00-00 00:00:00' "+
			"OR u.user_registered >= DATE_SUB(NOW(), INTERVAL 7 DAY)) AS is_recent, (%s) AS is_covered "+
			"FROM `%susers` u WHERE %s ORDER BY is_covered, is_recent DESC, u.ID DESC LIMIT %d",
		prefix, covered, prefix, condition, limit+1))
	if len(rows) > limit {
		rows = rows[:limit]
		creds.queryState.record(creds.queryStage, mysqlclient.ErrResultTooLarge)
		markCheckIncomplete(creds.queryCtx, creds.queryCheck())
	}
	complete = !creds.queryState.halted && creds.queryState.failureCount() == before
	for _, row := range rows {
		parts := strings.Split(row, "\t")
		if len(parts) != 7 || !isAllDigits(parts[0]) || (parts[5] != "0" && parts[5] != "1") || (parts[6] != "0" && parts[6] != "1") {
			creds.queryState.failed = true
			complete = false
			markCheckIncomplete(creds.queryCtx, creds.queryCheck())
			continue
		}
		valid = append(valid, row)
	}
	return valid, complete
}

// checkWPSuperAdmins applies the rules of checkWPUsers to the super admins of
// a network. Call it only for multisite: a single site has no sitemeta table.
func checkWPSuperAdmins(user string, creds wpDBCreds, prefix string, main ...alert.Finding) []alert.Finding {
	// Keep both roles in the baseline. Losing the main site's role does not
	// make an existing super admin new.
	valid, complete := readWPNetworkAdmins(creds, prefix, wpSuperAdminCondition(prefix), wpMainAdminCondition(prefix), maxWPSuperAdmins)
	var findings []alert.Finding
	for _, row := range valid {
		parts := strings.Split(row, "\t")
		if parts[6] == "1" {
			continue
		}
		login, email, registered := parts[1], parts[2], parts[3]
		details := fmt.Sprintf("Database: %s\nTable prefix: %s\nUser ID: %s\nLogin: %s\nEmail: %s\nRegistered: %s\nRole: network super admin",
			creds.dbName, prefix, parts[0], login, email, registered)
		if parts[5] == "1" && !wpInstallEraAdmin(registered, parts[4]) {
			message := "New WordPress network super admin created in last 7 days"
			if _, err := parseWPRegistered(registered); err != nil {
				message = "WordPress network super admin has a missing or invalid registration timestamp"
			}
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "db_rogue_admin",
				Message:  fmt.Sprintf("%s: %s (account: %s)", message, login, user),
				Details:  details,
			})
		}
		if disposableEmail(email) {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "db_suspicious_admin_email",
				Message:  fmt.Sprintf("WordPress network super admin '%s' has disposable email (account: %s)", login, user),
				Details:  details,
			})
		}
	}
	if creds.queryCtx == nil || creds.queryCtx.Err() != nil {
		return findings
	}
	known, _ := creds.queryCtx.Value(wpAdminStoreKey{}).(*state.Store)
	if known == nil {
		return findings
	}
	creds.tablePrefix = prefix
	added := cmsAdminFindings(known, "wordpress-network", "db_rogue_admin", user, creds, valid, complete, func(fields []string) (string, string) {
		return fmt.Sprintf("WordPress network super admin on %s: %s", user, fields[0]),
			fmt.Sprintf("Account: %s\nUser ID: %s\nLogin: %s\nEmail: %s\nRegistered: %s\nRole: network super admin",
				user, fields[0], fields[1], fields[2], fields[3])
	})
	// Record every ID, including those already reported this scan.
	reported := make(map[string]bool)
	for _, group := range [][]alert.Finding{main, findings} {
		for _, f := range group {
			if f.Check == "db_rogue_admin" && f.Severity >= alert.High {
				reported[detailField(f.Details, "User ID")] = true
			}
		}
	}
	added = slices.DeleteFunc(added, func(f alert.Finding) bool {
		return reported[detailField(f.Details, "User ID")]
	})
	return append(findings, added...)
}

// wpSuperAdminQuery selects one users column for the super admins that have no
// administrator role on the main site.
func wpSuperAdminQuery(prefix, column string) string {
	return fmt.Sprintf("SELECT DISTINCT %s FROM `%susers` u WHERE %s",
		column, prefix, wpSuperAdminCondition(prefix)+" AND NOT "+wpMainAdminCondition(prefix))
}

// verifyWPSuperAdmin reports whether a super admin of the network still has
// the value in the given users column.
func verifyWPSuperAdmin(site wpDBCreds, column, value string) (bool, error) {
	return verifyWPSuperAdminMatch(site, column+" = ?", value)
}

func verifyWPSuperAdminMatch(site wpDBCreds, match string, args ...any) (bool, error) {
	if !site.multisite {
		return false, nil
	}
	rows, err := runDBVerifyQueryAs(site, fmt.Sprintf(
		"SELECT u.ID FROM `%susers` u WHERE %s AND %s",
		site.tablePrefix, match, wpSuperAdminCondition(site.tablePrefix)), args...)
	return len(rows) > 0, err
}
