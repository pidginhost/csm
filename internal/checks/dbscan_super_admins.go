package checks

import (
	"fmt"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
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

// wpOnlySuperAdminCondition leaves out administrators of the main site, which
// the queries on the capabilities key already return.
func wpOnlySuperAdminCondition(prefix string) string {
	return wpSuperAdminCondition(prefix) + fmt.Sprintf(
		" AND NOT EXISTS (SELECT 1 FROM `%susermeta` m WHERE m.user_id = u.ID "+
			"AND m.meta_key = '%scapabilities' AND m.meta_value LIKE '%%administrator%%')",
		prefix, prefix)
}

// checkWPSuperAdmins applies the rules of checkWPUsers to the super admins of
// a network. Call it only for multisite: a single site has no sitemeta table.
func checkWPSuperAdmins(user string, creds wpDBCreds, prefix string) []alert.Finding {
	rows := runMySQLQuery(creds, fmt.Sprintf(
		"SELECT u.ID, u.user_login, u.user_email, u.user_registered, "+
			"(SELECT CASE WHEN COUNT(*) <> COUNT(user_registered) "+
			"THEN NULL ELSE MIN(user_registered) END FROM `%susers`), "+
			"(u.user_registered IS NULL OR CAST(u.user_registered AS CHAR) = '0000-00-00 00:00:00' "+
			"OR u.user_registered >= DATE_SUB(NOW(), INTERVAL 7 DAY)) AS is_recent "+
			"FROM `%susers` u WHERE %s ORDER BY is_recent DESC, u.ID DESC LIMIT %d",
		prefix, prefix, wpOnlySuperAdminCondition(prefix), maxWPSuperAdmins+1))
	if len(rows) > maxWPSuperAdmins {
		rows = rows[:maxWPSuperAdmins]
		creds.queryState.record(creds.queryStage, mysqlclient.ErrResultTooLarge)
		markCheckIncomplete(creds.queryCtx, creds.queryCheck())
	}

	var findings []alert.Finding
	for _, row := range rows {
		parts := strings.Split(row, "\t")
		if len(parts) != 6 {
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
	return findings
}

// wpSuperAdminQuery selects one users column for the super admins that have no
// administrator role on the main site.
func wpSuperAdminQuery(prefix, column string) string {
	return fmt.Sprintf("SELECT DISTINCT %s FROM `%susers` u WHERE %s",
		column, prefix, wpOnlySuperAdminCondition(prefix))
}

// verifyWPSuperAdmin reports whether a super admin of the network still has
// the value in the given users column.
func verifyWPSuperAdmin(site wpDBCreds, column, value string) (bool, error) {
	if !site.multisite {
		return false, nil
	}
	rows, err := runDBVerifyQueryAs(site, fmt.Sprintf(
		"SELECT u.ID FROM `%susers` u WHERE %s = ? AND %s",
		site.tablePrefix, column, wpSuperAdminCondition(site.tablePrefix)), value)
	return len(rows) > 0, err
}
