package checks

import (
	"context"
	"fmt"
	"strings"
)

// Per-finding Re-check for the administrator-account database findings: the
// WordPress rogue-admin and disposable-email-admin findings, and the five
// per-CMS administrator findings (Drupal, Joomla, Magento, OpenCart,
// PrestaShop). Each
// resolves only when the specific flagged account is no longer present (or, for
// the WordPress rogue admin, no longer holds administrator capability). A
// surviving account -- which for the per-CMS Warning findings includes the
// legitimate site administrator -- keeps the finding active for operator review.
// Any query failure or undiscoverable install returns Checked:false.

// findWPAdminVerifySites returns the logins and base table prefixes of the
// WordPress installs whose database matches dbName. The users/usermeta tables
// are network-wide in multisite, so secondary blog prefixes are left out.
func findWPAdminVerifySites(ctx context.Context, account, dbName, details string) ([]wpDBCreds, bool) {
	sites, ok := wpVerifySites(ctx, account, dbName, detailField(details, "Table prefix"), false)
	if _, recorded := detailFieldPresent(details, "Database host"); !ok || !recorded {
		return sites, ok
	}
	// Secondary blogs share their administrator history across hosts.
	// One network cannot answer for another that discovery left out.
	acrossHosts := detailField(details, "Event") == wpSignupEvent || detailField(details, "Role") == wpBlogAdminRole
	return recordedDatabaseSites(ctx, sites, account, details, acrossHosts)
}

// wpAdminQueryTables backtick-quotes the users and usermeta table names for the
// given (already validTablePrefix-validated) prefix.
func wpAdminQueryTables(prefix string) (users, usermeta string, ok bool) {
	u, err := QuoteIdent(prefix + "users")
	if err != nil {
		return "", "", false
	}
	m, err := QuoteIdent(prefix + "usermeta")
	if err != nil {
		return "", "", false
	}
	return u, m, true
}

// verifyDBRogueAdmin resolves when the flagged WordPress user no longer holds
// administrator capability (deleted or demoted) on any blog of the site and is
// not a network super admin. The detector's "created in the last 7 days" heuristic is
// intentionally NOT re-applied -- the account is older
// now; what matters for the re-check is whether that specific account is still
// an administrator.
func verifyDBRogueAdmin(message, details string) VerifyResult {
	dbName := detailField(details, "Database")
	userID := detailField(details, "User ID")
	signup := userID == "" && detailField(details, "Event") == wpSignupEvent
	if !signup && !isAllDigits(userID) {
		return VerifyResult{Checked: false, Detail: "could not parse the user ID from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	sites, ok := findWPAdminVerifySites(ctx, dbFindingAccount(message, details), dbName, details)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	if signup {
		return verifyWPNetworkSignup(sites)
	}
	matched := false
	for _, site := range sites {
		users, usermeta, ok := wpAdminQueryTables(site.tablePrefix)
		if !ok {
			return VerifyResult{Checked: false, Detail: "could not validate the WordPress tables from the finding"}
		}
		rows, err := runDBVerifyQueryAs(site, fmt.Sprintf(
			"SELECT u.ID FROM %s u JOIN %s m ON u.ID = m.user_id WHERE m.meta_key = ? AND m.meta_value LIKE '%%administrator%%' AND u.ID = ?",
			users, usermeta), site.tablePrefix+"capabilities", userID)
		if err != nil {
			return dbVerifyQueryError()
		}
		super, err := verifyWPSuperAdmin(site, "u.ID", userID)
		if err != nil {
			return dbVerifyQueryError()
		}
		blog, err := verifyWPBlogAdmin(site, userID)
		if err != nil {
			return dbVerifyQueryError()
		}
		matched = matched || super || blog || len(rows) > 0
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: "the flagged account is still a WordPress administrator"}
	}
	return dbVerifyResolved(sites, "the flagged account is no longer a WordPress administrator")
}

// The warning concerns the network setting. A missing network or failed
// query cannot confirm that sign-up is closed again.
func verifyWPNetworkSignup(sites []wpDBCreds) VerifyResult {
	closed := true
	for _, site := range sites {
		if !site.multisite {
			return dbVerifyNotLocatable("WordPress network")
		}
		rows, err := runDBVerifyQueryAs(site, wpSignupQuery(site.tablePrefix))
		if err != nil || len(rows) != 1 {
			return dbVerifyQueryError()
		}
		switch rows[0] {
		case "closed":
		case "open", "unknown":
			closed = false
		default:
			return dbVerifyQueryError()
		}
	}
	if closed {
		return dbVerifyResolved(sites, "WordPress network sign-up is closed again")
	}
	return VerifyResult{Checked: true, Detail: "WordPress network sign-up is still open or unknown"}
}

// verifyDBSuspiciousAdminEmail resolves when no administrator still uses the
// flagged disposable email address.
func verifyDBSuspiciousAdminEmail(message, details string) VerifyResult {
	dbName := detailField(details, "Database")
	email := strings.ToLower(strings.TrimSpace(detailField(details, "Email")))
	if email == "" {
		return VerifyResult{Checked: false, Detail: "could not parse the admin email from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	sites, ok := findWPAdminVerifySites(ctx, dbFindingAccount(message, details), dbName, details)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	match, args := findingNameMatch("LOWER(u.user_email)", email)
	matched := false
	for _, site := range sites {
		users, usermeta, ok := wpAdminQueryTables(site.tablePrefix)
		if !ok {
			return VerifyResult{Checked: false, Detail: "could not validate the WordPress tables from the finding"}
		}
		rows, err := runDBVerifyQueryAs(site, fmt.Sprintf(
			"SELECT u.ID FROM %s u JOIN %s m ON u.ID = m.user_id WHERE m.meta_key = ? AND m.meta_value LIKE '%%administrator%%' AND %s",
			users, usermeta, match), append([]any{site.tablePrefix + "capabilities"}, args...)...)
		if err != nil {
			return dbVerifyQueryError()
		}
		super, err := verifyWPSuperAdminMatch(site, match, args...)
		if err != nil {
			return dbVerifyQueryError()
		}
		matched = matched || super || len(rows) > 0
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: "an administrator still uses the flagged email address"}
	}
	return dbVerifyResolved(sites, "no administrator still uses the flagged email address")
}

// dbAdminRowID extracts the numeric account id from a per-CMS admin finding's
// "Row:" detail line, whose first tab- (or space-) separated field is the id.
func dbAdminRowID(details string) (string, bool) {
	row := detailField(details, "Row")
	if row == "" {
		return "", false
	}
	first := row
	if i := strings.IndexAny(row, "\t "); i >= 0 {
		first = row[:i]
	}
	first = strings.TrimSpace(first)
	if first == "" || !isAllDigits(first) {
		return "", false
	}
	return first, true
}

// The finding records one set of tables. Check every login for those
// tables, even if an earlier login already found the account.
func cmsAdminPresence(installs []wpDBCreds, query string, args ...any) VerifyResult {
	present := false
	for _, creds := range installs {
		rows, err := runDBVerifyQueryAs(creds, query, args...)
		if err != nil {
			return dbVerifyQueryError()
		}
		present = present || len(rows) != 0
	}
	if !present {
		return VerifyResult{Checked: true, Resolved: true, Detail: "the flagged administrator account is no longer present"}
	}
	return VerifyResult{Checked: true, Resolved: false, Detail: "the flagged administrator account is still present"}
}

func verifyDrupalAdminInjection(message, details string) VerifyResult {
	uid, ok := dbAdminRowID(details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the account id from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	installs, ok := cmsVerifyRecordedInstalls(ctx, drupalVerifyInstalls, message, details)
	if !ok {
		return dbVerifyNotLocatable("Drupal site")
	}
	return cmsAdminPresence(installs,
		"SELECT u.uid FROM users_field_data u JOIN user__roles r ON u.uid = r.entity_id WHERE r.roles_target_id = ? AND u.default_langcode = 1 AND u.uid = ?",
		drupalAdminRoleID, uid)
}

func verifyJoomlaAdminInjection(message, details string) VerifyResult {
	id, ok := dbAdminRowID(details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the account id from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	installs, ok := cmsVerifyRecordedInstalls(ctx, joomlaVerifyInstalls, message, details)
	if !ok {
		return dbVerifyNotLocatable("Joomla site")
	}
	users, err := QuoteIdent(installs[0].tablePrefix + "users")
	if err != nil {
		return VerifyResult{Checked: false, Detail: "could not validate the Joomla tables from the finding"}
	}
	mapTable, err := QuoteIdent(installs[0].tablePrefix + "user_usergroup_map")
	if err != nil {
		return VerifyResult{Checked: false, Detail: "could not validate the Joomla tables from the finding"}
	}
	return cmsAdminPresence(installs, fmt.Sprintf(
		"SELECT u.id FROM %s u JOIN %s m ON u.id = m.user_id WHERE m.group_id = ? AND u.id = ?",
		users, mapTable), joomlaSuperUserGroupID, id)
}

func verifyMagentoAdminInjection(message, details string) VerifyResult {
	id, ok := dbAdminRowID(details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the account id from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	installs, ok := cmsVerifyRecordedInstalls(ctx, magentoVerifyInstalls, message, details)
	if !ok {
		return dbVerifyNotLocatable("Magento site")
	}
	table, err := QuoteIdent(installs[0].tablePrefix + "admin_user")
	if err != nil {
		return VerifyResult{Checked: false, Detail: "could not validate the Magento table from the finding"}
	}
	return cmsAdminPresence(installs, fmt.Sprintf("SELECT user_id FROM %s WHERE user_id = ?", table), id)
}

func verifyOpenCartAdminInjection(message, details string) VerifyResult {
	id, ok := dbAdminRowID(details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the account id from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	installs, ok := cmsVerifyRecordedInstalls(ctx, openCartVerifyInstalls, message, details)
	if !ok {
		return dbVerifyNotLocatable("OpenCart site")
	}
	table, err := QuoteIdent(installs[0].tablePrefix + "user")
	if err != nil {
		return VerifyResult{Checked: false, Detail: "could not validate the OpenCart table from the finding"}
	}
	return cmsAdminPresence(installs, fmt.Sprintf("SELECT user_id FROM %s WHERE user_id = ?", table), id)
}

// verifyPrestaShopAdminInjection resolves a new-employee finding when the
// employee is gone, and a SuperAdmin finding when the employee is gone or no
// longer holds the SuperAdmin profile.
func verifyPrestaShopAdminInjection(message, details string) VerifyResult {
	id, ok := dbAdminRowID(details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the account id from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	installs, ok := cmsVerifyRecordedInstalls(ctx, prestashopVerifyInstalls, message, details)
	if !ok {
		return dbVerifyNotLocatable("PrestaShop site")
	}
	table, err := QuoteIdent(installs[0].tablePrefix + "employee")
	if err != nil {
		return VerifyResult{Checked: false, Detail: "could not validate the PrestaShop table from the finding"}
	}
	query := fmt.Sprintf("SELECT id_employee FROM %s WHERE id_employee = ?", table)
	event := detailField(details, "Event")
	superAdmin := event == prestashopEventNewSuperAdmin || event == prestashopEventPromoted
	if superAdmin {
		query += " AND id_profile = " + prestashopSuperAdminProfile
	}
	res := cmsAdminPresence(installs, query, id)
	if superAdmin && res.Checked {
		res.Detail = "the flagged employee still holds the SuperAdmin profile"
		if res.Resolved {
			res.Detail = "the flagged employee no longer holds the SuperAdmin profile"
		}
	}
	return res
}
