package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// Per-finding Re-check for the database persistence-mechanism findings
// (triggers, events, procedures, functions) and the backdoor magic-token user
// finding. The object re-checks re-read the object's CURRENT body from
// INFORMATION_SCHEMA (not the truncated copy stored in the finding details) and
// re-run the same malware classifier the detector used, so a partially-cleaned
// object is never mistaken for a fixed one. Only the catalog queries run as root.
// Any failure returns Checked:false.

// verifyDBObject re-checks an unexpected/malicious trigger, event, procedure, or
// function. For the unexpected tier any surviving object keeps the finding
// active. For the malicious tier the finding clears when the object is gone or
// its current body no longer matches a malware pattern. A finding stays with an
// account only while the database provably belongs to it.
func verifyDBObject(details string, malicious bool) VerifyResult {
	account, schema, kind, name := parseDBObjectFindingDetails(details)
	if schema == "" || name == "" || !IsDBObjectKind(kind) {
		return VerifyResult{Checked: false, Detail: "could not parse the database object from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	body, present, server, err := fetchDBObjectBody(ctx, schema, dbObjectKind(kind), name)
	if err != nil || ctx.Err() != nil {
		return dbVerifyQueryError()
	}
	if !present {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("%s %q no longer exists", kind, name)}
	}
	matched := false
	if malicious {
		admin := mysqlclient.RootSchema{Name: schema, CheckedServer: server}
		sql := dbObjectSQL{}
		if sql.create, err = dbObjectSource(ctx, admin, schema, dbObjectKind(kind), name, body); err == nil && sql.create != "" {
			sql.functions, err = admin.Query(ctx,
				"SELECT ROUTINE_NAME FROM INFORMATION_SCHEMA.ROUTINES WHERE ROUTINE_TYPE = 'FUNCTION' AND "+exactSchema("ROUTINE_SCHEMA"), schema, schema, schema)
		}
		if matched = bodyHasMalwarePattern(body, sql); !matched && err != nil {
			return dbVerifyQueryError()
		}
	}
	if account != "" && (matched || !malicious) {
		if !findingOwnsDBObject(ctx, account, schema, server, dbObjectKind(kind)) {
			return VerifyResult{Checked: false, Detail: "could not confirm that the database belongs to this account (run an account scan)"}
		}
	}
	if ctx.Err() != nil {
		return dbVerifyQueryError()
	}
	if !malicious {
		return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("%s %q is still present", kind, name)}
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("%s %q still matches a malware pattern", kind, name)}
	}
	return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("%s %q no longer matches a malware pattern", kind, name)}
}

// fetchDBObjectBody returns the current definition body of one database object
// and whether it still exists. The object name and schema are passed as bound
// parameters so a malformed finding cannot inject into the lookup.
func fetchDBObjectBody(ctx context.Context, schema string, kind dbObjectKind, name string) (body string, present bool, server string, err error) {
	var query string
	var args []any
	switch kind {
	case dbObjectTrigger:
		query = "SELECT ACTION_STATEMENT FROM INFORMATION_SCHEMA.TRIGGERS WHERE " + exactSchema("TRIGGER_SCHEMA") + " AND TRIGGER_NAME = ?"
		args = []any{schema, schema, schema, name}
	case dbObjectEvent:
		query = "SELECT EVENT_DEFINITION FROM INFORMATION_SCHEMA.EVENTS WHERE " + exactSchema("EVENT_SCHEMA") + " AND EVENT_NAME = ?"
		args = []any{schema, schema, schema, name}
	case dbObjectProcedure, dbObjectFunction:
		routineType := "PROCEDURE"
		if kind == dbObjectFunction {
			routineType = "FUNCTION"
		}
		query = "SELECT ROUTINE_DEFINITION FROM INFORMATION_SCHEMA.ROUTINES WHERE " + exactSchema("ROUTINE_SCHEMA") + " AND ROUTINE_NAME = ? AND ROUTINE_TYPE = ?"
		args = []any{schema, schema, schema, name, routineType}
	default:
		return "", false, "", fmt.Errorf("unknown object kind")
	}
	server, err = mysqlclient.CatalogServer()
	if err != nil {
		return "", false, "", err
	}
	admin := mysqlclient.RootSchema{CheckedServer: server}
	rows, err := admin.Query(ctx, query, args...)
	if err != nil {
		return "", false, "", err
	}
	if len(rows) == 0 {
		return "", false, "", nil
	}
	return rows[0], true, server, nil
}

// verifyDBMagicTokenUser re-queries the WordPress users table for any account
// whose flagged user row still matches the trigger's backdoor activation
// pattern. The token is validated as the high-entropy [A-Za-z0-9_-]{10,32}
// shape the detector emits before it is used in the LIKE.
func verifyDBMagicTokenUser(message, details string) VerifyResult {
	token := detailField(details, "Token")
	if token == "" || !validMagicToken(token) {
		return VerifyResult{Checked: false, Detail: "could not parse a valid activation token from the finding"}
	}
	schema := strings.TrimSpace(detailField(details, "Schema"))
	if schema == "" {
		return VerifyResult{Checked: false, Detail: "could not parse the database schema from the finding"}
	}
	userID, ok := dbMagicTokenUserID(details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the WordPress user ID from the finding"}
	}
	prefix, ok := dbMagicTokenUserTablePrefix(message, details)
	if !ok {
		return VerifyResult{Checked: false, Detail: "could not parse the WordPress table prefix from the finding"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbVerifyTimeout)
	defer cancel()
	account := dbFindingAccount(message, details)
	sites, ok := wpVerifySites(ctx, account, schema, prefix, false)
	if !ok {
		return dbVerifyNotLocatable("WordPress site")
	}
	table, err := QuoteIdent(prefix + "users")
	if err != nil {
		return VerifyResult{Checked: false, Detail: "could not validate the WordPress users table from the finding"}
	}
	// A stored token is part of the trigger definition. Repeat the
	// scanner's proof before sending it to any site's users table.
	server, err := mysqlclient.CatalogServer()
	if err != nil {
		return dbVerifyQueryError()
	}
	matched := false
	for _, site := range sites {
		site.dbHost = server
		if ctx.Err() != nil || !ownsDBObjects(ctx, account, site, dbObjectTrigger) {
			return dbVerifyQueryError()
		}
		rows, err := mysqlclient.PerAccountQuery(site.queryCtx, site.siteLogin(),
			fmt.Sprintf("SELECT ID FROM %s WHERE ID = ? AND display_name LIKE ?", table),
			userID, "%"+token+"%")
		if err != nil || ctx.Err() != nil {
			return dbVerifyQueryError()
		}
		matched = matched || len(rows) > 0
	}
	if matched {
		return VerifyResult{Checked: true, Resolved: false, Detail: "the flagged user still carries the backdoor activation token"}
	}
	return VerifyResult{Checked: true, Resolved: true, Detail: "the flagged user no longer carries the backdoor activation token"}
}

func dbMagicTokenUserID(details string) (string, bool) {
	userID := strings.TrimSpace(detailField(details, "User ID"))
	if userID == "" || !isAllDigits(userID) {
		return "", false
	}
	return userID, true
}

func dbMagicTokenUserTablePrefix(message, details string) (string, bool) {
	if prefix, ok := validDBMagicTokenTablePrefix(detailField(details, "Table prefix")); ok {
		return prefix, true
	}
	const marker = " in "
	idx := strings.LastIndex(message, marker)
	if idx < 0 {
		return "", false
	}
	ref := strings.TrimSpace(message[idx+len(marker):])
	if !strings.HasSuffix(ref, "users") {
		return "", false
	}
	dot := strings.LastIndex(ref, ".")
	if dot < 0 {
		return "", false
	}
	return validDBMagicTokenTablePrefix(strings.TrimSuffix(ref[dot+1:], "users"))
}

func validDBMagicTokenTablePrefix(prefix string) (string, bool) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || !validTablePrefix.MatchString(prefix) {
		return "", false
	}
	return prefix, true
}
