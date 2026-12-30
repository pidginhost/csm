package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
)

// showCreateStatement extracts the CREATE statement from one batch-mode SHOW
// CREATE row. The client returns a row as tab-joined columns with newlines
// escaped, so the statement is one column, not the row: TRIGGER, PROCEDURE and
// FUNCTION put it third after the name and sql_mode, EVENT inserts time_zone
// before it. Replaying the whole row would fail with a syntax error every
// time, after the object is already gone, so anything else is rejected.
func showCreateStatement(kind, row string) (string, error) {
	cols := strings.Split(row, "\t")
	idx := showCreateColumn(kind)
	if len(cols) <= idx {
		return "", fmt.Errorf("expected at least %d columns, got %d", idx+1, len(cols))
	}
	stmt := mysqlclient.BatchUnescape(cols[idx])
	fields := strings.Fields(stmt)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "CREATE") {
		return "", errors.New("statement column does not hold a CREATE statement")
	}
	objectIdx := 1
	if len(fields) > objectIdx+1 && strings.EqualFold(fields[objectIdx], "OR") && strings.EqualFold(fields[objectIdx+1], "REPLACE") {
		objectIdx += 2
	}
	if len(fields) > objectIdx && strings.HasPrefix(strings.ToUpper(fields[objectIdx]), "DEFINER=") {
		objectIdx++
	}
	if len(fields) <= objectIdx || !strings.EqualFold(fields[objectIdx], kind) {
		return "", fmt.Errorf("CREATE statement is not for a %s", kind)
	}
	return stmt, nil
}

// showCreateColumn is the column of the statement in a SHOW CREATE row.
func showCreateColumn(kind string) int {
	if strings.EqualFold(kind, "event") {
		return 3
	}
	return 2
}

// Values SHOW CREATE reports for sql_mode and time_zone. A restore puts them
// into a statement it runs as administrator.
var (
	reSQLMode  = regexp.MustCompile(`^[A-Z0-9_,]*$`)
	reTimeZone = regexp.MustCompile(`^[A-Za-z0-9_+:/-]+$`)
)

// restoreStatements is the CREATE statement of rec after the session settings
// its object was created with. The server parses the statement under them and
// keeps them for every later run.
func restoreStatements(rec store.DBObjectBackup) ([]string, error) {
	if rec.SQLMode == nil {
		return []string{rec.CreateSQL}, nil
	}
	if !reSQLMode.MatchString(*rec.SQLMode) || (rec.TimeZone != "" && !reTimeZone.MatchString(rec.TimeZone)) {
		return nil, errors.New("backup holds an unusable sql_mode or time zone")
	}
	// MySQL 8 refuses NO_AUTO_CREATE_USER, a default before it. It only
	// changed GRANT, so an object loses nothing without it.
	modes := slices.DeleteFunc(strings.Split(*rec.SQLMode, ","), func(mode string) bool { return mode == "NO_AUTO_CREATE_USER" })
	set := "SET SESSION sql_mode='" + strings.Join(modes, ",") + "'"
	if rec.TimeZone != "" {
		set += ", time_zone='" + rec.TimeZone + "'"
	}
	return []string{set, rec.CreateSQL}, nil
}

// reAccountName matches the cPanel-username shape we accept from
// operator CLI input. Constrained on purpose: anything outside this
// charset would either fail later validation (QuoteIdent on schema)
// or escape /home via the path interpolation in findAccountSchemas
// when an unwary glob expanded a `*`.
var reAccountName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`)

// errInvalidAccountName flags an account string that fails the
// allowed-charset check. Surfaced through the CLI so the operator
// sees a clear error before any filesystem or SQL lookup.
var errInvalidAccountName = errors.New("invalid account name (want [a-zA-Z][a-zA-Z0-9_-]{0,31})")

// DBDropObject drops a single trigger / event / stored procedure /
// stored function from the operator-supplied account+schema, after:
//
//  1. Validating the kind ("trigger" | "event" | "procedure" | "function").
//  2. Validating that <schema> is one of the databases this account
//     hosts: a site of the account names it, and that site's own login
//     has the required schema grant. The account writes the name, so the
//     name alone would let it pick the database of another account.
//  3. QuoteIdent on both <schema> and <name>, so identifier strings
//     never participate in SQL string concatenation.
//  4. SHOW CREATE the object and persist the result to the
//     db_object_backups bbolt bucket as the backup -- replaying the
//     CREATE SQL under the saved sql_mode and time zone restores the
//     object.
//  5. DROP the object.
//
// preview=true short-circuits before step 4: the function reports
// what it would do (kind, schema, name, captured CREATE SQL) without
// touching the database.
//
// Detection is enabled by default; dropping objects is operator-driven.
func DBDropObject(account, schema, kind, name string, preview bool) DBCleanResult {
	return dbDropObject(account, schema, kind, name, preview, nil)
}

func dbDropObject(account, schema, kind, name string, preview bool, policy *dbWritePolicy) DBCleanResult {
	result := DBCleanResult{
		Account: account,
		Action:  "drop-object",
	}

	if !reAccountName.MatchString(account) {
		result.Message = fmt.Sprintf("%v: %q", errInvalidAccountName, account)
		return result
	}
	if !IsDBObjectKind(kind) {
		result.Message = fmt.Sprintf("Invalid object kind %q (want trigger|event|procedure|function)", kind)
		return result
	}
	quotedSchema, err := QuoteIdent(schema)
	if err != nil {
		result.Message = fmt.Sprintf("Invalid schema name: %v", err)
		return result
	}
	quotedName, err := QuoteIdent(name)
	if err != nil {
		result.Message = fmt.Sprintf("Invalid object name: %v", err)
		return result
	}

	knownSchemas, logins := findAccountSchemas(account)
	if len(logins[schema]) == 0 {
		result.Message = fmt.Sprintf("Schema %q is not one of the databases discovered for account %q (known: %v)",
			schema, account, knownSchemas)
		return result
	}
	privilege := dbObjectPrivilege(dbObjectKind(kind))
	var login wpDBCreds
	for _, login = range logins[schema] {
		if err = checkDatabaseOwner(&login, privilege); err == nil {
			break
		}
	}
	if err != nil {
		result.Message = err.Error()
		return result
	}
	result.Database = schema

	// Both statements run as administrator. A site allowed to drop a routine
	// may not see its definition, and MySQL 8 refuses a site's login when an
	// administrator defined the object. Never read or write an account's
	// tables or views as administrator. A view can run the account's SQL.
	admin := mysqlclient.RootSchema{Name: schema, CheckedServer: login.dbHost}
	ctx := context.Background()
	showCreateSQL := fmt.Sprintf("SHOW CREATE %s %s.%s",
		strings.ToUpper(kind), quotedSchema, quotedName)
	createOutput, err := admin.Query(ctx, showCreateSQL)
	if err != nil {
		result.Message = fmt.Sprintf("SHOW CREATE %s %s.%s failed: %v", kind, schema, name, err)
		return result
	}
	if len(createOutput) == 0 {
		result.Message = fmt.Sprintf("SHOW CREATE returned no rows for %s %s.%s -- object missing or permission denied",
			kind, schema, name)
		return result
	}
	createSQL, err := showCreateStatement(kind, createOutput[0])
	if err != nil {
		result.Message = fmt.Sprintf("SHOW CREATE for %s %s.%s did not yield a restorable statement (refusing to drop): %v",
			kind, schema, name, err)
		return result
	}

	backup := store.DBObjectBackup{
		Account:   account,
		Schema:    schema,
		Kind:      kind,
		Name:      name,
		CreateSQL: createSQL,
		DroppedAt: time.Now().UTC(),
		DroppedBy: "csm-cli",
	}
	// showCreateStatement checked the number of columns.
	cols := strings.Split(createOutput[0], "\t")
	backup.SQLMode = &cols[1]
	if strings.EqualFold(kind, "event") {
		backup.TimeZone = cols[2]
	}
	if _, err := restoreStatements(backup); err != nil {
		result.Message = fmt.Sprintf("refusing to drop: %v", err)
		return result
	}

	if preview {
		result.Message = fmt.Sprintf("PREVIEW: would drop %s %s.%s", kind, schema, name)
		result.Details = []string{
			fmt.Sprintf("Captured CREATE SQL (%d bytes)", len(createSQL)),
			"No backup written and no DROP executed in preview mode.",
		}
		result.Success = true
		return result
	}

	// Persist backup BEFORE the drop so a SQL failure on DROP still
	// leaves the operator with a record of what existed.
	sdb := store.Global()
	if sdb == nil {
		result.Message = "bbolt store not available; refusing to drop without a recorded backup"
		return result
	}
	if !policy.mayWrite() {
		return result
	}
	if err := sdb.PutDBObjectBackup(backup); err != nil {
		result.Message = fmt.Sprintf("recording backup failed (refusing to drop): %v", err)
		return result
	}

	if !policy.mayWrite() {
		return result
	}
	dropSQL := fmt.Sprintf("DROP %s IF EXISTS %s.%s",
		strings.ToUpper(kind), quotedSchema, quotedName)
	if _, err := admin.Exec(ctx, dropSQL); err != nil {
		result.Message = fmt.Sprintf("DROP %s %s.%s failed: %v", kind, schema, name, err)
		return result
	}

	result.Details = []string{
		fmt.Sprintf("Dropped %s %s.%s", kind, schema, name),
		fmt.Sprintf("Backup recorded in bbolt: %d bytes", len(createSQL)),
	}
	result.Message = fmt.Sprintf("Dropped %s %s.%s (backup retained)", kind, schema, name)
	result.Success = true
	return result
}

// findAccountSchemas returns every distinct database name discovered
// across the account's wp-config.php files, with the logins the files give
// for it. Several sites can share a database, and an old copy of a site can
// hold a login that no longer works.
func findAccountSchemas(account string) ([]string, map[string][]wpDBCreds) {
	patterns := wpInstallConfigPaths(wpInstallsForAccount(context.Background(), "db_objects", account))

	logins := map[string][]wpDBCreds{}
	var names []string
	for _, path := range patterns {
		// parseWPConfig handles missing files silently, so the bare
		// non-glob first-entry path is harmless when the account has
		// no public_html/wp-config.php.
		creds := parseWPConfig(path)
		if creds.dbName == "" {
			continue
		}
		known := logins[creds.dbName]
		if known == nil {
			names = append(names, creds.dbName)
		}
		if !slices.ContainsFunc(known, func(c wpDBCreds) bool {
			return c.dbUser == creds.dbUser && c.dbPass == creds.dbPass
		}) {
			logins[creds.dbName] = append(known, creds)
		}
	}
	return names, logins
}

// containsString reports whether haystack contains needle. Local
// because the package's other helper of the same name lives in a
// _test.go file (waf_test.go) and is not visible to production
// builds.
func containsString(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

// RestoreDBObjectBackup re-executes the captured CREATE SQL for a
// previously-dropped MySQL trigger / event / procedure / function.
// Looks up the row in the db_object_backups bbolt bucket by exact
// key; the caller (typically the web UI's cleanup-history page)
// supplies the key it got from the listing endpoint.
//
// The operation is operator-driven: there is no auto-
// restore. The webui handler enforces the same.
func RestoreDBObjectBackup(backupKey string) DBCleanResult {
	result := DBCleanResult{Action: "restore-object"}

	sdb := store.Global()
	if sdb == nil {
		result.Message = "bbolt store not available"
		return result
	}
	rec, ok, err := sdb.GetDBObjectBackupByKey(backupKey)
	if err != nil {
		result.Message = fmt.Sprintf("looking up backup: %v", err)
		return result
	}
	if !ok {
		result.Message = "backup not found (may have been pruned)"
		return result
	}

	result.Account = rec.Account
	result.Database = rec.Schema
	if rec.CreateSQL == "" {
		result.Message = "backup record has no CREATE SQL"
		return result
	}
	stmts, err := restoreStatements(rec)
	if err != nil {
		result.Message = err.Error()
		return result
	}
	admin := mysqlclient.RootSchema{Name: rec.Schema}
	if err := admin.ExecSession(context.Background(), stmts...); err != nil {
		result.Message = fmt.Sprintf("re-executing CREATE failed: %v", err)
		return result
	}
	result.Details = []string{
		fmt.Sprintf("Restored %s %s.%s", rec.Kind, rec.Schema, rec.Name),
		fmt.Sprintf("Original drop: %s by %s", rec.DroppedAt.Format(time.RFC3339), rec.DroppedBy),
	}
	if err := sdb.MarkDBObjectBackupRestored(backupKey, time.Now().UTC()); err != nil {
		result.Details = append(result.Details, fmt.Sprintf("Restore state was not recorded: %v", err))
	}
	result.Message = fmt.Sprintf("Restored %s %s.%s from backup", rec.Kind, rec.Schema, rec.Name)
	result.Success = true
	return result
}
