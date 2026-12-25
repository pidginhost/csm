package checks

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
)

// A site's configuration names its database, and the account writes that file.
// CSM lists the objects as administrator, so the name alone would show an
// account the code of any other. The owner has to follow from something the
// account cannot write.

// dbObjectPrivilege is the grant that lets a login manage objects of a kind.
func dbObjectPrivilege(kind dbObjectKind) string {
	if kind == dbObjectTrigger || kind == dbObjectEvent {
		return strings.ToUpper(string(kind))
	}
	return "ALTER ROUTINE"
}

// ownsDBObjects reports whether the site's database belongs to the account,
// by the panel's list or by what the site's login may do there.
func ownsDBObjects(ctx context.Context, account string, creds wpDBCreds, kind dbObjectKind) bool {
	if panelListsDatabase(account, creds.dbName) {
		return true
	}
	_, err := siteLoginCheck(ctx, creds.dbUser, creds.dbPass, creds.dbName, dbObjectPrivilege(kind))
	return err == nil
}

// panelListsDatabase looks in the list that cPanel keeps for each account.
// Anything unexpected there counts as not listed.
func panelListsDatabase(account, schema string) bool {
	if !validAccountName.MatchString(account) || schema == "" {
		return false
	}
	data, err := osFS.ReadFile(filepath.Join("/var/cpanel/databases", account+".json"))
	if err != nil {
		return false
	}
	var list struct {
		MySQL struct {
			Owner string                     `json:"owner"`
			DBs   map[string]json.RawMessage `json:"dbs"`
		} `json:"MYSQL"`
	}
	if json.Unmarshal(data, &list) != nil || list.MySQL.Owner != account {
		return false
	}
	_, listed := list.MySQL.DBs[schema]
	return listed
}

// findingOwnsDBObject repeats the proof for the account that a finding names.
func findingOwnsDBObject(ctx context.Context, account, schema string, kind dbObjectKind) bool {
	if panelListsDatabase(account, schema) {
		return true
	}
	sites, _ := wpVerifySites(ctx, account, schema, "", false)
	for _, site := range sites {
		if ownsDBObjects(ctx, account, site, kind) {
			return true
		}
	}
	return false
}

// dbObjectOwnerUnknown tells a finding about a database object whose owner is
// not proven. No later step may give it the account that was being scanned.
func dbObjectOwnerUnknown(f alert.Finding) bool {
	kind, ok := strings.CutPrefix(f.Check, "db_malicious_")
	if !ok {
		kind, ok = strings.CutPrefix(f.Check, "db_unexpected_")
	}
	if !ok || !IsDBObjectKind(kind) {
		return false
	}
	account, _, _, _ := parseDBObjectFindingDetails(f.Details)
	return account == ""
}

// dropOwnedElsewhere removes a finding without an owner when the scan also
// reports the object for its proven owner.
func dropOwnedElsewhere(findings []alert.Finding) []alert.Finding {
	type object struct{ schema, kind, name string }
	owned := make(map[object]bool)
	for _, f := range findings {
		if account, schema, kind, name := parseDBObjectFindingDetails(f.Details); account != "" && kind != "" {
			owned[object{schema, kind, name}] = true
		}
	}
	kept := findings[:0]
	for _, f := range findings {
		_, schema, kind, name := parseDBObjectFindingDetails(f.Details)
		if !dbObjectOwnerUnknown(f) || !owned[object{schema, kind, name}] {
			kept = append(kept, f)
		}
	}
	return kept
}
