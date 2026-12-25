package checks

import (
	"context"
	"encoding/json/v2"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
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
	if !validAccountName.MatchString(account) || creds.dbHost == "" {
		return false
	}
	if localCatalog(creds.dbHost) && panelListsDatabase(account, creds.dbName) {
		return true
	}
	server, err := siteLoginCheck(ctx, creds.dbUser, creds.dbPass, creds.dbName, dbObjectPrivilege(kind))
	return err == nil && server == creds.dbHost
}

func localCatalog(server string) bool {
	return server == "localhost" || filepath.IsAbs(server)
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
	type databaseUser struct {
		Server string         `json:"server"`
		DBs    map[string]any `json:"dbs"`
	}
	var list struct {
		MySQL struct {
			Owner    string                  `json:"owner"`
			Server   string                  `json:"server"`
			DBs      map[string]string       `json:"dbs"`
			Users    map[string]databaseUser `json:"dbusers"`
			NoPrefix map[string]any          `json:"noprefix"`
		} `json:"MYSQL"`
	}
	// The catalog query runs on the managed server. A namesake on a
	// different server, or an unfamiliar inventory format, proves nothing.
	// Only accounts with PostgreSQL databases have a section for them.
	if json.Unmarshal(data, &list) != nil {
		return false
	}
	db := list.MySQL
	for _, user := range db.Users {
		if user.Server != "localhost" || user.DBs == nil {
			return false
		}
	}
	for _, host := range db.DBs {
		if host != "localhost" {
			return false
		}
	}
	return db.Owner == account && db.Server == "localhost" && db.DBs[schema] == "localhost" && db.Users != nil && db.NoPrefix != nil
}

// findingOwnsDBObject repeats the proof for the account that a finding names.
func findingOwnsDBObject(ctx context.Context, account, schema, server string, kind dbObjectKind) bool {
	if localCatalog(server) && panelListsDatabase(account, schema) {
		return true
	}
	sites, _ := wpVerifySites(ctx, account, schema, "", false)
	for _, site := range sites {
		site.dbHost = server
		if ownsDBObjects(ctx, account, site, kind) {
			return true
		}
	}
	return false
}

// DBObjectOwnerUnknown tells a finding about a database object whose owner is
// not proven. No later step may give it the account that was being scanned.
func DBObjectOwnerUnknown(f alert.Finding) bool {
	kind, ok := strings.CutPrefix(f.Check, "db_malicious_")
	if !ok {
		kind, ok = strings.CutPrefix(f.Check, "db_unexpected_")
	}
	if !ok || !IsDBObjectKind(kind) {
		return false
	}
	return !strings.HasPrefix(f.Details, "Account: ")
}

// dropOwnedElsewhere removes a finding without an owner when the scan also
// reports the object for its proven owner.
func dropOwnedElsewhere(findings []alert.Finding) []alert.Finding {
	type object struct{ schema, check, name string }
	owned := make(map[object]bool)
	scopes := make(map[object][]string)
	keys := make([]object, len(findings))
	for i, f := range findings {
		account, schema, kind, name := parseDBObjectFindingDetails(f.Details)
		if kind == "" {
			continue
		}
		key := object{schema, f.Check, name}
		keys[i] = key
		if account != "" {
			owned[key] = true
		} else {
			scopes[key] = append(scopes[key], f.CoverageScope)
		}
	}
	kept := findings[:0]
	for i, f := range findings {
		key := keys[i]
		if owned[key] && len(scopes[key]) > 0 {
			if DBObjectOwnerUnknown(f) {
				continue
			}
			// The other sites can be the only remaining references to this
			// database on a later scan. Carry their private scopes forward.
			f.CoverageScope = state.JoinScopes(f.CoverageScope, state.JoinScopes(scopes[key]...))
		}
		kept = append(kept, f)
	}
	return kept
}
