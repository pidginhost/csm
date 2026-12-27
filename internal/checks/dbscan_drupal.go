package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/cmsconfig"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

// Drupal database content scanner.
//
// v1 covers Drupal 8 and later (the unified-table layout: config /
// node_field_data / users_field_data). Drupal 7 uses a different
// schema (variable / node / users) and reached EOL in January 2025;
// scanning it lands as a follow-up if any operator reports D7 sites
// still in production.
//
// Discovery: glob /home/*/public_html/sites/default/settings.php
// and confirm core/lib/Drupal.php exists in the site root --
// that file is the canonical D8+ marker (D7 has bootstrap.inc /
// modules/ but no core/ directory).
//
// Credentials: parsed by regex over the canonical $databases
// array literal. Drupal allows both array() and short [] syntax;
// the regex accepts either.
//
// Scanned tables (all unprefixed -- D8+ does not use a per-site
// table prefix in standard installs):
//
//   config                       name + data; data is a
//                                serialized PHP array carrying
//                                site name, slogan, theme, etc.
//                                Common hijack target.
//   node_revision__body          entity_id + body_value; the
//                                actual article body. Scanned for
//                                any pattern in dbMalwarePatterns
//                                with the same external-script
//                                post-filter the WP and Joomla
//                                scanners use.
//   users_field_data             user table; joined with
//   user__roles                  on entity_id = uid. Rows where
//                                roles_target_id = 'administrator'
//                                surface as drupal_admin_injection.
//
// Three new finding categories with CMS-explicit names:
// drupal_settings_injection, drupal_content_injection,
// drupal_admin_injection.

// drupalAdminRoleID is the canonical role identifier for Drupal
// site administrators in vanilla D8+. Operators on hardened
// installs may have renumbered or renamed; v1 narrows to this.
const drupalAdminRoleID = "administrator"

// drupalCreds carries the parsed connection details. Mirrors the
// jConfigCreds shape so existing helpers (runMySQLQuery,
// asWPDBCreds) work uniformly.
type drupalCreds struct {
	// ctx ties every query for this install to the runner's deadline.
	ctx        context.Context
	dbName     string
	dbUser     string
	dbPass     string
	dbHost     string
	path       string
	queryState *dbQueryState
}

func (c drupalCreds) asWPDBCreds() wpDBCreds {
	return wpDBCreds{
		dbName:     c.dbName,
		dbUser:     c.dbUser,
		dbPass:     c.dbPass,
		dbHost:     c.dbHost,
		queryCtx:   c.ctx,
		queryOwner: "db_content_drupal",
		queryState: c.queryState,
	}
}

// CheckDrupalContent discovers Drupal 8+ sites and scans the three
// canonical attacker-touched tables. Mirrors CheckJoomlaContent
// without sharing code -- the credential layout and table set are
// distinct enough that a generic dispatcher would be more
// abstraction than a 4-CMS pipeline calls for.
// scanDrupalInstall scans one discovered install and stamps its findings
// with the owner resolved from the settings path. The display label stays
// as before; an install outside every account root is not stamped.
func scanDrupalInstall(ctx context.Context, path string, store *state.Store) []alert.Finding {
	// public_html is three dirs up from sites/default/settings.php.
	publicHTML := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	matched, err := looksLikeDrupal8Plus(publicHTML)
	if err != nil {
		markCheckIncomplete(ctx, "db_content_drupal")
		return nil
	}
	if !matched {
		return nil
	}
	// /home/<account> is one level above public_html.
	account := extractUser(filepath.Dir(publicHTML))
	creds, err := parseDrupalSettings(ctx, path)
	if err != nil || creds.dbName == "" || creds.dbUser == "" {
		markCheckIncomplete(ctx, "db_content_drupal")
		return nil
	}
	creds.ctx = ctx
	creds.queryState = new(dbQueryState)

	// Record administrators before settings or content limits mark the
	// installation incomplete and prevent baseline updates.
	findings := scanDrupalAdmins(store, account, creds)
	findings = append(findings, scanDrupalConfig(account, creds)...)
	findings = append(findings, scanDrupalContent(account, creds)...)
	if owner, ok := installOwner(path); ok {
		findings = stampTenantIDIfEmpty(findings, owner)
	}
	return findings
}

func CheckDrupalContent(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	return scanCMSInstalls(ctx, cfg, store, "db_content_drupal", scanDrupalInstall,
		"*/public_html/sites/default/settings.php", "*/*/sites/default/settings.php")
}

// The marker distinguishes D8+ from D7 without reading its contents. A
// symlink or special file cannot establish the installation's version.
func looksLikeDrupal8Plus(publicHTML string) (bool, error) {
	marker := filepath.Join(publicHTML, "core", "lib", "Drupal.php")
	info, err := osFS.Lstat(marker)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errNonRegularFile
	}
	return true, nil
}

// parseDrupalSettings returns the default connection of settings.php. Drupal
// includes the file with the folder variables set and $databases empty.
func parseDrupalSettings(ctx context.Context, path string) (drupalCreds, error) {
	creds := drupalCreds{path: path}
	siteDir := filepath.Dir(path)
	root := filepath.Dir(filepath.Dir(siteDir))
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	config, err := evalCMSConfig(ctx, path, cmsconfig.Options{
		Preset: map[string]cmsconfig.Value{"DRUPAL_ROOT": cmsconfig.Path(root)},
		Vars: map[string]cmsconfig.Value{
			"app_root":  cmsconfig.Path(root),
			"site_path": cmsconfig.String("sites/" + filepath.Base(siteDir)),
			"databases": cmsconfig.EmptyArray(),
		},
	})
	if err != nil {
		return creds, err
	}
	field := func(name string) cmsconfig.Value { return config.Var("databases", "default", "default", name) }
	var text configText
	found := drupalCreds{
		path:   path,
		dbName: text.get(field("database"), ""),
		dbUser: text.get(field("username"), ""),
		dbPass: text.get(field("password"), ""),
	}
	// Drupal then connects through the socket and never uses the host. PDO reads
	// a semicolon in the path as the start of another setting.
	if socket := field("unix_socket"); socket.Set() {
		path := text.get(socket, "")
		if !strings.HasPrefix(path, "/") || strings.Contains(path, ";") || strings.TrimSpace(path) != path {
			text.err = cmsconfig.ErrUndecidable
		}
		found.dbHost = "localhost:" + path
	} else {
		found.dbHost = text.unparsedHost(field("host"), field("port"))
	}
	// The queries here use plain table names, and Drupal picks a random one
	// when the connection is a list.
	if text.get(field("prefix"), "") != "" || field("0").Defined() {
		text.err = cmsconfig.ErrUndecidable
	}
	if text.err != nil {
		return creds, text.err
	}
	return found, nil
}

// scanDrupalConfig pulls rows from the config table whose data
// blob matches any malware pattern, then refines via
// classifyMalwareRow (strict / config-storage variant).
func scanDrupalConfig(account string, creds drupalCreds) []alert.Finding {
	// Drupal stores data as a blob, which LIKE compares with its case.
	query := fmt.Sprintf(
		"SELECT name, data FROM config WHERE %s",
		paramsLikeClause("LOWER(CONVERT(data USING latin1))"))
	rows, _ := runCMSQuery(creds.asWPDBCreds(), query)
	var findings []alert.Finding
	for _, row := range rows {
		name, body := splitTabRow(row)
		if name == "" {
			continue
		}
		sev, desc, ok := classifyMalwareRow(mysqlclient.BatchUnescape(body), false)
		if !ok {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: sev,
			Check:    "drupal_settings_injection",
			Message:  fmt.Sprintf("Drupal config injection on %s: %s (%s)", account, name, desc),
			Details:  fmt.Sprintf("Account: %s\nConfig name: %s\nMatch: %s", account, name, desc),
		})
	}
	return findings
}

// scanDrupalContent walks node_revision__body for malware-pattern
// matches in article bodies. The looser post-filter
// (hasMaliciousExternalScriptInPost) applies because article
// content is author-written and may carry pre-TLS-era embeds.
func scanDrupalContent(account string, creds drupalCreds) []alert.Finding {
	query := fmt.Sprintf(
		"SELECT entity_id, body_value FROM node_revision__body WHERE %s",
		paramsLikeClause("body_value"))
	rows, _ := runCMSQuery(creds.asWPDBCreds(), query)
	var findings []alert.Finding
	for _, row := range rows {
		entityID, body := splitTabRow(row)
		if entityID == "" {
			continue
		}
		sev, desc, ok := classifyMalwareRow(mysqlclient.BatchUnescape(body), true)
		if !ok {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: sev,
			Check:    "drupal_content_injection",
			Message:  fmt.Sprintf("Drupal article content injection on %s: node %s (%s)", account, entityID, desc),
			Details:  fmt.Sprintf("Account: %s\nNode entity_id: %s\nMatch: %s", account, entityID, desc),
		})
	}
	return findings
}

// scanDrupalAdmins joins users_field_data with user__roles to
// surface every account in the administrator role. Same Warning
// severity / per-row emission as the Joomla equivalent --
// legitimate site admin shows up here too, so this is operator
// review territory rather than auto-actionable.
//
// users_field_data is multilingual in D8+: a single uid can appear
// once per language code on translated sites. The default_langcode
// = 1 filter keeps each admin to exactly one finding regardless of
// how many translations the site has.
func scanDrupalAdmins(store *state.Store, account string, creds drupalCreds) []alert.Finding {
	query := fmt.Sprintf(
		"SELECT u.uid, u.name, u.mail FROM users_field_data u JOIN user__roles r ON u.uid = r.entity_id WHERE r.roles_target_id = '%s' AND u.default_langcode = 1",
		drupalAdminRoleID)
	rows, complete := runCMSQuery(creds.asWPDBCreds(), query)
	return cmsAdminFindings(store, "drupal", "drupal_admin_injection", account, creds.asWPDBCreds(), rows, complete, func(fields []string) (string, string) {
		return fmt.Sprintf("Drupal administrator account on %s: %s", account, fields[0]),
			fmt.Sprintf("Account: %s\nRow: %s\nReview: confirm this is the legitimate site administrator.", account, strings.Join(fields, "\t"))
	})
}
