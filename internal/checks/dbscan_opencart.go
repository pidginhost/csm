package checks

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/cmsconfig"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

// OpenCart database content scanner.
//
// Discovery: glob /home/*/public_html/config.php and confirm both
// it AND /home/*/public_html/admin/config.php contain
// `define('DB_DRIVER'`. The admin-side config.php pair is the
// canonical OpenCart marker -- plain PHP sites carry a config.php
// in the document root that's nothing to do with OpenCart.
//
// Credentials use PHP define() constants with OC-specific names:
//
//   DB_HOSTNAME  DB_USERNAME  DB_PASSWORD  DB_DATABASE  DB_PORT  DB_PREFIX
//
// Scanned tables use oc_ when DB_PREFIX is absent and no prefix
// when it is explicitly empty.
//
//   <prefix>setting                  k/v pairs; values are JSON
//                                    blobs. config_url / config_ssl
//                                    are the canonical hijack
//                                    targets for storefront redirect.
//   <prefix>product_description      product description text
//   <prefix>information_description  CMS-managed information pages
//   <prefix>user                     admin/staff accounts.
//                                    Customer accounts live in the
//                                    oc_customer table, not here;
//                                    every oc_user row is admin-shaped.
//
// Three new finding categories:
// opencart_settings_injection, opencart_content_injection,
// opencart_admin_injection.

type opencartCreds struct {
	// ctx ties every query for this install to the runner's deadline.
	ctx        context.Context
	dbName     string
	dbUser     string
	dbPass     string
	dbHost     string
	dbPrefix   string
	path       string
	queryState *dbQueryState
}

func (c opencartCreds) asWPDBCreds() wpDBCreds {
	return wpDBCreds{
		dbName:      c.dbName,
		dbUser:      c.dbUser,
		dbPass:      c.dbPass,
		dbHost:      c.dbHost,
		tablePrefix: c.dbPrefix,
		queryCtx:    c.ctx,
		queryOwner:  "db_content_opencart",
		queryState:  c.queryState,
	}
}

// CheckOpenCartContent discovers OpenCart installs and scans the
// four canonical attacker-touched tables. Mirrors the other CMS
// scanners; the discovery and credentials parsing are the only
// OC-specific bits.
// scanOpenCartInstall scans one discovered install and stamps its findings
// with the owner resolved from the configuration path. The display label
// stays as before; an install outside every account root is not stamped.
func scanOpenCartInstall(ctx context.Context, path string, store *state.Store) []alert.Finding {
	matched, err := looksLikeOpenCart(ctx, path)
	if err != nil {
		markCheckIncomplete(ctx, "db_content_opencart")
		return nil
	}
	if !matched {
		return nil
	}
	account := extractUser(filepath.Dir(path))
	creds, err := parseOpenCartConfig(ctx, path)
	if err != nil || creds.dbName == "" || creds.dbUser == "" {
		markCheckIncomplete(ctx, "db_content_opencart")
		return nil
	}
	creds.ctx = ctx
	creds.queryState = new(dbQueryState)

	// Record administrators before settings or content limits mark the
	// installation incomplete and prevent baseline updates.
	findings := scanOpenCartAdmins(store, account, creds)
	findings = append(findings, scanOpenCartSettings(account, creds)...)
	findings = append(findings, scanOpenCartContentTable(account, creds, "product_description", "description")...)
	findings = append(findings, scanOpenCartContentTable(account, creds, "information_description", "description")...)
	if owner, ok := installOwner(path); ok {
		findings = stampTenantIDIfEmpty(findings, owner)
	}
	return findings
}

func CheckOpenCartContent(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	return scanCMSInstalls(ctx, cfg, store, "db_content_opencart", scanOpenCartInstall,
		"*/public_html/config.php", "*/*/config.php")
}

// looksLikeOpenCart confirms both config.php files exist and both
// reference DB_DRIVER. The admin-side file is what distinguishes
// OpenCart from arbitrary PHP sites that happen to ship a
// config.php at the document root.
func looksLikeOpenCart(ctx context.Context, rootConfig string) (bool, error) {
	matched, err := configContainsDBDriver(ctx, rootConfig)
	if err != nil || !matched {
		return false, err
	}
	adminConfig := filepath.Join(filepath.Dir(rootConfig), "admin", "config.php")
	matched, err = configContainsDBDriver(ctx, adminConfig)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return matched, err
}

func configContainsDBDriver(ctx context.Context, path string) (bool, error) {
	data, err := readCMSConfig(ctx, path)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(data), "DB_DRIVER"), nil
}

// parseOpenCartConfig returns the login config.php defines.
func parseOpenCartConfig(ctx context.Context, path string) (opencartCreds, error) {
	config, err := evalCMSConfig(ctx, path, cmsconfig.Options{
		Consts: []string{"DB_DRIVER", "DB_HOSTNAME", "DB_USERNAME", "DB_PASSWORD", "DB_DATABASE", "DB_PORT", "DB_PREFIX"},
	})
	if err != nil {
		return opencartCreds{path: path}, err
	}
	var text configText
	host := text.get(config.Const("DB_HOSTNAME"), "")
	// With ext/mysql the port or socket is part of the server argument.
	// Appending DB_PORT again would turn that argument into a different host.
	_, _, portErr := net.SplitHostPort(host)
	embedded := portErr == nil || strings.Contains(host, ":/")
	if !embedded || !strings.EqualFold(text.get(config.Const("DB_DRIVER"), ""), "mysql") {
		host = text.unparsedHost(config.Const("DB_HOSTNAME"), config.Const("DB_PORT"))
	}
	creds := opencartCreds{
		path:     path,
		dbHost:   host,
		dbUser:   text.get(config.Const("DB_USERNAME"), ""),
		dbPass:   text.get(config.Const("DB_PASSWORD"), ""),
		dbName:   text.get(config.Const("DB_DATABASE"), ""),
		dbPrefix: text.prefix(config.Const("DB_PREFIX"), "oc_"),
	}
	if text.err != nil {
		return opencartCreds{path: path}, text.err
	}
	return creds, nil
}

// openCartRows runs query with a filter for column, which the admin panel fills
// with HTML-encoded text. A direct write can spell any character of a pattern
// as a numeric reference. Plain matches, which language limits, encoded matches
// and rows that only Go can judge each have the row limit to themselves.
func openCartRows(creds opencartCreds, query, language, column string) []string {
	tokens := make([]string, len(dbMalwarePatterns))
	for i, p := range dbMalwarePatterns {
		tokens[i] = fmt.Sprintf("%s REGEXP '%s'", column, openCartEncodedToken(p.candidateToken()))
	}
	// MySQL 8 fails the whole query when a regular expression takes too long on
	// one value. The one for all patterns needs short values, and the one that
	// finds a letter or sign in a reference needs few references.
	zeros := fmt.Sprintf("(%[1]s LIKE '%%&#00000000%%' OR %[1]s LIKE '%%&#x00000000%%')", column)
	many := fmt.Sprintf("CHAR_LENGTH(%[1]s) - CHAR_LENGTH(REPLACE(%[1]s, '&#', '')) > 20000", column)
	letter := column + " REGEXP '&#(0{0,8}([4-9][0-9]|1[0-2][0-9])|[xX]0{0,8}(2[89a-fA-F]|[3-7][0-9a-fA-F]));'"
	var rows []string
	for _, filter := range []string{
		language + paramsLikeClause(column),
		fmt.Sprintf("%[1]s LIKE '%%&lt;script%%' OR %[1]s LIKE '%%&#%%' AND CHAR_LENGTH(%[1]s) <= 30000 AND NOT %[2]s AND %[3]s AND (%[4]s)",
			column, zeros, letter, strings.Join(tokens, " OR ")),
		fmt.Sprintf("%[1]s LIKE '%%&#%%' AND (%[2]s OR CHAR_LENGTH(%[1]s) > 30000 AND (%[3]s OR %[4]s))",
			column, zeros, many, letter),
	} {
		found, _ := runCMSQuery(creds.asWPDBCreds(), query+" WHERE "+filter)
		rows = append(rows, found...)
	}
	return uniqueStrings(rows)
}

// openCartEncodedToken is a regular expression for token with any of its
// characters written as a reference that OpenCart decodes. The column's
// collation ignores case.
func openCartEncodedToken(token string) string {
	var re strings.Builder
	for _, c := range strings.ToLower(token) {
		named := ""
		if c == '<' {
			named = "|&lt;"
		}
		upper := unicode.ToUpper(c)
		fmt.Fprintf(&re, "([%c]%s|&#(0{0,8}(%d|%d)|[xX]0{0,8}(%x|%x));)", c, named, c, upper, c, upper)
	}
	return re.String()
}

// classifyOpenCartRow is classifyMalwareRow for the stored text and for the
// page OpenCart makes of it. It decodes once, as OpenCart does: a tag encoded
// twice is shown as text.
func classifyOpenCartRow(body string, inPostContext bool) (alert.Severity, string, bool) {
	sev, desc, ok := classifyMalwareRow(body, inPostContext)
	if page := html.UnescapeString(body); page != body {
		if pageSev, pageDesc, found := classifyMalwareRow(page, inPostContext); found && (!ok || pageSev > sev) {
			return pageSev, pageDesc, true
		}
	}
	return sev, desc, ok
}

// scanOpenCartSettings walks oc_setting k/v rows. The value column
// is a JSON-serialized blob; same external-script post-filter as
// the other CMS settings scanners (strict variant -- this is
// config storage, not author-written content).
func scanOpenCartSettings(account string, creds opencartCreds) []alert.Finding {
	query := fmt.Sprintf("SELECT `key`, value FROM %ssetting", creds.dbPrefix)
	var findings []alert.Finding
	for _, row := range openCartRows(creds, query, "", "value") {
		key, body := splitTabRow(row)
		if key == "" {
			continue
		}
		sev, desc, ok := classifyOpenCartRow(mysqlclient.BatchUnescape(body), false)
		if !ok {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: sev,
			Check:    "opencart_settings_injection",
			Message:  fmt.Sprintf("OpenCart settings injection on %s: %s (%s)", account, key, desc),
			Details:  fmt.Sprintf("Account: %s\nSetting key: %s\nMatch: %s", account, key, desc),
		})
	}
	return findings
}

// scanOpenCartContentTable walks one of the description tables
// (product_description, information_description). Both have an id
// column and a description column; the id-column name varies but
// the schema is consistent enough that we accept it as a parameter.
//
// Looser post-filter (hasMaliciousExternalScriptInPost) because
// these tables carry author-written content.
//
// Both description tables carry one row per language per product
// or page. Without filtering, a multilingual storefront emits N
// findings per malware-injected row (one per installed language).
// language_id = 1 is English / the vanilla default; non-English
// monolingual sites and genuine multilingual coverage need a
// follow-up that reads config_language_id from oc_setting first.
func scanOpenCartContentTable(account string, creds opencartCreds, table, valueCol string) []alert.Finding {
	idCol := "product_id"
	if table == "information_description" {
		idCol = "information_id"
	}
	query := fmt.Sprintf("SELECT %s, %s FROM %s%s", idCol, valueCol, creds.dbPrefix, table)
	var findings []alert.Finding
	for _, row := range openCartRows(creds, query, "language_id = 1 AND ", valueCol) {
		id, body := splitTabRow(row)
		if id == "" {
			continue
		}
		sev, desc, ok := classifyOpenCartRow(mysqlclient.BatchUnescape(body), true)
		if !ok {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: sev,
			Check:    "opencart_content_injection",
			Message:  fmt.Sprintf("OpenCart content injection on %s: %s id=%s (%s)", account, table, id, desc),
			Details:  fmt.Sprintf("Account: %s\nTable: %s\nRow id: %s\nMatch: %s", account, table, id, desc),
		})
	}
	return findings
}

// scanOpenCartAdmins enumerates the oc_user table (admins/staff,
// not customers -- customers live in oc_customer). Same Warning
// per row as the other CMS adapters.
func scanOpenCartAdmins(store *state.Store, account string, creds opencartCreds) []alert.Finding {
	query := fmt.Sprintf(
		"SELECT user_id, username, email FROM %suser",
		creds.dbPrefix)
	rows, complete := runCMSQuery(creds.asWPDBCreds(), query)
	return cmsAdminFindings(store, "opencart", "opencart_admin_injection", account, creds.asWPDBCreds(), rows, complete, func(fields []string) (string, string) {
		return fmt.Sprintf("OpenCart admin account on %s: user_id=%s", account, fields[0]),
			fmt.Sprintf("Account: %s\nRow: %s\nReview: confirm this is the legitimate site administrator.", account, strings.Join(fields, "\t"))
	})
}
