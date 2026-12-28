package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// Re-checks for the non-WordPress CMS findings look at every install of the
// account in the layouts the scanner discovers. Each install is queried with its own
// database login and endpoint, the ones the scanner used. Root on the local
// server could read a same-named schema that is not the install's database.

// cmsInstallLoader reads one discovered config path. isInstall is false when
// the path is not that CMS; an error means the install cannot be inspected.
type cmsInstallLoader func(ctx context.Context, path string) (creds wpDBCreds, isInstall bool, err error)

// cmsVerifyInstalls returns every install of the account, one per login and table prefix.
// ok is false when the account has none or any of them cannot be read: the
// re-check then cannot vouch for the account and stays unchecked.
func cmsVerifyInstalls(ctx context.Context, account, rel string, load cmsInstallLoader) ([]wpDBCreds, bool) {
	if ctx.Err() != nil || !validAccountName.MatchString(account) {
		return nil, false
	}
	home := accountHomeDir(account)
	if home == "" {
		return nil, false
	}
	index := lookupCMSInventory(ctx, account)
	// Glob discards filesystem errors, so an inaccessible addon could vanish
	// from the inventory and let a clean site clear its finding.
	entries, err := cmsReadDir(ctx, home, cmsAccountEntryLimit)
	limited := errors.Is(err, io.ErrShortBuffer)
	if err != nil && !limited {
		// A mapped site on another volume can predate the account
		// registry. Only the absent default home may be skipped.
		if !errors.Is(err, os.ErrNotExist) || len(index.roots) == 0 {
			return nil, false
		}
		for _, root := range index.roots {
			if root.home == home {
				return nil, false
			}
		}
	}
	var paths []string
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, false
		}
		root := filepath.Join(home, entry.Name())
		isDir := entry.IsDir()
		if entry.Type()&os.ModeSymlink != 0 {
			info, err := osFS.Stat(root)
			// A link to nothing holds no install; any other error might hide one.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, false
			}
			isDir = info.IsDir()
			if isDir {
				resolved, err := canonicalWPInstallPath(filepath.Join(root, filepath.Base(rel)))
				if err != nil || filepath.Dir(resolved) == home {
					// A link out of the account, such as cPanel's
					// access-logs, matters only if a site is behind it.
					if _, err := osFS.Lstat(filepath.Join(root, rel)); errors.Is(err, os.ErrNotExist) {
						continue
					}
					return nil, false
				}
				root = filepath.Dir(resolved)
			}
		}
		if !isDir {
			continue
		}
		path := filepath.Join(root, rel)
		info, err := cmsMarkerInfo(root, rel)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, false
		}
		paths = append(paths, path)
	}
	markers := []string{rel}
	if rel == "app/etc" {
		markers = cmsMarkers["app"]
	}
	for _, marker := range markers {
		coverage, files := index.discovery(ctx, marker)
		if coverage.incomplete || len(coverage.unread) != 0 {
			return nil, false
		}
		for _, path := range files {
			if rel == "app/etc" {
				path = filepath.Dir(path)
			}
			paths = append(paths, path)
		}
	}
	limited = limited || len(index.base.skipped) != 0
	var installs []wpDBCreds
	type installKey struct {
		login  mysqlclient.Creds
		prefix string
	}
	seen := map[installKey]bool{}
	for _, path := range uniqueStrings(paths) {
		if ctx.Err() != nil {
			return nil, false
		}
		creds, isInstall, err := load(ctx, path)
		if err != nil {
			return nil, false
		}
		if !isInstall {
			continue
		}
		if creds.dbName == "" || creds.dbUser == "" || (creds.tablePrefix != "" && !validTablePrefix.MatchString(creds.tablePrefix)) {
			return nil, false
		}
		// Linked folders can repeat a login. Distinct logins for the same
		// tables can have different permissions and must all work.
		identity := installKey{creds.siteLogin(), creds.tablePrefix}
		if !seen[identity] {
			seen[identity] = true
			creds.queryCtx = ctx
			creds.moreSites = limited
			installs = append(installs, creds)
		}
	}
	return installs, len(installs) > 0 && ctx.Err() == nil
}

// Administrator and PrestaShop findings identify the tables, but not the login.
func cmsVerifyRecordedInstalls(ctx context.Context, discover func(context.Context, string) ([]wpDBCreds, bool), message, details string) ([]wpDBCreds, bool) {
	account := dbFindingAccount(message, details)
	installs, ok := discover(ctx, account)
	if !ok {
		return nil, false
	}
	return recordedDatabaseSites(ctx, installs, account, details, false)
}

// Names and hosts come from the site's configuration. Trimming a field or
// accepting an extra line could point at another site's clean tables. Match
// the whole recorded identity, including the boundary after the host.
func recordedDatabaseSites(ctx context.Context, installs []wpDBCreds, account, details string, acrossHosts bool) ([]wpDBCreds, bool) {
	if strings.Count(details, "\nTable prefix: ") != 1 || strings.Count(details, "\nDatabase host: ") != 1 ||
		strings.Count(details, "\nAccount: ") != 1 {
		return nil, false
	}
	db := detailField(details, "Database")
	prefix := detailField(details, "Table prefix")
	host := detailField(details, "Database host")
	// JSON replaces invalid bytes with the replacement character.
	if strings.ContainsRune(db, utf8.RuneError) || strings.ContainsRune(host, utf8.RuneError) {
		return nil, false
	}
	identity := wpDBCreds{dbName: db}
	matched := false
	for _, served := range []servedState{servedUnknown, servedByPanel, notServed} {
		identity.docrootServed = served
		header := dbContentFindingDetails(identity, prefix, "Database host: "+host, "Account: "+account)
		if strings.HasPrefix(details, header+"\n") {
			matched = true
			break
		}
	}
	if !matched {
		return nil, false
	}
	var matches []wpDBCreds
	for _, creds := range installs {
		if ctx.Err() != nil {
			return nil, false
		}
		if creds.dbName == db && creds.tablePrefix == prefix && (acrossHosts || creds.dbHost == host) {
			creds.moreSites = acrossHosts && creds.moreSites
			matches = append(matches, creds)
		}
	}
	return matches, len(matches) > 0
}

// cmsVerifyEveryInstall re-reads the flagged row in each install and resolves
// only when none still classifies. Settings and content findings of Joomla,
// Drupal, Magento and OpenCart do not record their install, so a clean main
// site must not clear a finding an addon site may have raised. query builds
// the statement for one install's table prefix.
func cmsVerifyEveryInstall(installs []wpDBCreds, inPostContext bool, query func(prefix string) (string, error), args ...any) VerifyResult {
	// Discovery gives every login the same context. Direct callers supplying
	// logins without discovery still get one deadline for the whole set.
	var direct context.Context
	injected := false
	for _, creds := range installs {
		if creds.queryCtx == nil {
			if direct == nil {
				var cancel context.CancelFunc
				direct, cancel = context.WithTimeout(context.Background(), dbVerifyTimeout)
				defer cancel()
			}
			creds.queryCtx = direct
		}
		q, err := query(creds.tablePrefix)
		if err != nil {
			return VerifyResult{Checked: false, Detail: "could not validate the tables from the finding"}
		}
		classify := classifyMalwareRow
		if creds.queryOwner == "db_content_opencart" {
			classify = classifyOpenCartRow
		}
		rows, err := runDBVerifyQueryAs(creds, q, args...)
		if err != nil {
			return dbVerifyQueryError()
		}
		for _, row := range rows {
			if creds.queryCtx.Err() != nil {
				return dbVerifyQueryError()
			}
			if _, _, ok := classify(mysqlclient.BatchUnescape(row), inPostContext); ok {
				injected = true
				break
			}
		}
		if creds.queryCtx.Err() != nil {
			return dbVerifyQueryError()
		}
	}
	if injected {
		return VerifyResult{Checked: true, Resolved: false, Detail: "the flagged row still contains injected content"}
	}
	return dbVerifyResolved(installs, "the flagged row no longer contains injected content")
}

// cmsVerifyNamedRow is cmsVerifyEveryInstall for a settings row that the
// finding identifies by name.
func cmsVerifyNamedRow(installs []wpDBCreds, table, nameCol, valueCol, name string) VerifyResult {
	match, args := findingNameMatch(nameCol, name)
	return cmsVerifyEveryInstall(installs, false, func(prefix string) (string, error) {
		quoted, err := QuoteIdent(prefix + table)
		return fmt.Sprintf("SELECT %s FROM %s WHERE %s", valueCol, quoted, match), err
	}, args...)
}

func drupalVerifyInstall(ctx context.Context, path string) (wpDBCreds, bool, error) {
	// The site root is three folders up from sites/default/settings.php.
	matched, err := looksLikeDrupal8Plus(filepath.Dir(filepath.Dir(filepath.Dir(path))))
	if err != nil || !matched {
		return wpDBCreds{}, false, err
	}
	creds, err := parseDrupalSettings(ctx, path)
	if err != nil {
		return wpDBCreds{}, true, err
	}
	return creds.asWPDBCreds(), true, nil
}

func joomlaVerifyInstall(ctx context.Context, path string) (wpDBCreds, bool, error) {
	matched, err := looksLikeJoomlaConfig(ctx, path)
	if err != nil || !matched {
		return wpDBCreds{}, false, err
	}
	creds, err := parseJConfig(ctx, path)
	if err != nil {
		return wpDBCreds{}, true, err
	}
	return creds.asWPDBCreds(), true, nil
}

// magentoVerifyInstall reads one app/etc folder: env.php (Magento 2) first,
// local.xml (Magento 1) only when env.php does not exist. An unsafe or
// unreadable env.php must not select an older, unrelated database.
func magentoVerifyInstall(ctx context.Context, etcDir string) (wpDBCreds, bool, error) {
	creds, err := parseMagentoM2(ctx, filepath.Join(etcDir, "env.php"))
	if errors.Is(err, os.ErrNotExist) {
		creds, err = parseMagentoM1(ctx, filepath.Join(etcDir, "local.xml"))
		if errors.Is(err, os.ErrNotExist) {
			return wpDBCreds{}, false, nil
		}
	}
	if err != nil {
		return wpDBCreds{}, true, err
	}
	return creds.asWPDBCreds(), true, nil
}

func openCartVerifyInstall(ctx context.Context, path string) (wpDBCreds, bool, error) {
	matched, err := looksLikeOpenCart(ctx, path)
	if err != nil || !matched {
		return wpDBCreds{}, false, err
	}
	creds, err := parseOpenCartConfig(ctx, path)
	if err != nil {
		return wpDBCreds{}, true, err
	}
	return creds.asWPDBCreds(), true, nil
}

// prestashopVerifyInstall reads one config/defines.inc.php marker. Staging and
// backup copies are skipped, as the scanner skips them.
func prestashopVerifyInstall(ctx context.Context, marker string) (wpDBCreds, bool, error) {
	root := prestashopRoot(marker)
	if wpSkipDirNames[strings.ToLower(filepath.Base(root))] {
		return wpDBCreds{}, false, nil
	}
	creds, isShop, err := readPrestaShopCreds(ctx, root)
	if err != nil || !isShop {
		return wpDBCreds{}, isShop, err
	}
	return creds.asWPDBCreds(), true, nil
}

func drupalVerifyInstalls(ctx context.Context, account string) ([]wpDBCreds, bool) {
	return cmsVerifyInstalls(ctx, account, filepath.Join("sites", "default", "settings.php"), drupalVerifyInstall)
}

func joomlaVerifyInstalls(ctx context.Context, account string) ([]wpDBCreds, bool) {
	return cmsVerifyInstalls(ctx, account, "configuration.php", joomlaVerifyInstall)
}

func magentoVerifyInstalls(ctx context.Context, account string) ([]wpDBCreds, bool) {
	return cmsVerifyInstalls(ctx, account, filepath.Join("app", "etc"), magentoVerifyInstall)
}

func openCartVerifyInstalls(ctx context.Context, account string) ([]wpDBCreds, bool) {
	return cmsVerifyInstalls(ctx, account, "config.php", openCartVerifyInstall)
}

func prestashopVerifyInstalls(ctx context.Context, account string) ([]wpDBCreds, bool) {
	return cmsVerifyInstalls(ctx, account, filepath.Join("config", "defines.inc.php"), prestashopVerifyInstall)
}
