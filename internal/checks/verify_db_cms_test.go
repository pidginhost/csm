package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// cmsVerifyOS stubs osFS for the non-WordPress CMS DB re-checks: ReadFile serves
// canned config files and Lstat answers the Drupal core marker probe.
type cmsVerifyOS struct {
	mockOS
	files  map[string]string
	statOK map[string]bool
	// unreadable makes every file under this path prefix fail to read.
	unreadable string
}

func (m *cmsVerifyOS) ReadFile(name string) ([]byte, error) {
	if m.unreadable != "" && strings.HasPrefix(name, m.unreadable) {
		return nil, os.ErrPermission
	}
	if c, ok := m.files[name]; ok {
		return []byte(c), nil
	}
	return nil, os.ErrNotExist
}

func (m *cmsVerifyOS) Lstat(name string) (os.FileInfo, error) {
	return m.Stat(name)
}

func (m *cmsVerifyOS) Stat(name string) (os.FileInfo, error) {
	var paths []string
	for path := range m.files {
		paths = append(paths, path)
	}
	for path := range m.statOK {
		paths = append(paths, path)
	}
	return mockPathInfo(name, paths)
}

func (m *cmsVerifyOS) ReadDir(name string) ([]os.DirEntry, error) {
	paths, err := m.Glob(filepath.Join(name, "*"))
	if err != nil {
		return nil, err
	}
	var entries []os.DirEntry
	for _, path := range paths {
		info, err := m.Stat(path)
		if err != nil {
			return nil, err
		}
		entries = append(entries, fakeDirEntry{fi: info})
	}
	return entries, nil
}

// Glob matches the canned files and every directory above them, as the
// account-wide re-check discovery expects of a real filesystem.
func (m *cmsVerifyOS) Glob(pattern string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for name := range m.files {
		for p := name; p != "/" && p != "."; p = filepath.Dir(p) {
			if ok, _ := filepath.Match(pattern, p); ok && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func withCMSVerifyOS(t *testing.T, files map[string]string, statOK map[string]bool) {
	t.Helper()
	withCMSConfigOS(t, &cmsVerifyOS{files: files, statOK: statOK})
}

const drupalSettings = `<?php
$databases['default']['default'] = array('database' => 'drupal_db', 'username' => 'du', 'password' => 'p', 'host' => 'localhost');
`

const joomlaConfig = `<?php class JConfig {
public $host = 'localhost';
public $user = 'ju';
public $password = 'p';
public $db = 'joomla_db';
public $dbprefix = 'jos_';
}`

const magentoEnv = `<?php return ['db' => ['connection' => ['default' => ['host' => 'localhost', 'username' => 'mu', 'password' => 'p', 'dbname' => 'magento_db', 'table_prefix' => '']]]];`

const opencartConfig = `<?php
define('DB_DRIVER', 'mysqli');
define('DB_HOSTNAME', 'localhost');
define('DB_USERNAME', 'ou');
define('DB_PASSWORD', 'p');
define('DB_DATABASE', 'oc_db');
define('DB_PREFIX', 'oc_');
`

func drupalFiles() (map[string]string, map[string]bool) {
	// Two composite literals in a single return statement indent differently
	// under Go 1.26 and Go 1.27 gofmt. Naming them keeps the file stable
	// across the toolchain CI uses and the one developers run locally.
	files := map[string]string{
		"/home/bob/public_html/sites/default/settings.php": drupalSettings,
	}
	statOK := map[string]bool{
		"/home/bob/public_html/core/lib/Drupal.php": true,
	}
	return files, statOK
}

func joomlaFiles() map[string]string {
	return map[string]string{"/home/bob/public_html/configuration.php": joomlaConfig}
}

func magentoFiles() map[string]string {
	return map[string]string{"/home/bob/public_html/app/etc/env.php": magentoEnv}
}

func opencartFiles() map[string]string {
	return map[string]string{
		"/home/bob/public_html/config.php":       opencartConfig,
		"/home/bob/public_html/admin/config.php": opencartConfig,
	}
}

// cmsCase is one table-driven CMS verifier scenario.
type cmsCase struct {
	name    string
	verify  func(message, details string) VerifyResult
	message string
	details string
	schema  string
	query   func(*testing.T, func(string, string, ...any) ([]string, error))
}

func runCMSResolvedUnresolved(t *testing.T, setup func(t *testing.T), c cmsCase) {
	t.Helper()
	withQuery := c.query
	if withQuery == nil {
		// CMS re-checks query with each install's own login.
		withQuery = withPSVerifyQuery
	}
	t.Run(c.name+"/resolved", func(t *testing.T) {
		setup(t)
		withQuery(t, func(schema, query string, _ ...any) ([]string, error) {
			if c.schema != "" && schema != c.schema {
				t.Errorf("schema = %q, want %q", schema, c.schema)
			}
			return nil, nil // row gone
		})
		res := c.verify(c.message, c.details)
		if !res.Checked || !res.Resolved {
			t.Errorf("want checked+resolved, got %+v", res)
		}
	})
	t.Run(c.name+"/unresolved", func(t *testing.T) {
		setup(t)
		withQuery(t, func(_, query string, _ ...any) ([]string, error) {
			return []string{"bad eval(base64_decode($x))"}, nil
		})
		res := c.verify(c.message, c.details)
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})
	t.Run(c.name+"/query-error-not-checked", func(t *testing.T) {
		setup(t)
		withQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return nil, context.DeadlineExceeded
		})
		res := c.verify(c.message, c.details)
		if res.Checked {
			t.Errorf("query error must not be checked, got %+v", res)
		}
	})
}

func TestVerifyDrupalInjection(t *testing.T) {
	setup := func(t *testing.T) {
		f, s := drupalFiles()
		withCMSVerifyOS(t, f, s)
	}
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "settings",
		verify:  verifyDrupalSettingsInjection,
		message: "Drupal config injection on bob: system.site (eval)",
		details: "Account: bob\nConfig name: system.site\nMatch: eval",
		schema:  "drupal_db",
	})
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "content",
		verify:  verifyDrupalContentInjection,
		message: "Drupal article content injection on bob: node 42 (eval)",
		details: "Account: bob\nNode entity_id: 42\nMatch: eval",
		schema:  "drupal_db",
	})
}

func TestVerifyJoomlaInjection(t *testing.T) {
	setup := func(t *testing.T) { withCMSVerifyOS(t, joomlaFiles(), nil) }
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "extensions",
		verify:  verifyJoomlaExtensionsInjection,
		message: "Joomla extension params injection on bob: com_foo (eval)",
		details: "Account: bob\nExtension: com_foo\nMatch: eval",
		schema:  "joomla_db",
	})
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "content",
		verify:  verifyJoomlaContentInjection,
		message: "Joomla article content injection on bob: id=7 title=\"x\" (eval)",
		details: "Account: bob\nArticle ID: 7\nTitle: x\nMatch: eval",
		schema:  "joomla_db",
	})
}

func TestVerifyMagentoInjection(t *testing.T) {
	setup := func(t *testing.T) { withCMSVerifyOS(t, magentoFiles(), nil) }
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "settings",
		verify:  verifyMagentoSettingsInjection,
		message: "Magento M2 settings injection on bob: web/unsecure/base_url (eval)",
		details: "Account: bob\nConfig path: web/unsecure/base_url\nMatch: eval",
		schema:  "magento_db",
	})
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "content",
		verify:  verifyMagentoContentInjection,
		message: "Magento M2 content injection on bob: cms_block id=3 (eval)",
		details: "Account: bob\nTable: cms_block\nRow id: 3\nMatch: eval",
		schema:  "magento_db",
	})
}

func TestVerifyOpenCartInjection(t *testing.T) {
	setup := func(t *testing.T) { withCMSVerifyOS(t, opencartFiles(), nil) }
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "settings",
		verify:  verifyOpenCartSettingsInjection,
		message: "OpenCart settings injection on bob: config_url (eval)",
		details: "Account: bob\nSetting key: config_url\nMatch: eval",
		schema:  "oc_db",
	})
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "content",
		verify:  verifyOpenCartContentInjection,
		message: "OpenCart content injection on bob: product_description id=9 (eval)",
		details: "Account: bob\nTable: product_description\nRow id: 9\nMatch: eval",
		schema:  "oc_db",
	})
}

func TestVerifyCMSNotLocatable(t *testing.T) {
	// No config files present -> cannot discover -> Checked:false, never resolved.
	withCMSVerifyOS(t, map[string]string{}, nil)
	mysqlclient.SetRootQueryForTest(func(_ context.Context, _, _ string, _ ...any) ([]string, error) {
		t.Fatal("query must not run without discovery")
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
	withPSVerifyQuery(t, func(string, string, ...any) ([]string, error) {
		t.Fatal("query must not run without discovery")
		return nil, nil
	})
	res := verifyJoomlaContentInjection(
		"Joomla article content injection on bob: id=7",
		"Account: bob\nArticle ID: 7")
	if res.Checked {
		t.Errorf("missing discovery must not be checked, got %+v", res)
	}
}

func TestVerifyMagentoContentRejectsUnknownTable(t *testing.T) {
	withCMSVerifyOS(t, magentoFiles(), nil)
	res := verifyMagentoContentInjection(
		"Magento content injection on bob",
		"Account: bob\nTable: evil_table\nRow id: 3")
	if res.Checked {
		t.Errorf("unknown table must not be checked, got %+v", res)
	}
}

func prestashopVerifyFiles() map[string]string {
	return prestashopInstallFiles("/home/bob/public_html", "ps_")
}

func TestVerifyPrestaShopInjection(t *testing.T) {
	setup := func(t *testing.T) { withCMSVerifyOS(t, prestashopVerifyFiles(), nil) }
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "settings",
		verify:  verifyPrestaShopSettingsInjection,
		message: "PrestaShop settings injection on bob: PS_HEAD_JS (eval)",
		details: psVerifyDetails("Account: bob\nSetting key: PS_HEAD_JS\nSetting id: 12\nMatch: eval"),
		schema:  "shop_db",
		query:   withPSVerifyQuery,
	})
	runCMSResolvedUnresolved(t, setup, cmsCase{
		name:    "content",
		verify:  verifyPrestaShopContentInjection,
		message: "PrestaShop content injection on bob: product_lang id=42 (eval)",
		details: psVerifyDetails("Account: bob\nTable: product_lang\nRow id: 42\nMatch: eval"),
		schema:  "shop_db",
		query:   withPSVerifyQuery,
	})
}

func TestVerifyPrestaShopContentQueriesEveryColumn(t *testing.T) {
	withCMSVerifyOS(t, prestashopVerifyFiles(), nil)
	var query string
	var args []any
	withPSVerifyQuery(t, func(_, q string, a ...any) ([]string, error) {
		query, args = q, a
		return nil, nil
	})
	res := verifyPrestaShopContentInjection("", psVerifyDetails("Account: bob\nTable: product_lang\nRow id: 42"))
	if !res.Checked || !strings.Contains(query, "description_short") || !strings.Contains(query, "UNION ALL") || fmt.Sprint(args) != "[42 42]" {
		t.Fatalf("result %+v, query %q, args %v", res, query, args)
	}
}

func TestVerifyPrestaShopRejectsUnknownTable(t *testing.T) {
	withCMSVerifyOS(t, prestashopVerifyFiles(), nil)
	withPSVerifyQuery(t, func(string, string, ...any) ([]string, error) {
		t.Fatal("unknown table reached a query")
		return nil, nil
	})
	if res := verifyPrestaShopContentInjection("", psVerifyDetails("Account: bob\nTable: employee\nRow id: 42")); res.Checked {
		t.Fatalf("unknown table checked: %+v", res)
	}
}

func TestVerifyPrestaShopSuperAdminResolvesOnDemotion(t *testing.T) {
	withCMSVerifyOS(t, prestashopVerifyFiles(), nil)
	details := psVerifyDetails("Account: bob\nRow: 9\t1\tx@example.test\nEvent: promoted to SuperAdmin")
	var rows []string
	withPSVerifyQuery(t, func(_, q string, _ ...any) ([]string, error) {
		if !strings.Contains(q, "id_profile = 1") {
			t.Errorf("SuperAdmin re-check ignores the profile: %s", q)
		}
		return rows, nil
	})
	if res := verifyPrestaShopAdminInjection("", details); !res.Checked || !res.Resolved {
		t.Fatalf("demoted SuperAdmin = %+v, want resolved", res)
	}
	rows = []string{"9"}
	if res := verifyPrestaShopAdminInjection("", details); !res.Checked || res.Resolved {
		t.Fatalf("remaining SuperAdmin = %+v, want unresolved", res)
	}
}

func TestVerifyPrestaShopNewEmployeeIgnoresProfile(t *testing.T) {
	withCMSVerifyOS(t, prestashopVerifyFiles(), nil)
	withPSVerifyQuery(t, func(_, q string, _ ...any) ([]string, error) {
		if strings.Contains(q, "id_profile") {
			t.Errorf("new-employee re-check filters on profile: %s", q)
		}
		return nil, nil
	})
	if res := verifyPrestaShopAdminInjection("", psVerifyDetails("Account: bob\nRow: 9\t4\tx@example.test")); !res.Checked || !res.Resolved {
		t.Fatalf("result %+v", res)
	}
}

func TestVerifyPrestaShopUnprefixedInstall(t *testing.T) {
	withCMSVerifyOS(t, prestashopInstallFiles("/home/bob/public_html", ""), nil)
	var query string
	withPSVerifyQuery(t, func(_, q string, _ ...any) ([]string, error) {
		query = q
		return nil, nil
	})
	res := verifyPrestaShopSettingsInjection("", strings.Replace(psVerifyDetails("Account: bob\nSetting key: PS_X\nSetting id: 12"), "Table prefix: ps_", "Table prefix: ", 1))
	if !res.Checked || !strings.Contains(query, "`configuration`") {
		t.Fatalf("unprefixed re-check = %+v, query %q", res, query)
	}
}

func TestVerifyPrestaShopDecodesBatchRows(t *testing.T) {
	withCMSVerifyOS(t, prestashopVerifyFiles(), nil)
	withPSVerifyQuery(t, func(string, string, ...any) ([]string, error) {
		return []string{`<script src\t="https://192.0.2.40/fixture-loader.js"></script>`}, nil
	})
	if res := verifyPrestaShopContentInjection("", psVerifyDetails("Account: bob\nTable: cms_lang\nRow id: 42")); !res.Checked || res.Resolved {
		t.Fatalf("batch-escaped injection = %+v, want unresolved", res)
	}
}

func TestVerifyCMSSettingsUnescapeNames(t *testing.T) {
	payload := `<script src="https://loader.example.tk/a.js"></script>`
	verify := map[string]func(string, string) VerifyResult{
		"drupal": verifyDrupalSettingsInjection, "joomla": verifyJoomlaExtensionsInjection,
		"magento": verifyMagentoSettingsInjection, "opencart": verifyOpenCartSettingsInjection}
	scan := map[string]func() string{
		"drupal":   func() string { return scanDrupalConfig("alice", drupalCreds{dbName: "d"})[0].Details },
		"joomla":   func() string { return scanJoomlaExtensions("alice", jConfigCreds{dbName: "d"}, "jos_")[0].Details },
		"magento":  func() string { return scanMagentoSettings("alice", magentoCreds{dbName: "d"})[0].Details },
		"opencart": func() string { return scanOpenCartSettings("alice", opencartCreds{dbName: "d"})[0].Details },
	}
	rows := []struct {
		label, stored, escaped string
		gone                   bool // the row was deleted since the scan
	}{
		{"backslash", `Vendor\Plugin`, `Vendor\\Plugin`, false},
		{"outer space", " lead", " lead", false},
		{"deleted", `Vendor\Plugin`, `Vendor\\Plugin`, true},
	}
	for name := range verify {
		for _, row := range rows {
			t.Run(name+"/"+row.label, func(t *testing.T) {
				withCapturedQueries(t, func(string) []string { return []string{row.escaped + "\t" + payload} })
				details := scan[name]()
				root := t.TempDir()
				withAccountHomeRoots(t, root)
				writeCMSVerifyInstall(t, root, name)
				mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, args ...any) ([]string, error) {
					if row.gone || args[0] != strings.TrimSpace(row.stored) {
						return nil, nil
					}
					// Outer spaces are gone from the finding. A clean row of
					// the plain name must not answer for the flagged one.
					rows := []string{"a clean row"}
					if args[0] == row.stored || strings.Contains(query, "LOCATE(?, ") && len(args) == 2 && args[1] == "lead" {
						rows = append(rows, payload)
					}
					return rows, nil
				})
				t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
				if res := verify[name]("", details); !res.Checked || res.Resolved != row.gone {
					t.Fatalf("re-check = %+v, want resolved %t", res, row.gone)
				}
			})
		}
	}
}

func writeCMSVerifyInstall(t *testing.T, root, name string) {
	t.Helper()
	files := map[string]map[string]string{
		"drupal":   {"sites/default/settings.php": canonicalDrupalSettings(), "core/lib/Drupal.php": "<?php"},
		"joomla":   {"configuration.php": canonicalJConfigBody("jos_")},
		"magento":  {"app/etc/env.php": canonicalM2EnvPHP()},
		"opencart": {"config.php": canonicalOpenCartConfig(), "admin/config.php": canonicalOpenCartConfig()},
	}[name]
	for rel, body := range files {
		p := filepath.Join(root, "alice", "public_html", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The re-check has to read OpenCart rows the way the scan does, or it clears
// the scan's findings at once. No other CMS decodes them.
func TestVerifyOpenCartEncodedLoader(t *testing.T) {
	root := t.TempDir()
	withAccountHomeRoots(t, root)
	writeCMSVerifyInstall(t, root, "opencart")
	writeCMSVerifyInstall(t, root, "drupal")
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		// The scan reports a page in any language.
		if strings.Contains(query, "language_id") {
			return nil, nil
		}
		return []string{openCartEncodedLoader}, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	for name, tc := range map[string]struct {
		got      VerifyResult
		resolved bool
	}{
		"setting":        {verifyOpenCartSettingsInjection("", "Account: alice\nSetting key: config_x"), false},
		"description":    {verifyOpenCartContentInjection("", "Account: alice\nTable: product_description\nRow id: 42"), false},
		"Drupal setting": {verifyDrupalSettingsInjection("", "Account: alice\nConfig name: x"), true},
	} {
		if !tc.got.Checked || tc.got.Resolved != tc.resolved {
			t.Errorf("%s re-check = %+v, want resolved %t", name, tc.got, tc.resolved)
		}
	}
}
