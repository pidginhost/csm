package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

// nestedInstallFS serves one nested WordPress install: the glob shapes the
// discovery walks, plus a real file behind the wp-config path.
func nestedInstallFS(t *testing.T, wpConfig, body string) *mockOS {
	t.Helper()
	tmp := filepath.Join(t.TempDir(), "wp-config.php")
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatalf("write wp-config fixture: %v", err)
	}
	return &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/*/wp-config.php" ||
				pattern == "/home/alice/public_html/*/wp-config.php" {
				return []string{wpConfig}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, []string{wpConfig})
		},
		open: func(name string) (*os.File, error) {
			if name != wpConfig {
				return nil, os.ErrNotExist
			}
			return os.Open(tmp)
		},
	}
}

const nestedWPConfigBody = "<?php\n" +
	"define('DB_NAME', 'alice_blog');\n" +
	"define('DB_USER', 'alice');\n" +
	"$table_prefix = 'wp_';\n"

// CHKWEB-04: a finding raised on an install nested under public_html could
// never be re-checked. The verifier could not re-locate the install, so the
// finding stayed unresolved for the life of the site.
func TestFindWPVerifySites_LocatesNestedInstall(t *testing.T) {
	const wpConfig = "/home/alice/public_html/blog/wp-config.php"
	old := osFS
	osFS = nestedInstallFS(t, wpConfig, nestedWPConfigBody)
	t.Cleanup(func() { osFS = old })

	sites, ok := findWPVerifySites(t.Context(), "alice", "alice_blog", "")
	if !ok || len(sites) == 0 {
		t.Fatalf("nested install not locatable: %d sites, ok=%v", len(sites), ok)
	}
}

// The same install must be reachable by the fixer and by the schema lister the
// drop CLI validates operator input against.
func TestFixPaths_LocateNestedInstall(t *testing.T) {
	const wpConfig = "/home/alice/public_html/blog/wp-config.php"
	old := osFS
	osFS = nestedInstallFS(t, wpConfig, nestedWPConfigBody)
	t.Cleanup(func() { osFS = old })

	withSiteLogin(t, nil)
	if creds, _, _ := findCredsForAccount("alice"); creds.dbName != "alice_blog" {
		t.Errorf("findCredsForAccount dbName = %q, want alice_blog", creds.dbName)
	}
	if got, _ := findAccountSchemas("alice"); len(got) != 1 || got[0] != "alice_blog" {
		t.Errorf("findAccountSchemas = %v, want [alice_blog]", got)
	}
}

// The automatic responder resolves credentials by database name; a nested
// install's database was invisible to it.
func TestDBFindingSites_LocatesNestedInstall(t *testing.T) {
	const wpConfig = "/home/alice/public_html/blog/wp-config.php"
	old := osFS
	osFS = nestedInstallFS(t, wpConfig, nestedWPConfigBody)
	t.Cleanup(func() { osFS = old })

	f := alert.Finding{Message: "WordPress siteurl contains malicious code (account: alice)"}
	if sites := dbFindingSites(f, "alice_blog"); len(sites) != 1 || sites[0].dbName != "alice_blog" {
		t.Errorf("sites = %+v, want alice_blog", sites)
	}
}

// The rogue-admin re-check carried its own copy of the old discovery, so a
// nested install's administrator finding could never be resolved either.
func TestFindWPAdminVerifySites_LocatesNestedInstall(t *testing.T) {
	const wpConfig = "/home/alice/public_html/blog/wp-config.php"
	old := osFS
	osFS = nestedInstallFS(t, wpConfig, nestedWPConfigBody)
	t.Cleanup(func() { osFS = old })

	sites, ok := findWPAdminVerifySites(t.Context(), "alice", "alice_blog", "")
	if !ok || len(sites) == 0 {
		t.Fatalf("nested install not locatable: %d sites, ok=%v", len(sites), ok)
	}
}

func TestFindCredsForAccountPrefersPrimaryInstall(t *testing.T) {
	const (
		primary = "/home/alice/public_html/wp-config.php"
		addon   = "/home/alice/aaa.example/wp-config.php"
	)
	files := map[string]string{}
	for path, dbName := range map[string]string{primary: "alice_main", addon: "alice_addon"} {
		fixture := filepath.Join(t.TempDir(), filepath.Base(filepath.Dir(path))+"-wp-config.php")
		body := "<?php\ndefine('DB_NAME', '" + dbName + "');\n$table_prefix = 'wp_';\n"
		if err := os.WriteFile(fixture, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files[path] = fixture
	}

	old := osFS
	osFS = &mockOS{
		readFile: func(name string) ([]byte, error) {
			if name == userdataDomainsPath {
				return []byte("aaa.example: alice==alice==addon==aaa.example==/home/alice/aaa.example\n" +
					"main.example: alice==alice==main==main.example==/home/alice/public_html\n"), nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case "/home/alice/public_html/wp-config.php":
				return []string{primary}, nil
			case "/home/alice/*/wp-config.php":
				return []string{addon, primary}, nil
			default:
				return nil, nil
			}
		},
		stat: func(name string) (os.FileInfo, error) {
			if name == "/home/alice" {
				return accountScanFakeInfo{name: "alice", mode: os.ModeDir | 0o755, isDir: true}, nil
			}
			return nil, os.ErrNotExist
		},
		lstat: func(name string) (os.FileInfo, error) {
			if _, ok := files[name]; ok {
				return fakeFileInfo{name: "wp-config.php"}, nil
			}
			for path := range files {
				if name == filepath.Dir(path) {
					return accountScanFakeInfo{name: filepath.Base(name), mode: os.ModeDir | 0o755, isDir: true}, nil
				}
			}
			return nil, os.ErrNotExist
		},
		open: func(name string) (*os.File, error) {
			fixture, ok := files[name]
			if !ok {
				return nil, os.ErrNotExist
			}
			return os.Open(fixture)
		},
	}
	t.Cleanup(func() { osFS = old })

	withSiteLogin(t, nil)
	creds, _, _ := findCredsForAccount("alice")
	if creds.dbName != "alice_main" {
		t.Fatalf("selected database = %q, want primary install alice_main", creds.dbName)
	}
}

func TestFindCredsForAccountPrefersCanonicalPrimaryInstall(t *testing.T) {
	const (
		primaryAlias  = "/home/alice/public_html/wp-config.php"
		primaryConfig = "/home/alice/sites/main/wp-config.php"
		addon         = "/home/alice/aaa.example/wp-config.php"
	)
	files := map[string]string{}
	for path, dbName := range map[string]string{primaryConfig: "alice_main", addon: "alice_addon"} {
		fixture := filepath.Join(t.TempDir(), dbName+"-wp-config.php")
		body := "<?php\ndefine('DB_NAME', '" + dbName + "');\n$table_prefix = 'wp_';\n"
		if err := os.WriteFile(fixture, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files[path] = fixture
	}

	old := osFS
	osFS = &mockOS{
		readFile: func(name string) ([]byte, error) {
			if name == userdataDomainsPath {
				return []byte("aaa.example: alice==alice==addon==aaa.example==/home/alice/aaa.example\n" +
					"main.example: alice==alice==main==main.example==/home/alice/public_html\n"), nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case "/home/alice/public_html/wp-config.php":
				return []string{primaryAlias}, nil
			case "/home/alice/*/wp-config.php":
				return []string{addon, primaryAlias}, nil
			default:
				return nil, nil
			}
		},
		stat: func(name string) (os.FileInfo, error) {
			if name == "/home/alice" {
				return accountScanFakeInfo{name: "alice", mode: os.ModeDir | 0o755, isDir: true}, nil
			}
			return nil, os.ErrNotExist
		},
		lstat: func(name string) (os.FileInfo, error) {
			switch name {
			case "/home/alice/public_html":
				return accountScanFakeInfo{name: "public_html", mode: os.ModeSymlink | 0o777}, nil
			case "/home/alice/sites", "/home/alice/sites/main", "/home/alice/aaa.example":
				return accountScanFakeInfo{name: filepath.Base(name), mode: os.ModeDir | 0o755, isDir: true}, nil
			case primaryAlias, primaryConfig, addon:
				return fakeFileInfo{name: "wp-config.php"}, nil
			default:
				return nil, os.ErrNotExist
			}
		},
		readlink: func(name string) (string, error) {
			if name == "/home/alice/public_html" {
				return "sites/main", nil
			}
			return "", os.ErrNotExist
		},
		open: func(name string) (*os.File, error) {
			fixture, ok := files[name]
			if !ok {
				return nil, os.ErrNotExist
			}
			return os.Open(fixture)
		},
	}
	t.Cleanup(func() { osFS = old })

	withSiteLogin(t, nil)
	creds, _, _ := findCredsForAccount("alice")
	if creds.dbName != "alice_main" {
		t.Fatalf("selected database = %q, want canonical primary install alice_main", creds.dbName)
	}
}

// Two installs can name one database on different servers. Reading only the
// first one resolved a finding that the other still has.
func TestRecheckReadsEachInstallOfTheDatabase(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	for account, host := range map[string]string{"public_html": "192.0.2.10", "shop": "192.0.2.20"} {
		fixture := filepath.Join(dir, account)
		body := "<?php\ndefine('DB_NAME','alice_wp');\ndefine('DB_USER','u');\ndefine('DB_PASSWORD','p');\ndefine('DB_HOST','" + host + "');\n$table_prefix = 'wp_';\n"
		if err := os.WriteFile(fixture, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files["/home/alice/"+account+"/wp-config.php"] = fixture
	}
	paths := slices.Sorted(maps.Keys(files))
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if strings.Contains(pattern, "/home/alice/") {
				return paths, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) { return mockPathInfo(name, paths) },
		open: func(name string) (*os.File, error) {
			if fixture, ok := files[name]; ok {
				return os.Open(fixture)
			}
			return nil, os.ErrNotExist
		},
	})
	for _, infected := range []string{"192.0.2.10", "192.0.2.20"} {
		mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, query string, _ ...any) ([]string, error) {
			if c.Host != infected {
				return nil, nil
			}
			if strings.Contains(query, "option_value") {
				return []string{`<script src="https://evil.top/x.js"></script>`}, nil
			}
			return []string{"5"}, nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		const message, details = " (account: alice)", "Database: alice_wp\nTable prefix: wp_\n"
		if res := verifyDBOptionsInjection(message, details+"Option: widget_text"); !res.Checked || res.Resolved {
			t.Errorf("option on %s: %+v", infected, res)
		}
		if res := verifyDBRogueAdmin(message, details+"User ID: 5"); !res.Checked || res.Resolved {
			t.Errorf("administrator on %s: %+v", infected, res)
		}
	}
}
