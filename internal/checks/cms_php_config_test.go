package checks

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/cmsconfig"
)

func writeConfigTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		name := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
			t.Fatal(err)
		}
	}
	return root
}

const realLogin = "define('DB_NAME','real');define('DB_USER','u');define('DB_PASSWORD','p');define('DB_HOST','localhost');$table_prefix='real_';\n"

// A site owner must not be able to point CSM at another database than the one
// the site uses.
func TestWPConfigIgnoresDecoys(t *testing.T) {
	const decoy = "define('DB_NAME','decoy');define('DB_USER','decoy');define('DB_PASSWORD','decoy');define('DB_HOST','192.0.2.1');"
	want := wpDBCreds{dbName: "real", dbUser: "u", dbPass: "p", dbHost: "localhost", tablePrefix: "real_"}
	for name, src := range map[string]string{
		"defined again":  "<?php " + realLogin + decoy,
		"commented":      "<?php " + realLogin + "/*\n" + decoy + "\n$table_prefix='decoy_';\n*/",
		"dead branch":    "<?php if (false) {\n" + decoy + "\n}\n" + realLogin,
		"after loading":  "<?php " + realLogin + "require_once ABSPATH . 'wp-settings.php';\n$table_prefix='decoy_';\ndefine('MULTISITE', true);",
		"constant first": "<?php const DB_NAME='real', DB_USER='u', DB_PASSWORD='p', DB_HOST='localhost'; $table_prefix='real_';\n" + decoy,
	} {
		path := filepath.Join(writeConfigTree(t, map[string]string{"wp-config.php": src, "wp-settings.php": "<?php"}), "wp-config.php")
		if got, err := readWPConfigCreds(path); err != nil || got != want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestWPConfigDefineForms(t *testing.T) {
	for src, want := range map[string]string{
		`define( 'DB_NAME', 'wordpress_db' );`:      "wordpress_db",
		`define('DB_NAME', 'single_quoted');`:       "single_quoted",
		`define("DB_NAME", "double_quoted");`:       "double_quoted",
		`define( 'DB_NAME' ,   'spacey'   );`:       "spacey",
		`define('OTHER', 'x');`:                     "",
		"// define('DB_NAME', 'commented')":         "",
		"# define('DB_NAME', 'commented')":          "",
		"/* define('DB_NAME', 'commented') */":      "",
		"$a = 1; // define('DB_NAME', 'commented')": "",
	} {
		path := filepath.Join(writeConfigTree(t, map[string]string{"wp-config.php": "<?php\n" + src}), "wp-config.php")
		if got, err := readWPConfigCreds(path); err != nil || got.dbName != want {
			t.Errorf("%s: %q, %v, want %q", src, got.dbName, err, want)
		}
	}
}

func TestWPConfigThatDependsOnTheRequest(t *testing.T) {
	for name, src := range map[string]string{
		"host":         "<?php if ($_SERVER['HTTP_HOST']==='a') { define('DB_NAME','x'); }" + realLogin,
		"environment":  "<?php define('DB_PASSWORD', getenv('P'));" + realLogin,
		"unknown code": "<?php load_site_settings();" + realLogin,
		"prefix":       "<?php " + realLogin + "$table_prefix = $_ENV['PREFIX'];",
		"empty prefix": "<?php " + realLogin + "$table_prefix = '';",
		"multisite":    "<?php " + realLogin + "define('MULTISITE', getenv('M'));",
	} {
		path := filepath.Join(writeConfigTree(t, map[string]string{"wp-config.php": src}), "wp-config.php")
		if _, err := readWPConfigCreds(path); !errors.Is(err, cmsconfig.ErrUndecidable) {
			t.Errorf("%s: err = %v", name, err)
		}
		if got := parseWPConfig(path); got != (wpDBCreds{}) {
			t.Errorf("%s: a caller that acts on the database got %+v", name, got)
		}
	}
}

func TestWPConfigMultisite(t *testing.T) {
	for src, want := range map[string]bool{
		"":                                      false,
		"define('MULTISITE', true);":            true,
		"define( \"MULTISITE\", TRUE ); // net": true,
		"define('MULTISITE',true);":             true,
		"define(\"MULTISITE\",true);":           true,
		"define(\"WP_ALLOW_MULTISITE\",true);":  false,
		"/* define( 'MULTISITE', true ); */":    false,
		"define('OTHER', true);":                false,
		"define('MULTISITE', 1);":               true,
		"define('MULTISITE', false);":           false,
		"define('MULTISITE', false); define('SUBDOMAIN_INSTALL', true);": false,
		"define('SUBDOMAIN_INSTALL', false);":                            true,
		"define('WP_ALLOW_MULTISITE', true);":                            false,
		"# define('MULTISITE', true);":                                   false,
		"/*\ndefine('MULTISITE', true);\n*/":                             false,
	} {
		path := filepath.Join(writeConfigTree(t, map[string]string{"wp-config.php": "<?php " + realLogin + src}), "wp-config.php")
		if got, err := readWPConfigCreds(path); err != nil || got.multisite != want {
			t.Errorf("%q: multisite = %v, err = %v", src, got.multisite, err)
		}
	}
}

// WordPress may live in a folder below its wp-config.php.
func TestWPConfigAboveWordPress(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"wp-config.php":      "<?php " + realLogin + "if (!defined('ABSPATH')) { define('ABSPATH', __DIR__.'/wp/'); }\nrequire_once ABSPATH.'wp-settings.php';\n$table_prefix='decoy_';",
		"wp/wp-settings.php": "<?php",
	})
	if got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php")); err != nil || got.tablePrefix != "real_" {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestConfigIncludes(t *testing.T) {
	const include = "<?php if (file_exists(__DIR__.'/conf/local.php')) { include __DIR__.'/conf/local.php'; }\n"
	const decoyRest = "define('DB_NAME','decoy');define('DB_USER','decoy');define('DB_PASSWORD','decoy');define('DB_HOST','decoy');$table_prefix='real_';"
	setup := func(t *testing.T) (root, local string) {
		root = writeConfigTree(t, map[string]string{"site/wp-config.php": include + decoyRest, "site/conf/local.php": "<?php " + realLogin, "other/local.php": "<?php " + realLogin})
		return root, filepath.Join(root, "site/conf/local.php")
	}
	read := func(root string) (wpDBCreds, error) {
		return readWPConfigCreds(filepath.Join(root, "site/wp-config.php"))
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Run("followed", func(t *testing.T) {
		root, _ := setup(t)
		if got, err := read(root); err != nil || got.dbName != "real" {
			t.Errorf("%+v, %v", got, err)
		}
	})
	t.Run("missing", func(t *testing.T) {
		root, local := setup(t)
		must(t, os.Remove(local))
		if got, err := read(root); err != nil || got.dbName != "decoy" {
			t.Errorf("%+v, %v", got, err)
		}
	})
	t.Run("missing folder", func(t *testing.T) {
		root, local := setup(t)
		must(t, os.RemoveAll(filepath.Dir(local)))
		if got, err := read(root); err != nil || got.dbName != "decoy" {
			t.Errorf("%+v, %v", got, err)
		}
	})
	t.Run("site reached through a link", func(t *testing.T) {
		root, _ := setup(t)
		must(t, os.Symlink(filepath.Join(root, "site"), filepath.Join(root, "link")))
		if got, err := readWPConfigCreds(filepath.Join(root, "link/wp-config.php")); err != nil || got.dbName != "real" {
			t.Errorf("%+v, %v", got, err)
		}
	})
	// CSM reads as root. What PHP may be unable to open cannot be followed.
	for name, change := range map[string]func(t *testing.T, root, local string){
		"file PHP cannot read":    func(t *testing.T, _, local string) { must(t, os.Chmod(local, 0o000)) },
		"file only its owner can": func(t *testing.T, _, local string) { must(t, os.Chmod(local, 0o600)) },
		"folder PHP cannot enter": func(t *testing.T, _, local string) {
			must(t, os.Chmod(filepath.Dir(local), 0o600))
			t.Cleanup(func() { _ = os.Chmod(filepath.Dir(local), 0o700) })
		},
		"linked file": func(t *testing.T, root, local string) {
			must(t, os.Remove(local))
			must(t, os.Symlink(filepath.Join(root, "other/local.php"), local))
		},
		"linked folder": func(t *testing.T, root, local string) {
			must(t, os.RemoveAll(filepath.Dir(local)))
			must(t, os.Symlink(filepath.Join(root, "other"), filepath.Dir(local)))
		},
		"folder in place of the file": func(t *testing.T, _, local string) {
			must(t, os.Remove(local))
			must(t, os.Mkdir(local, 0o755)) // #nosec G301 -- a site folder PHP can read.
		},
		"file too large": func(t *testing.T, _, local string) { must(t, os.Truncate(local, maxCMSConfigBytes+1)) },
	} {
		t.Run(name, func(t *testing.T) {
			root, local := setup(t)
			change(t, root, local)
			if got, err := read(root); !errors.Is(err, cmsconfig.ErrUndecidable) {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
	t.Run("private site", func(t *testing.T) {
		root, local := setup(t)
		must(t, os.Chmod(local, 0o600))
		must(t, os.Chmod(filepath.Join(root, "site/wp-config.php"), 0o600))
		if got, err := read(root); err != nil || got.dbName != "real" {
			t.Errorf("both files private to the owner: %+v, %v", got, err)
		}
	})
}

func TestOtherCMSConfigsIgnoreDecoys(t *testing.T) {
	ctx := context.Background()
	type login struct{ name, user, pass, host, prefix string }
	want := login{"real", "u", "p", "db.example", "real_"}
	const parameters = "return array('parameters'=>array('database_host'=>'db.example','database_name'=>'real','database_user'=>'u','database_password'=>'p','database_prefix'=>'real_'));"
	readers := map[string]struct {
		file string
		read func(path string) (login, error)
	}{
		"opencart": {"config.php", func(path string) (login, error) {
			c, err := parseOpenCartConfig(ctx, path)
			return login{c.dbName, c.dbUser, c.dbPass, c.dbHost, c.dbPrefix}, err
		}},
		"prestashop": {"settings.inc.php", func(path string) (login, error) {
			c, err := parsePrestaShopSettingsInc(ctx, path)
			return login{c.dbName, c.dbUser, c.dbPass, c.dbHost, c.dbPrefix}, err
		}},
		"prestashop17": {"parameters.php", func(path string) (login, error) {
			c, err := parsePrestaShopParameters(ctx, path)
			if err != nil {
				err = cmsconfig.ErrUndecidable // This format has a stricter reader of its own.
			}
			return login{c.dbName, c.dbUser, c.dbPass, c.dbHost, c.dbPrefix}, err
		}},
		"drupal": {"sites/default/settings.php", func(path string) (login, error) {
			c, err := parseDrupalSettings(ctx, path)
			return login{c.dbName, c.dbUser, c.dbPass, c.dbHost, "real_"}, err
		}},
		"magento": {"env.php", func(path string) (login, error) {
			c, err := parseMagentoM2(ctx, path)
			return login{c.dbName, c.dbUser, c.dbPass, c.dbHost, c.dbPrefix}, err
		}},
		"joomla": {"configuration.php", func(path string) (login, error) {
			c, err := parseJConfig(ctx, path)
			return login{c.dbName, c.dbUser, c.dbPass, c.dbHost, c.dbPrefix}, err
		}},
	}
	oc := "define('DB_HOSTNAME','db.example');define('DB_USERNAME','u');define('DB_PASSWORD','p');define('DB_DATABASE','real');define('DB_PREFIX','real_');"
	ps := "define('_DB_SERVER_','db.example');define('_DB_USER_','u');define('_DB_PASSWD_','p');define('_DB_NAME_','real');define('_DB_PREFIX_','real_');"
	const conn = "array('database'=>'real','username'=>'u','password'=>'p','host'=>'db.example','driver'=>'mysql')"
	dr := "$databases['default']['default'] = " + conn + ";\n"
	const mg = "'dbname'=>'real','username'=>'u','password'=>'p','host'=>'db.example'"
	const jm = "public $db='real';public $user='u';public $password='p';public $host='db.example';public $dbprefix='real_';"
	decoy := strings.NewReplacer("real", "decoy", "'u'", "'decoy'", "'p'", "'decoy'")
	for _, tc := range []struct {
		cms, name, src string
		undecidable    bool
	}{
		{"opencart", "plain", oc, false},
		{"opencart", "invalid prefix", strings.Replace(oc, "real_", "bad prefix", 1), true},
		{"joomla", "invalid prefix", "class JConfig { " + strings.Replace(jm, "real_", "bad prefix", 1) + " }", true},
		{"magento", "invalid prefix", "return ['db'=>['connection'=>['default'=>[" + mg + "]],'table_prefix'=>'bad prefix']];", true},
		{"opencart", "comment", oc + "\n/*\n" + decoy.Replace(oc) + "\n*/", false},
		{"opencart", "defined again", oc + "\n" + decoy.Replace(oc), false},
		{"opencart", "environment", "define('DB_DATABASE',getenv('X'));" + oc, true},
		{"prestashop", "comment", ps + "\n/*\n" + decoy.Replace(ps) + "\n*/", false},
		{"prestashop", "defined again", ps + "\n" + decoy.Replace(ps), false},
		{"prestashop17", "comment", "/*\n" + decoy.Replace(parameters) + "\n*/\n" + parameters, false},
		{"prestashop17", "dead branch", "if (false) {\n" + decoy.Replace(parameters) + "\n}\n" + parameters, true},
		{"prestashop17", "changed later", strings.Replace(parameters, "return", "$p =", 1) + "$p['parameters']['database_name']='x'; return $p;", true},
		{"drupal", "comment", "/*\n" + decoy.Replace(dr) + "*/\n" + dr, false},
		{"drupal", "earlier value", decoy.Replace(dr) + dr, false},
		{"drupal", "other connection", decoy.Replace(strings.Replace(dr, "['default']", "['old']", 1)) + dr, false},
		{"drupal", "whole variable", "$databases = array('old'=>array('default'=>" + decoy.Replace(conn) + "),'default'=>array('default'=>" + conn + "));", false},
		{"drupal", "table prefix", dr + "$databases['default']['default']['prefix']='x_';", true},
		{"drupal", "random replica", dr + "$databases['default']['default'][]=" + decoy.Replace(conn) + ";", true},
		{"drupal", "local file", decoy.Replace(dr) + "if (file_exists($app_root.'/'.$site_path.'/settings.local.php')) { include $app_root.'/'.$site_path.'/settings.local.php'; }", false},
		{"magento", "foreign section", "return ['cache'=>['host'=>'decoy','password'=>'decoy'],'db'=>['connection'=>['indexer'=>[" + decoy.Replace(mg) + "],'default'=>[" + mg + "]],'table_prefix'=>'real_']];", false},
		{"magento", "comment", "return ['db'=>[/* 'table_prefix'=>'decoy_','connection'=>['default'=>[" + decoy.Replace(mg) + "]], */'connection'=>['default'=>[" + mg + "]],'table_prefix'=>'real_']];", false},
		{"magento", "own connection name", "return ['db'=>['connection'=>['x'=>[" + mg + "],'default'=>[" + decoy.Replace(mg) + "]],'table_prefix'=>'real_'],'resource'=>['default_setup'=>['connection'=>'x']]];", true},
		{"magento", "stock resource", "return ['db'=>['connection'=>['default'=>[" + mg + "]],'table_prefix'=>'real_'],'resource'=>['default_setup'=>['connection'=>'default']]];", false},
		{"joomla", "comment", "class JConfig {\n" + jm + "\n/*\n" + decoy.Replace(jm) + "\n*/\n}", false},
		{"joomla", "other class", "class JConfig { " + jm + " }\nclass Old {\n" + decoy.Replace(strings.ReplaceAll(jm, ";", ";\n")) + "\n}", false},
		{"joomla", "constructor", "class JConfig { " + decoy.Replace(jm) + " function __construct() { $this->db='real'; } }", true},
	} {
		t.Run(tc.cms+"/"+tc.name, func(t *testing.T) {
			r := readers[tc.cms]
			root := writeConfigTree(t, map[string]string{r.file: "<?php\n" + tc.src, "sites/default/settings.local.php": "<?php " + dr})
			got, err := r.read(filepath.Join(root, r.file))
			if tc.undecidable {
				if !errors.Is(err, cmsconfig.ErrUndecidable) {
					t.Errorf("%+v, %v", got, err)
				}
				return
			}
			if err != nil || got != want {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
}

// PHP reaches the server on the port the file names, not on the usual one.
func TestCMSConfigPort(t *testing.T) {
	ctx := context.Background()
	oc := func(extra string) string {
		return "<?php define('DB_USERNAME','u');define('DB_DATABASE','d');" + extra
	}
	for src, want := range map[string]string{
		oc("define('DB_HOSTNAME','db.example');define('DB_PORT','3307');"): "db.example:3307",
		oc("define('DB_HOSTNAME','db.example');define('DB_PORT','3306');"): "db.example:3306",
		oc("define('DB_HOSTNAME','db.example');define('DB_PORT','');"):     "db.example",
		oc("define('DB_HOSTNAME','localhost');define('DB_PORT','3307');"):  "localhost",
		oc(""): "localhost",
	} {
		path := filepath.Join(writeConfigTree(t, map[string]string{"config.php": src}), "config.php")
		if got, err := parseOpenCartConfig(ctx, path); err != nil || got.dbHost != want {
			t.Errorf("%s: host %q, err %v, want %q", src, got.dbHost, err, want)
		}
	}
	path := filepath.Join(writeConfigTree(t, map[string]string{"settings.php": "<?php $databases['default']['default']=['database'=>'d','username'=>'u','host'=>'db.example','port'=>3307];"}), "settings.php")
	if got, err := parseDrupalSettings(ctx, path); err != nil || got.dbHost != "db.example:3307" {
		t.Errorf("drupal: %q, %v", got.dbHost, err)
	}
}

func TestUndecidableConfigIsReportedAsSuch(t *testing.T) {
	coverage := &dbScanCoverage{discovered: 1}
	coverage.record(configReadReason(cmsconfig.ErrUndecidable), "/home/alice/public_html/wp-config.php")
	coverage.record(configReadReason(os.ErrPermission), "/home/bob/public_html/wp-config.php")
	for _, want := range []string{"undecidable_config=1 (example: /home/alice/", "unreadable_config=1 (example: /home/bob/"} {
		if !strings.Contains(coverage.summary(), want) {
			t.Errorf("no %q in %q", want, coverage.summary())
		}
	}
	// The account decides what its file says, so it cannot freeze a check.
	if tenantReadFailed(cmsconfig.ErrUndecidable) {
		t.Error("an undecidable file counts as a failed scan")
	}
}

// Cleanup and object drop run as root. A main site CSM cannot follow must not
// send them to the database of another site of the account.
func TestDatabaseActionsRefuseUndecidableConfig(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	write := func(rel, body string) {
		t.Helper()
		name := filepath.Join(home, rel, "wp-config.php")
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { // #nosec G301 -- a site folder PHP can read.
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("<?php "+body), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
			t.Fatal(err)
		}
	}
	other := strings.ReplaceAll(realLogin, "'real'", "'other'")
	write("shop", other)
	withAccountHomeRoots(t, root)
	withMockCmd(t, &mockCmd{run: func(name string, args ...string) ([]byte, error) {
		t.Errorf("ran %s %v", name, args)
		return nil, nil
	}})

	write("public_html", realLogin)
	if creds, _, _ := findCredsForAccount("alice"); creds.dbName != "real" {
		t.Fatalf("main site: %+v", creds)
	}
	write("public_html", "site_boot();"+realLogin)
	if creds, prefix, _ := findCredsForAccount("alice"); creds != (wpDBCreds{}) || prefix != "" {
		t.Errorf("cleanup went to %q", creds.dbName)
	}
	if res := DBCleanOption("alice", "home", false); res.Success || !strings.Contains(res.Message, "No WordPress database found") {
		t.Errorf("%+v", res)
	}
	if got, _ := findAccountSchemas("alice"); len(got) != 1 || got[0] != "other" {
		t.Errorf("databases: %v", got)
	}
	if res := DBDropObject("alice", "real", "trigger", "x", false); res.Success || !strings.Contains(res.Message, "not one of the databases") {
		t.Errorf("%+v", res)
	}
	for name, body := range map[string]string{
		"missing database": "$table_prefix='wp_';",
		"invalid prefix":   realLogin + "$table_prefix='bad prefix';",
		"oversized":        realLogin + strings.Repeat(" ", maxCMSConfigBytes),
	} {
		write("public_html", body)
		if creds, prefix, _ := findCredsForAccount("alice"); creds != (wpDBCreds{}) || prefix != "" {
			t.Errorf("%s: cleanup went to %q", name, creds.dbName)
		}
	}
}

type changingConfigOS struct {
	realOS
	target string
	change func()
}

func (o *changingConfigOS) Lstat(name string) (os.FileInfo, error) {
	info, err := o.realOS.Lstat(name)
	if name == o.target && o.change != nil {
		o.change()
		o.change = nil
	}
	return info, err
}

func TestCMSIncludePathChanges(t *testing.T) {
	for _, change := range []string{"remove", "replace", "rewrite", "replace config", "remove parent", "replace parent", "create after miss", "config removed on miss"} {
		t.Run(change, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"config.php": "<?php", "conf/local.php": "<?php return 1;", "other.php": "<?php return 2;",
			})
			file := filepath.Join(root, "conf/local.php")
			parent := filepath.Dir(file)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			o := &changingConfigOS{target: file}
			switch change {
			case "remove":
				o.change = func() { must(os.Remove(file)) }
			case "replace":
				o.change = func() { must(os.Rename(filepath.Join(root, "other.php"), file)) }
			case "rewrite":
				o.change = func() { must(os.WriteFile(file, []byte("<?php return 222;"), 0o600)) }
			case "replace config":
				o.change = func() { must(os.Rename(filepath.Join(root, "other.php"), filepath.Join(root, "config.php"))) }
			case "config removed on miss":
				must(os.Remove(file))
				o.change = func() { must(os.Remove(filepath.Join(root, "config.php"))) }
			case "remove parent", "replace parent":
				o.target = parent
				o.change = func() {
					must(os.Rename(parent, parent+".old"))
					if change == "replace parent" {
						must(os.Mkdir(parent, 0o700))
					}
				}
			case "create after miss":
				must(os.Remove(file))
				o.change = func() { must(os.Rename(filepath.Join(root, "other.php"), file)) }
			}
			withMockOS(t, o)
			data, err := readCMSInclude(context.Background(), filepath.Join(root, "config.php"), file)
			if o.change != nil || data != nil || err == nil || errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("changed include returned %d bytes, %v", len(data), err)
			}
		})
	}
}

func TestCMSIncludeUnresolvedParent(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"config.php": "<?php", "local.php": "<?php return 1;"})
	config := filepath.Join(root, "config.php")
	for _, path := range []string{"/absent/../local.php", "/config.php/../local.php"} {
		_, err := readCMSInclude(context.Background(), config, root+path)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: PHP can normalize the path before inclusion, got %v", path, err)
		}
	}
}

func TestCMSConfigExplicitNull(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"wp-config.php": "<?php " + realLogin + "$table_prefix=null;",
		"network.php":   "<?php " + realLogin + "define('MULTISITE',null); define('SUNRISE',true);",
		"legacy.php":    "<?php " + realLogin + "define('VHOST',null);",
		"config.php":    "<?php define('DB_PREFIX',null);",
	})
	if _, err := readWPConfigCreds(filepath.Join(root, "wp-config.php")); !errors.Is(err, cmsconfig.ErrUndecidable) {
		t.Errorf("null WordPress prefix: %v", err)
	}
	for name, want := range map[string]bool{"network.php": false, "legacy.php": true} {
		got, err := readWPConfigCreds(filepath.Join(root, name))
		if err != nil || got.multisite != want {
			t.Errorf("%s: multisite = %v, %v", name, got.multisite, err)
		}
	}
	c, err := parseOpenCartConfig(context.Background(), filepath.Join(root, "config.php"))
	if err != nil || c.dbPrefix != "" {
		t.Errorf("null prefix = %q, %v", c.dbPrefix, err)
	}
}

func TestDrupalStartsWithEmptyDatabases(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"settings.php": `<?php
if (isset($databases)) {
	$databases['default']['default'] = ['database'=>'first'];
} else {
	$databases['default']['default'] = ['database'=>'second'];
}`})
	c, err := parseDrupalSettings(context.Background(), filepath.Join(root, "settings.php"))
	if err != nil || c.dbName != "first" {
		t.Errorf("database = %q, %v", c.dbName, err)
	}
}

func TestMagentoUndecidableConfigDoesNotSelectLegacyDatabase(t *testing.T) {
	withCMSConfigOS(t, &fakeMagentoOS{
		m1Body: canonicalM1XML(),
		m2Body: strings.Replace(canonicalM2EnvPHP(), "'magento2_db'", "getenv('DATABASE')", 1),
	})
	withMockCmd(t, &mockCmd{runWithEnv: func(string, []string, ...string) ([]byte, error) {
		t.Error("queried a database despite the undecidable Magento 2 configuration")
		return nil, nil
	}})
	CheckMagentoContent(context.Background(), nil, nil)
}

func TestWPConfigOptionalSiblingAboveWordPress(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"wp-config.php":      "<?php $table_prefix='early_'; @include __DIR__.'/wp-settings.php'; " + realLogin + "require ABSPATH.'wp-settings.php';",
		"wp/wp-settings.php": "<?php",
	})
	creds, err := readWPConfigCreds(filepath.Join(root, "wp-config.php"))
	if err != nil || creds.dbName != "real" || creds.tablePrefix != "real_" {
		t.Errorf("optional include stopped the config before WordPress loaded: %v", err)
	}
}

type changedParentOS struct {
	realOS
	target string
}

func (o changedParentOS) Lstat(name string) (os.FileInfo, error) {
	if name == o.target {
		// Its parent was a directory in the immediately preceding lookup.
		return nil, syscall.ENOTDIR
	}
	return o.realOS.Lstat(name)
}

func TestCMSIncludeParentNoLongerDirectory(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"config.php": "<?php"})
	file := filepath.Join(root, "local.php")
	withMockOS(t, changedParentOS{target: file})
	_, err := readCMSInclude(context.Background(), filepath.Join(root, "config.php"), file)
	if !errors.Is(err, errFileChanged) {
		t.Errorf("inconsistent path lookup: %v", err)
	}
}

func TestCMSIncludeOverlongPath(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"config.php": "<?php", "local.php": "<?php"})
	for _, leaf := range []string{"local.php", "absent.php"} {
		data, err := readCMSInclude(context.Background(), filepath.Join(root, "config.php"), root+strings.Repeat("/", 4096)+leaf)
		if data != nil || err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("overlong path to %s returned %d bytes, %v", leaf, len(data), err)
		}
	}
}

// WordPress does not load what is no readable file, so a name that only looks
// like it must not end the configuration early.
func TestWPConfigBesideSomethingLikeWordPress(t *testing.T) {
	src := "<?php $table_prefix='decoy_'; @include __DIR__.'/wp-settings.php';\n" + realLogin + "require ABSPATH.'wp-settings.php';"
	for name, place := range map[string]func(path string) error{
		"dangling link": func(path string) error { return os.Symlink("absent.php", path) },
		"link":          func(path string) error { return os.Symlink("wp/wp-settings.php", path) },
		"folder":        func(path string) error { return os.Mkdir(path, 0o755) }, // #nosec G301 -- a site folder PHP can read.
		"unreadable":    func(path string) error { return os.WriteFile(path, []byte("<?php"), 0o200) },
	} {
		root := writeConfigTree(t, map[string]string{"wp-config.php": src, "wp/wp-settings.php": "<?php"})
		if err := place(filepath.Join(root, "wp-settings.php")); err != nil {
			t.Fatal(err)
		}
		if got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php")); !errors.Is(err, cmsconfig.ErrUndecidable) {
			t.Errorf("%s: prefix %q, %v", name, got.tablePrefix, err)
		}
	}
}

// PHP can have its own /tmp or run in a cage, so what CSM sees outside the
// account's folder says nothing about what PHP sees.
func TestConfigIncludesOutsideTheAccount(t *testing.T) {
	outside := filepath.Dir(t.TempDir())
	for name, test := range map[string]string{
		"missing file":     "file_exists('/csm-absent/real.php')",
		"present file":     "file_exists('/etc/passwd')",
		"missing include":  "(@include '/csm-absent/real.php') === 1",
		"above the folder": "file_exists(__DIR__.'/../../../../../../../../etc/passwd')",
		"parent by name":   "file_exists('" + outside + "/../../../csm-absent/real.php')",
	} {
		root := writeConfigTree(t, map[string]string{"wp-config.php": "<?php if (" + test + ") { define('DB_NAME','one'); }" + realLogin})
		if got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php")); !errors.Is(err, cmsconfig.ErrUndecidable) {
			t.Errorf("%s: database %q, %v", name, got.dbName, err)
		}
	}
}

// PHP loads a file once whatever name reaches it. Run as root, the link below
// belongs to root like a linked /home.
func TestConfigIncludeOnceThroughLink(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"site/c.php": "<?php $table_prefix .= 'x';"})
	if err := os.Symlink("site", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "site/wp-config.php")
	src := "<?php " + realLogin + "include_once __DIR__.'/c.php'; include_once '" + root + "/link/c.php';"
	if err := os.WriteFile(config, []byte(src), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
		t.Fatal(err)
	}
	if got, err := readWPConfigCreds(config); !errors.Is(err, cmsconfig.ErrUndecidable) {
		t.Errorf("prefix %q, %v", got.tablePrefix, err)
	}
}

// Sites keep writing caches, logs and uploads beside their configuration.
func TestCMSConfigReadSurvivesUnrelatedFiles(t *testing.T) {
	for _, missing := range []bool{false, true} {
		root := writeConfigTree(t, map[string]string{
			"site/wp-config.php":   "<?php\n@include __DIR__ . '/conf/local.php';\n" + strings.TrimPrefix(databaseCoverageConfig("site_wp"), "<?php"),
			"site/wp-settings.php": "<?php",
			"site/conf/local.php":  "<?php define('DB_NAME','local_wp');",
			"site/old.log":         "x",
		})
		site := filepath.Join(root, "site")
		target := filepath.Join(site, "conf/local.php")
		want := "local_wp"
		if missing {
			want = "site_wp"
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
		}
		busy := false
		withMockOS(t, &changingConfigOS{target: target, change: func() {
			busy = true
			for _, dir := range []string{root, site, filepath.Join(site, "conf")} {
				if err := os.MkdirAll(filepath.Join(dir, "cache"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "new.log"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Remove(filepath.Join(site, "old.log")); err != nil {
				t.Fatal(err)
			}
		}})
		got, err := readWPConfigCreds(filepath.Join(site, "wp-config.php"))
		if !busy {
			t.Fatal("no file changed during the read")
		}
		if err != nil || got.dbName != want {
			t.Errorf("include missing=%t: database %q, %v, want %q", missing, got.dbName, err, want)
		}
	}
}

type ownedInfo struct {
	os.FileInfo
	stat     syscall.Stat_t
	modified time.Time
}

func (i ownedInfo) Sys() any           { return &i.stat }
func (i ownedInfo) Size() int64        { return i.stat.Size }
func (i ownedInfo) ModTime() time.Time { return i.modified }

func TestCMSIncludeFolderInodeReused(t *testing.T) {
	for _, name := range []string{"existing.php", "missing.php"} {
		t.Run(name, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"config.php":        "<?php",
				"conf/existing.php": "<?php return 1;",
				"next/" + name:      "<?php return 2;",
			})
			dir := filepath.Join(root, "conf")
			var snapshot cmsSnapshot
			data, err := snapshot.readInclude(t.Context(), filepath.Join(root, "config.php"), filepath.Join(dir, name))
			if name == "existing.php" {
				if err != nil || string(data) != "<?php return 1;" {
					t.Fatalf("initial include: %q, %v", data, err)
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("initial lookup: %v", err)
			}
			if err = os.Rename(dir, dir+".old"); err != nil {
				t.Fatal(err)
			}
			if err = os.Rename(filepath.Join(root, "next"), dir); err != nil {
				t.Fatal(err)
			}
			// Simulate inode reuse without depending on the filesystem's allocator.
			info, err := os.Lstat(dir)
			if err != nil {
				t.Fatal(err)
			}
			before := snapshot.seen[dir]
			now := ownedInfo{info, *info.Sys().(*syscall.Stat_t), info.ModTime()}
			now.stat.Ino = before.Sys().(*syscall.Stat_t).Ino
			if !sameCMSEntry(before, now) {
				t.Fatal("folder comparison must not account for the changed include")
			}
			withMockOS(t, &mockOS{lstat: func(path string) (os.FileInfo, error) {
				if path == dir {
					return now, nil
				}
				return os.Lstat(path)
			}})
			if err := snapshot.verify(); !errors.Is(err, errFileChanged) {
				t.Fatalf("missed changed include under reused folder inode: %v", err)
			}
		})
	}
}

// Who may enter a folder decides which files PHP reads.
func TestCMSFolderChangesThatMatter(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"dir/file": "x", "other/file": "x"})
	info := func(name string) os.FileInfo {
		t.Helper()
		got, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := info("dir")
	original := ownedInfo{before, *before.Sys().(*syscall.Stat_t), before.ModTime()}
	busy := original
	busy.modified = busy.modified.Add(time.Second)
	setStatChangeTime(&busy.stat, busy.modified)
	busy.stat.Size += 4096
	busy.stat.Nlink++
	if !sameCMSEntry(before, busy) {
		t.Error("new entries in a folder count as another folder")
	}
	owner, group := original, original
	owner.stat.Uid++
	group.stat.Gid++
	if sameCMSEntry(before, owner) || sameCMSEntry(before, group) {
		t.Error("missed a new owner")
	}
	if sameCMSEntry(before, info("other")) || sameCMSEntry(before, info("dir/file")) {
		t.Error("missed a replaced folder")
	}
	if err := os.Chmod(filepath.Join(root, "dir"), 0o711); err != nil {
		t.Fatal(err)
	}
	if sameCMSEntry(before, info("dir")) {
		t.Error("missed a new mode")
	}
}
