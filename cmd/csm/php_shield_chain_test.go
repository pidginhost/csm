package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/phpshield"
)

// The Shield loads a listed plugin prelude after its own checks, for the
// scripts the prelude's own setting would have reached, and never lets a
// missing or broken list or prelude break the request.
func TestShieldChainsListedPrelude(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; behavioral shield check requires it")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	// Outside /tmp and /var/tmp, which the shield blocks by default.
	base, err := os.MkdirTemp(".", "shieldchain")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	if base, err = filepath.Abs(base); err != nil {
		t.Fatal(err)
	}
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	bootstrap := filepath.Join(base, "bootstrap.php")
	if err := os.WriteFile(bootstrap, []byte(`<?php
$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
$_SERVER['REQUEST_URI'] = '/shield-test';
$_SERVER['HTTP_USER_AGENT'] = 'shield-test';
$_SERVER['DOCUMENT_ROOT'] = getenv('CSM_SHIELD_TEST_DOCROOT');
require getenv('CSM_SHIELD_TEST_FILE');
`), 0o644); err != nil {
		t.Fatal(err)
	}

	const prelude = "<?php echo \"PRELUDE\\n\";"
	// Wordfence's wizard writes an include_once of the previous prepend
	// value into its own prelude.
	const wordfenceStyle = "<?php include_once getenv('CSM_SHIELD_TEST_FILE'); echo \"PRELUDE\\n\";"
	cases := []struct {
		name, script, entryDir, kind, preludeBody string
		chained, blocked                          bool
	}{
		{name: "closest", script: "public_html/blog/index.php", entryDir: "public_html/blog", kind: phpshield.PreludeKindUserINI, preludeBody: prelude, chained: true},
		{name: "apache_module", script: "public_html/blog/index.php", entryDir: "public_html", kind: phpshield.PreludeKindHtaccess, preludeBody: prelude, chained: true},
		{name: "apache_module_ini_only", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "broken_plugin", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: "<?php throw new Exception('plugin failed');"},
		{name: "replaced_plugin", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "plugin_file_scope", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: "<?php if (__FILE__ === getenv('CSM_SHIELD_TEST_DOCROOT') . '/wordfence-waf.php') echo \"PRELUDE\\n\";", chained: true},
		{name: "chained", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude, chained: true},
		{name: "subdirectory", script: "public_html/blog/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude, chained: true},
		{name: "prelude_includes_shield", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: wordfenceStyle, chained: true},
		{name: "sibling_prefix", script: "public_html2/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "user_ini_above_docroot", script: "public_html/index.php", entryDir: ".", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "htaccess_above_docroot", script: "public_html/index.php", entryDir: ".", kind: phpshield.PreludeKindHtaccess, preludeBody: prelude, chained: true},
		{name: "missing_prelude", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI},
		{name: "symlinked_prelude", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "corrupt_list", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "writable_list", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "ip_allowlisted", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude, chained: true},
		{name: "denied_upload", script: "public_html/wp-content/uploads/x.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude, blocked: true},
		{name: "development_server", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		// A host may disable the file and stream functions the chain uses.
		{name: "disabled_functions", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
		{name: "cli", script: "public_html/index.php", entryDir: "public_html", kind: phpshield.PreludeKindUserINI, preludeBody: prelude},
	}
	shields := map[string]string{"deployed": shieldContent, "reference": string(reference)}
	for shieldName, shieldBody := range shields {
		for _, s := range []string{"'" + phpshield.PreludeListPath + "'", "(PHP_SAPI === 'cli')"} {
			if !strings.Contains(shieldBody, s) {
				t.Fatalf("%s shield lacks %s", shieldName, s)
			}
		}
		for _, tc := range cases {
			t.Run(shieldName+"/"+tc.name, func(t *testing.T) {
				dir := filepath.Join(base, shieldName, tc.name)
				home := filepath.Join(dir, "home", "alice")
				docroot := filepath.Join(home, "public_html")
				listDir := filepath.Join(dir, "shield")
				list := filepath.Join(listDir, "preludes.json")
				preludePath := filepath.Join(docroot, "wordfence-waf.php")
				script := filepath.Join(home, tc.script)
				for _, d := range []string{docroot, filepath.Dir(script)} {
					if err := os.MkdirAll(d, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(script, []byte("<?php echo defined('CSM_SHIELD_VERSION') ? 'SCRIPT' : 'PLAIN';"), 0o644); err != nil {
					t.Fatal(err)
				}
				if tc.preludeBody != "" {
					target := preludePath
					if tc.name == "symlinked_prelude" {
						target = filepath.Join(home, "real-prelude.php")
						if err := os.Symlink(target, preludePath); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(target, []byte(tc.preludeBody), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				entry := phpshield.PreludeEntry{Dir: filepath.Clean(filepath.Join(home, tc.entryDir)), Prelude: preludePath, Kind: tc.kind}
				entry.FileID = "missing"
				if info, err := os.Lstat(preludePath); err == nil {
					entry.FileID = phpshield.PreludeFileID(info)
				}
				entries := []phpshield.PreludeEntry{entry}
				if tc.name == "closest" || tc.name == "apache_module" {
					parent := entry
					parent.Dir = docroot
					if tc.name == "apache_module" {
						parent.Dir = filepath.Dir(script)
						parent.Kind = phpshield.PreludeKindUserINI
					}
					parent.Prelude = script
					info, err := os.Stat(script)
					if err != nil {
						t.Fatal(err)
					}
					parent.FileID = phpshield.PreludeFileID(info)
					entries = append(entries, parent)
				}
				if err := phpshield.WritePreludeList(list, entries); err != nil {
					t.Fatal(err)
				}
				switch tc.name {
				case "replaced_plugin":
					if err := os.Rename(preludePath, preludePath+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(preludePath, []byte(prelude), 0o644); err != nil {
						t.Fatal(err)
					}
				case "corrupt_list":
					if err := os.WriteFile(list, []byte("[{"), 0o644); err != nil {
						t.Fatal(err)
					}
				case "writable_list":
					if err := os.Chmod(list, 0o664); err != nil {
						t.Fatal(err)
					}
				}
				conf := filepath.Join(dir, "shield.conf.php")
				allowed := ""
				if tc.name == "ip_allowlisted" {
					allowed = "'192.0.2.1'"
				}
				if err := os.WriteFile(conf, []byte("<?php return array('allowed_ips' => array("+allowed+"));"), 0o644); err != nil {
					t.Fatal(err)
				}
				var content string
				switch {
				case tc.name == "cli":
					// A CLI that loads the Shield must still skip the plugin.
					const scanDir = "@PHP_CONFIG_FILE_SCAN_DIR"
					if strings.Count(shieldBody, scanDir) != 1 {
						t.Fatalf("PHP Shield does not read %s once", scanDir)
					}
					content = strings.Replace(shieldBody, scanDir, "'/opt/alt/php84/etc/php.d'", 1)
				case tc.name == "development_server":
					content = strings.ReplaceAll(shieldBody, "PHP_SAPI", "'cli-server'")
				case strings.HasPrefix(tc.name, "apache_module"):
					content = strings.ReplaceAll(shieldBody, "PHP_SAPI", "'apache2handler'")
				default:
					content = phpShieldForWeb(t, shieldBody)
				}
				content = phpShieldWithFileTransport(t, content, filepath.Join(dir, "events.log"))
				content = strings.ReplaceAll(content, "'"+phpshield.PreludeListPath+"'", "'"+list+"'")
				content = strings.ReplaceAll(content, "'/opt/csm/shield.conf.php'", "'"+conf+"'")
				// The production list belongs to root. This fixture belongs to the test process.
				content = strings.ReplaceAll(content, "$owner = 0;", "$owner = "+strconv.Itoa(os.Geteuid())+";")
				shield := filepath.Join(dir, "php_shield.php")
				if err := os.WriteFile(shield, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
				args := []string{"-d", "auto_prepend_file=" + bootstrap, "-d", "display_errors=1", script}
				if tc.name == "disabled_functions" {
					args = append([]string{"-d", "disable_functions=fopen,stream_wrapper_register"}, args...)
				}
				cmd := exec.Command(php, args...)
				cmd.Env = append(os.Environ(), "CSM_SHIELD_TEST_FILE="+shield, "CSM_SHIELD_TEST_DOCROOT="+docroot)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("php failed: %v (output: %q)", err, out)
				}
				got := string(out)
				switch {
				case tc.blocked:
					if !strings.Contains(got, "403 Forbidden") || strings.Contains(got, "PRELUDE") {
						t.Fatalf("denied request output = %q", got)
					}
				case tc.chained:
					if got != "PRELUDE\nSCRIPT" {
						t.Fatalf("output = %q, want prelude then script", got)
					}
				default:
					if got != "SCRIPT" {
						t.Fatalf("output = %q, want the script alone", got)
					}
				}
			})
		}
	}
}
