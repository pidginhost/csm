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

// An account on the root-owned exempt list runs what the Shield would have
// blocked and the Shield reports it as allowed; every other account, and
// every account when the list is missing, is still blocked.
func TestShieldExemptAccountsAreLoggedNotBlocked(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; behavioral shield check requires it")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	// Outside /tmp and /var/tmp, which the shield blocks by default.
	base, err := os.MkdirTemp(".", "shieldexempt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	if base, err = filepath.Abs(base); err != nil {
		t.Fatal(err)
	}
	bootstrap := filepath.Join(base, "bootstrap.php")
	if err := os.WriteFile(bootstrap, []byte(`<?php
$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
$_SERVER['REQUEST_URI'] = '/shield-test';
$_SERVER['HTTP_USER_AGENT'] = 'shield-test';
$param = getenv('CSM_SHIELD_TEST_PARAM');
if ($param !== false && $param !== '') { $_GET[$param] = 'id'; $_REQUEST[$param] = 'id'; }
$alias = getenv('CSM_SHIELD_TEST_ALIAS');
if ($alias !== false && $alias !== '') $_SERVER['SCRIPT_FILENAME'] = $alias;
require getenv('CSM_SHIELD_TEST_FILE');
`), 0o644); err != nil {
		t.Fatal(err)
	}

	const upload = "public_html/wp-content/uploads/x.php"
	const plugin = "public_html/wp-content/plugins/evil/s.php"
	const sinkOnly = "public_html/wp-content/plugins/evil/run.php"
	const shell = "<?php function run() { system($_GET['c']); } echo 'SAFE';"
	cases := []struct {
		name, account, rel, body, param string
		listed, blocked                 bool
		event                           string
	}{
		{"exempt_upload", "alice", upload, "<?php echo 'SAFE';", "", true, false, "EXEMPT_BLOCK_PATH"},
		{"exempt_webshell", "alice", plugin, shell, "", true, false, "EXEMPT_BLOCK_WEBSHELL"},
		// An exec sink without request input is not a webshell signature; a
		// command parameter sent to it is.
		{"exempt_command_param", "alice", sinkOnly, "<?php function run($x) { exec($x); } echo 'SAFE';", "cmd", true, false, "EXEMPT_BLOCK_WEBSHELL"},
		{"sibling_prefix_upload", "alice2", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
		{"other_account_webshell", "bob", plugin, shell, "", true, true, "] BLOCK_WEBSHELL"},
		{"missing_list_upload", "alice", upload, "<?php echo 'SAFE';", "", false, true, "] BLOCK_PATH"},
		{"disabled_path_check", "alice", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
		{"failed_path_check", "alice", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
		{"alias_outside_home", "bob", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
		{"unclean_path", "alice", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
		{"writable_list", "alice", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
		{"shared_home_root", "bob", upload, "<?php echo 'SAFE';", "", true, true, "] BLOCK_PATH"},
	}
	shields := map[string]string{"deployed": shieldContent, "reference": string(reference)}
	for shieldName, shieldBody := range shields {
		if strings.Contains(shieldBody, ".csm-shield-disable") {
			t.Errorf("%s shield still honours the account-writable marker file", shieldName)
		}
		if !strings.Contains(shieldBody, "'"+phpshield.ExemptListPath+"'") {
			t.Fatalf("%s shield does not read %s", shieldName, phpshield.ExemptListPath)
		}
		web := phpShieldForWeb(t, shieldBody)
		for _, tc := range cases {
			t.Run(shieldName+"/"+tc.name, func(t *testing.T) {
				dir := filepath.Join(base, shieldName, tc.name)
				home := filepath.Join(dir, "home", tc.account)
				list := filepath.Join(dir, "exempt")
				if tc.listed {
					if err := phpshield.WriteExemptList(list, []string{filepath.Join(dir, "home", "alice")}); err != nil {
						t.Fatal(err)
					}
				}
				logPath := filepath.Join(dir, "events.log")
				content := phpShieldWithFileTransport(t, web, logPath)
				content = strings.ReplaceAll(content, "'"+phpshield.ExemptListPath+"'", "'"+list+"'")
				// The production list belongs to root. This fixture belongs to the test process.
				content = strings.ReplaceAll(content, "$owner = 0;", "$owner = "+strconv.Itoa(os.Geteuid())+";")
				shield := filepath.Join(dir, "php_shield.php")
				script := filepath.Join(home, tc.rel)
				if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(shield, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(script, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
				args := []string{"-d", "auto_prepend_file=" + bootstrap}
				env := append(os.Environ(), "CSM_SHIELD_TEST_FILE="+shield, "CSM_SHIELD_TEST_PARAM="+tc.param)
				switch tc.name {
				case "disabled_path_check":
					args = append(args, "-d", "disable_functions=preg_match")
				case "failed_path_check":
					// Make preg_match return false even on the listed account's clean path.
					args = append(args, "-d", "pcre.jit=0", "-d", "pcre.backtrack_limit=0")
				case "alias_outside_home":
					alias := filepath.Join(dir, "home", "alice", "link")
					if err := os.MkdirAll(filepath.Dir(alias), 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(home, alias); err != nil {
						t.Fatal(err)
					}
					env = append(env, "CSM_SHIELD_TEST_ALIAS="+filepath.Join(alias, tc.rel))
				case "unclean_path":
					env = append(env, "CSM_SHIELD_TEST_ALIAS="+home+"/./"+tc.rel)
				case "writable_list":
					if err := os.Chmod(list, 0664); err != nil {
						t.Fatal(err)
					}
				case "shared_home_root":
					if err := os.WriteFile(list, []byte("/"+strings.SplitN(script[1:], "/", 2)[0]+"\n"), 0644); err != nil {
						t.Fatal(err)
					}
				}
				cmd := exec.Command(php, append(args, script)...)
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("php failed: %v (output: %q)", err, out)
				}
				if blocked := strings.Contains(string(out), "403 Forbidden"); blocked != tc.blocked {
					t.Fatalf("blocked=%v, want %v (output: %q)", blocked, tc.blocked, out)
				}
				if !tc.blocked && !strings.HasSuffix(string(out), "SAFE") {
					t.Fatalf("exempt script did not run (output: %q)", out)
				}
				events, _ := os.ReadFile(logPath)
				if !strings.Contains(string(events), tc.event+" ") {
					t.Fatalf("events = %q, want %s", events, tc.event)
				}
				if tc.blocked && strings.Contains(string(events), "EXEMPT_") {
					t.Fatalf("blocked request reported as exempt: %q", events)
				}
			})
		}
	}
}
