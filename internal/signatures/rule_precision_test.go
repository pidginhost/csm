package signatures

import "testing"

// precisionCase is one file with the verdict both engines owe it. yaml and yara
// name the rule under test in each engine; an empty name means that engine has
// no such rule.
type precisionCase struct {
	name, yaml, yara, ext, sample string
	want                          bool
}

func TestRulePrecisionYAML(t *testing.T) {
	scanner := loadRepoScanner(t)
	for _, tc := range rulePrecisionCases() {
		if tc.yaml == "" {
			continue
		}
		t.Run(tc.yaml+"/"+tc.name, func(t *testing.T) {
			if got := hasRule(scanner.ScanContent([]byte(tc.sample), tc.ext), tc.yaml); got != tc.want {
				t.Errorf("%s match = %t, want %t", tc.yaml, got, tc.want)
			}
		})
	}
}

func rulePrecisionCases() []precisionCase {
	return []precisionCase{
		// Builtin calls, not longer names or methods.
		{"method named readFile", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php $fileContent = $this->readFile('wp-config.php');", false},
		{"method named print", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php $log->print(file_get_contents('wp-config.php'));", false},
		{"config shown with readfile", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php @readfile('../wp-config.php');", true},
		{"config shown after a label", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php a:readfile('../wp-config.php');", true},
		{"config echoed", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php\necho htmlspecialchars(file_get_contents('../wp-config.php'));", true},
		{"price read with doubleval", "webshell_generic_eval_request", "", ".php", "<?php\n$price = doubleval($_POST['price']);", false},
		{"doubleval of an earlier value", "webshell_generic_eval_request", "", ".php", "<?php $p = $_POST['price'];doubleval($p); $q = $_GET['q']; $z = doubleval($q);", false},
		{"redis script call", "webshell_generic_eval_request", "", ".php", "<?php $k = $_GET['k']; $redis->eval($script);", false},
		{"direct eval", "webshell_generic_eval_request", "", ".php", "<?php @eval($_POST['x']);", true},
		{"eval after a label", "webshell_generic_eval_request", "", ".php", "<?php a:eval($_POST['x']);", true},
		{"eval in a comparison", "webshell_generic_eval_request", "", ".php", "<?php 1>eval($_POST['x']);", true},
		{"eval right after the assignment", "webshell_generic_eval_request", "", ".php", "<?php\n$x = $_REQUEST['a'];eval($x);", true},
		{"eval on the next line", "webshell_generic_eval_request", "", ".php", "<?php\n$x = $_REQUEST['a'];\neval($x);", true},
		{"eval as an array key", "webshell_generic_eval_request", "", ".php", "<?php $_POST[eval($x)];", true},
		{"cache plugin price field", "webshell_litespeed_backdoor", "webshell_litespeed_disguise", ".php", "<?php\n// Purge the LiteSpeed cache after saving.\n$price = doubleval($_POST['price']);", false},
		{"cache plugin method", "webshell_litespeed_backdoor", "webshell_litespeed_disguise", ".php", "<?php\n// LiteSpeed cache\n$this->system($_POST['mode']);", false},
		{"shell in a cache file", "webshell_litespeed_backdoor", "webshell_litespeed_disguise", ".php", "<?php\n/* LiteSpeed cache */ a:system($_GET['c']);", true},
		{"download with the filesystem API", "webshell_generic_shell_exec", "", ".php", "<?php\nWP_Filesystem();\n$id = absint($_REQUEST['id']);\n$fh = fopen($path, 'rb');\nfpassthru($fh);", false},
		{"shell with fallbacks", "webshell_generic_shell_exec", "", ".php", "<?php\n$c = $_REQUEST['c'];\nif (!@system($c)) { passthru ($c); }", true},
		{"theme using the filesystem API", "webshell_wp_fake_theme", "webshell_wp_fake_plugin", ".php", "<?php\n/* Theme Name: Example */\nWP_Filesystem();\n$tab = sanitize_key($_GET['tab']);", false},
		{"theme running a request", "webshell_wp_fake_theme", "webshell_wp_fake_plugin", ".php", "<?php\n/* Theme Name: Example */\nsystem($_GET['c']);", true},
		{"form plugin using the filesystem API", "wp_plugin_backdoor_contact_form", "", ".php", "<?php\n/* Plugin Name: Contact Form Pro */\nfunction cf_init(){ WP_Filesystem(); }", false},
		{"form plugin with a shell", "wp_plugin_backdoor_contact_form", "", ".php", "<?php\n/* Plugin Name: Contact Form Pro */\nsystem($cmd);", true},
		{"plugin using the filesystem API", "wp_fake_plugin_eval", "webshell_wp_fake_plugin", ".php", "<?php\n/* Plugin Name: Contact Form Pro */\nfunction cf_init(){ WP_Filesystem(); curl_exec($ch); $db->exec($q); }", false},
		{"plugin evaluating a request", "wp_fake_plugin_eval", "webshell_wp_fake_plugin", ".php", "<?php\n/* Plugin Name: Helper */\neval($_POST['c']);", true},
		{"database call near the directory", "backdoor_wp_muplugin", "backdoor_wp_muplugin", ".php", "<?php\n$dir = WP_CONTENT_DIR . '/mu-plugins';\n$db->exec('CREATE TABLE t (id int)');\nDB::exec('SELECT 1');", false},
		{"command near the directory", "backdoor_wp_muplugin", "backdoor_wp_muplugin", ".php", "<?php\n$dir = WP_CONTENT_DIR . '/mu-plugins';\na:exec($c);", true},
	}
}
