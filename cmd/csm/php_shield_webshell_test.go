package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fake-plugin webshell executed because the shield
// path-allowlisted cache directories and never inspected plugin/theme code.
// These exceptions must be gone.
func TestShieldDropsPathAllowlist(t *testing.T) {
	for _, forbidden := range []string{"'/cache/'", "'/sucuri/'", "'/smush/'", "'/imunify'"} {
		if strings.Contains(shieldContent, forbidden) {
			t.Errorf("shield still path-allowlists %s (never-allowlist-paths)", forbidden)
		}
	}
}

func TestShieldUsesNonblockingDatagramEventTransport(t *testing.T) {
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"deployed":  shieldContent,
		"reference": string(reference),
	} {
		t.Run(name, func(t *testing.T) {
			for _, want := range []string{"udg://", "stream_set_blocking($socket, false)", "str_replace(array(\"\\r\", \"\\n\")"} {
				if !strings.Contains(content, want) {
					t.Errorf("shield event transport missing %q", want)
				}
			}
			if strings.Contains(content, "file_put_contents($f") {
				t.Error("shield still appends directly to the shared event archive")
			}
		})
	}
}

// TestShieldBlocksDirectWebshellExecution runs the shield as a real PHP
// auto_prepend against fake webshells, normal front-controller traffic, and
// legitimate direct-entry scripts. It exercises both the deployed shield and
// the documented reference copy so their behavior cannot drift.
func TestShieldBlocksDirectWebshellExecution(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; behavioral shield check requires it")
	}

	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	shields := []struct {
		name    string
		content string
	}{
		{name: "deployed", content: shieldContent},
		{name: "reference", content: string(reference)},
	}

	// The shield's default blocked_paths include /tmp and /var/tmp, so the fake
	// docroot must live outside them; build it under the package dir rather than
	// t.TempDir() (which resolves under /tmp on Linux and would path-block all).
	base, err := os.MkdirTemp(".", "shieldtest")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	if base, err = filepath.Abs(base); err != nil {
		t.Fatal(err)
	}

	bootstrap := filepath.Join(base, "bootstrap.php")
	bootstrapContent := `<?php
$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
$_SERVER['REQUEST_URI'] = '/shield-test';
$_SERVER['HTTP_USER_AGENT'] = 'shield-test';
$param = getenv('CSM_SHIELD_TEST_PARAM');
if ($param !== false && $param !== '') {
    $value = getenv('CSM_SHIELD_TEST_PARAM_VALUE');
    if ($value === false || $value === '') { $value = 'test'; }
    $_GET[$param] = $value;
    $_REQUEST[$param] = $value;
}
require getenv('CSM_SHIELD_TEST_FILE');
if (!defined('CSM_SHIELD_VERSION')) exit('Shield did not load');
`
	if err := os.WriteFile(bootstrap, []byte(bootstrapContent), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		rel          string
		body         string
		requestParam string
		requestValue string
		blocked      bool
		logged       bool
	}{
		{"exec_sink_shell", "wp-content/plugins/fake_x/cox.php",
			"<?php if ($_REQUEST['px'] === 'k') { system($_REQUEST['c']); }", "", "", true, true},
		{"exec_sink_exec", "wp-content/plugins/evil/exec.php",
			"<?php function run() { exec($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"fully_qualified_exec_sink", "wp-content/plugins/evil/qualified.php",
			"<?php function run() { \\exec($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"packed_eval_in_cache", "wp-content/cache/rrhe.php",
			"<?php eval(gzinflate(base64_decode('AAAA')));", "", "", true, true},
		{"packed_eval_openssl_decrypt", "wp-content/cache/enc.php",
			"<?php eval(openssl_decrypt('x', 'aes-256-cbc', 'k'));", "", "", true, true},
		{"eval_request", "wp-content/plugins/evil/eval.php",
			"<?php if (isset($_POST['x'])) { eval($_POST['x']); } echo 'UNSAFE';", "", "", true, true},
		{"eval_request_through_variable", "wp-content/plugins/evil/eval-var.php",
			"<?php $code = isset($_COOKIE['x']) ? $_COOKIE['x'] : ''; eval($code); echo 'UNSAFE';", "", "", true, true},
		{"eval_request_body", "wp-content/plugins/evil/eval-body.php",
			"<?php eval(file_get_contents('php://input')); echo 'UNSAFE';", "", "", true, true},
		{"backtick_request", "wp-content/plugins/evil/tick.php",
			"<?php function run() { echo `$_GET[c]`; } echo 'UNSAFE';", "", "", true, true},
		{"backtick_request_through_variable", "wp-content/plugins/evil/tick-var.php",
			"<?php function run() { $c = $_REQUEST['c']; return `{$c} 2>&1`; } echo 'UNSAFE';", "", "", true, true},
		{"backtick_command_parameter", "wp-content/plugins/evil/tick-param.php",
			"<?php function run($c) { return `$c`; } echo 'UNSAFE';", "cmd", "id", true, true},
		{"request_names_function", "wp-content/plugins/evil/dyn.php",
			"<?php function run() { $_GET['a']($_GET['b']); } echo 'UNSAFE';", "", "", true, true},
		{"request_names_function_nested_key", "wp-content/plugins/evil/dyn-nested.php",
			"<?php function run() { @$_POST['a'][$_POST['i']] /* x */ ($_POST['b']); } echo 'UNSAFE';", "", "", true, true},
		{"request_names_function_in_parentheses", "wp-content/plugins/evil/dyn-paren.php",
			"<?php function run() { return ($_GET['a'])($_GET['b']); } echo 'UNSAFE';", "", "", true, true},
		{"request_names_function_through_variable", "wp-content/plugins/evil/dyn-var.php",
			"<?php function run() { $f = $_GET['a']; $f($_GET['b']); } echo 'UNSAFE';", "", "", true, true},
		{"request_names_callback", "wp-content/plugins/evil/dyn-callback.php",
			"<?php function run() { call_user_func($_GET['a'], $_GET['b']); } echo 'UNSAFE';", "", "", true, true},
		{"assert_request", "wp-content/plugins/evil/assert.php",
			"<?php function run() { @assert($_POST['x']); } echo 'UNSAFE';", "", "", true, true},
		{"exec_sink_interpolated_request", "wp-content/plugins/evil/quoted.php",
			"<?php function run() { system(\"ls $_GET[c]\"); } echo 'UNSAFE';", "", "", true, true},
		{"exec_sink_after_binary_string", "wp-content/plugins/evil/binary-string.php",
			"<?php $a = 1; $b = b\"$a\"; function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"padded_with_comment", "wp-content/plugins/evil/pad-comment.php",
			"<?php /*" + strings.Repeat("x", 200000) + "*/ function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"padded_with_html", "wp-content/plugins/evil/pad-html.php",
			strings.Repeat("<p>x</p>", 20000) + "<?php function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"padded_with_string", "wp-content/plugins/evil/pad-string.php",
			"<?php $a = '" + strings.Repeat("x", 200000) + "'; function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"padded_with_code", "wp-content/plugins/evil/pad-code.php",
			"<?php " + strings.Repeat("$a = 1; ", 25000) + "function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"padded_between_request_and_sink", "wp-content/plugins/evil/pad-split.php",
			"<?php $c = isset($_GET['c']) ? $_GET['c'] : ''; " + strings.Repeat("$a = 1; ", 25000) + "function run($c) { system($c); } echo 'UNSAFE';", "", "", true, true},
		{"padded_inside_interpolation", "wp-content/plugins/evil/pad-interpolation.php",
			"<?php $a = array('k' => 1); $s = \"{$a['k'" + strings.Repeat(" ", 65490) + "]}, ; $a[k]\"; function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},
		{"named_sink_through_variable", "wp-content/plugins/evil/lit-var.php",
			`<?php $f = 'system'; $f($_GET['q']);`, "q", "id", true, true},
		{"named_sink_as_callback", "wp-content/plugins/evil/lit-cuf.php",
			`<?php call_user_func('system', $_GET['q']);`, "q", "id", true, true},
		{"named_sink_as_second_argument", "wp-content/plugins/evil/lit-filter.php",
			`<?php array_filter(array($_GET['q']), 'system');`, "q", "id", true, true},
		{"named_sink_called_directly", "wp-content/plugins/evil/lit-call.php",
			`<?php ('system')($_GET['q']);`, "q", "id", true, true},
		{"imported_sink", "wp-content/plugins/evil/use.php",
			`<?php use function system as s; s($_GET['q']);`, "q", "id", true, true},
		{"namespace_relative_sink", "wp-content/plugins/evil/relative.php",
			`<?php namespace\system($_GET['q']);`, "q", "id", true, true},
		{"request_name_assigned_in_condition", "wp-content/plugins/evil/if.php",
			`<?php if ($f = $_GET['f']) $f($_GET['q']);`, "q", "id", true, true},
		{"request_name_from_loop", "wp-content/plugins/evil/foreach.php",
			`<?php foreach ($_GET as $k => $f) { if ($k === 'f') $f($_GET['q']); }`, "q", "id", true, true},
		{"request_name_trimmed", "wp-content/plugins/evil/trim.php",
			`<?php $f = trim($_GET['f']); $f($_GET['q']);`, "q", "id", true, true},
		{"request_name_from_list", "wp-content/plugins/evil/list.php",
			`<?php list($f, $a) = array($_GET['f'], $_GET['q']); $f($a);`, "q", "id", true, true},
		{"request_name_from_copied_array", "wp-content/plugins/evil/copy.php",
			`<?php $p = $_GET; $p['f']($p['q']);`, "q", "id", true, true},
		{"request_name_as_stored_callback", "wp-content/plugins/evil/cuf-var.php",
			`<?php $f = $_GET['f']; call_user_func($f, $_GET['q']);`, "q", "id", true, true},
		{"request_name_as_second_argument", "wp-content/plugins/evil/walk.php",
			`<?php $a = array($_GET['q']); array_walk($a, $_GET['f']);`, "q", "id", true, true},
		{"request_name_in_typed_closure", "wp-content/plugins/evil/closure.php",
			`<?php $f = $_GET['f']; $run = function (string $x) use ($f) { $f($x); }; $run($_GET['q']);`, "q", "id", true, true},
		{"request_name_cleaned_and_called", "wp-content/plugins/evil/trim-call.php",
			`<?php trim($_GET['f'])($_GET['q']);`, "q", "id", true, true},
		{"request_name_trimmed_from_root", "wp-content/plugins/evil/root-trim.php",
			`<?php $f = \trim($_GET['f']); $f($_GET['q']);`, "q", "id", true, true},
		{"request_name_cleaned_from_root", "wp-content/plugins/evil/root-call.php",
			`<?php (\strval($_GET['f']))($_GET['q']);`, "q", "id", true, true},
		{"legit_trimmed_from_root", "wp-content/plugins/foo/root-trim.php",
			`<?php $f = \trim($_GET['q']); echo "SAFE", strlen($f);`, "q", "id", false, false},
		{"request_name_trimmed_by_relative_name", "wp-content/plugins/evil/relative.php",
			`<?php $f = namespace\trim($_GET['q']); $f('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"request_name_in_relative_callback", "wp-content/plugins/evil/relative-callback.php",
			`<?php call_user_func(namespace\trim($_GET['q']), 'x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"legit_relative_function_in_namespace", "wp-content/plugins/foo/relative.php",
			`<?php namespace Shop; function trim($key) { return 'strlen'; } $f = namespace\trim($_GET['q']); echo 'SAFE', $f('x');`, "q", "x", false, false},
		{"request_name_assigned_with_default_in_if", "wp-content/plugins/evil/if-default.php",
			`<?php if ($f = $a ?? $_GET['q']) $f('x');`, "q", "strlen", true, true},
		{"request_name_assigned_with_fallback_in_if", "wp-content/plugins/evil/if-fallback.php",
			`<?php $a = ''; if ($f = $a ?: $_GET['q']) $f('x');`, "q", "strlen", true, true},
		{"request_name_chosen_in_if", "wp-content/plugins/evil/if-choice.php",
			`<?php if ($f = isset($_GET['q']) ? $_GET['q'] : '') $f('x');`, "q", "strlen", true, true},
		{"request_name_assigned_with_default_in_while", "wp-content/plugins/evil/while-default.php",
			`<?php while ($f = $a ?? $_GET['q']) { $f('x'); break; }`, "q", "strlen", true, true},
		{"request_name_assigned_before_and", "wp-content/plugins/evil/and-default.php",
			`<?php ($f = $a ?? $_GET['q']) && $f('x');`, "q", "strlen", true, true},
		{"request_name_default_before_and", "wp-content/plugins/evil/and.php",
			`<?php $f = $_GET['q'] ?? 'x' and 1 ? 1 : 2; $f('x');`, "q", "strlen", true, true},
		{"request_name_default_before_or", "wp-content/plugins/evil/or.php",
			`<?php $f = $_GET['q'] ?? 'x' or 1 ? 1 : 2; $f('x');`, "q", "strlen", true, true},
		{"request_name_default_before_xor", "wp-content/plugins/evil/xor.php",
			`<?php $f = $_GET['q'] ?? 'x' xor 1 ? 1 : 2; $f('x');`, "q", "strlen", true, true},
		{"relative_wrapper_in_global_block", "wp-content/plugins/evil/global-block.php",
			`<?php namespace Shop {} namespace /* global */ { $f = namespace\trim($_GET['q']); $f('x'); }`, "q", "strlen", true, true},
		{"legit_relative_wrapper_after_global_block", "wp-content/plugins/foo/shop.php",
			`<?php namespace {} namespace Shop\View { function trim($key) { return 'strlen'; } echo 'SAFE', call_user_func(namespace\trim($_GET['q']), 'x'); }`, "q", "x", false, false},
		{"request_name_default_group_before_and", "wp-content/plugins/evil/group-and.php",
			`<?php $f = ($_GET['q'] ?? '') and $f('x');`, "q", "strlen", true, true},
		{"request_name_default_group_before_xor", "wp-content/plugins/evil/group-xor.php",
			`<?php $f = ($_GET['q'] ?? '') xor $f('x');`, "q", "strlen", true, true},
		{"request_name_before_and", "wp-content/plugins/evil/plain-and.php",
			`<?php $f = $_GET['q'] and $f('x');`, "q", "strlen", true, true},
		{"request_name_trimmed_default_before_and", "wp-content/plugins/evil/trim-and.php",
			`<?php $f = trim($_GET['q'] ?? '') and $f('x');`, "q", "strlen", true, true},
		{"request_name_default_group_before_close_tag", "wp-content/plugins/evil/group-tag.php",
			`<?php $f = ($_GET['q'] ?? '') ?><?php $f('x');`, "q", "strlen", true, true},
		{"request_name_default_group_with_empty_suffix", "wp-content/plugins/evil/group-suffix.php",
			`<?php $f = ($_GET['q'] ?? '') . ''; $f('x');`, "q", "strlen", true, true},
		{"request_name_as_later_named_text", "wp-content/plugins/evil/named-text.php",
			`<?php $f = trim(characters: ' ', string: $_GET['q']); $f('x');`, "q", "strlen", true, true},
		{"request_name_as_first_named_text", "wp-content/plugins/evil/named-first.php",
			`<?php $f = trim(string: $_GET['q'], characters: ' '); $f('x');`, "q", "strlen", true, true},
		{"legit_request_as_named_trim_mask", "wp-content/plugins/foo/named-mask.php",
			`<?php $f = trim(characters: $_GET['q'], string: '-strlen-'); echo 'SAFE', $f('x');`, "q", "-", false, false},
		{"legit_grouped_and_choice", "wp-content/plugins/foo/and-choice.php",
			`<?php $f = ($_GET['q'] and true) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_grouped_xor_choice", "wp-content/plugins/foo/xor-choice.php",
			`<?php $f = (trim($_GET['q'] ?? '') xor false) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_choice_with_empty_suffix", "wp-content/plugins/foo/suffix-choice.php",
			`<?php $f = trim($_GET['q'] . '') ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_named_choice", "wp-content/plugins/foo/named-choice.php",
			`<?php $f = trim(characters: ' ', string: $_GET['q']) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_named_fallback_choice", "wp-content/plugins/foo/named-fallback.php",
			`<?php $f = trim(characters: ' ', string: $x ?? $_GET['q']) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_named_fallback_comparison", "wp-content/plugins/foo/named-compare.php",
			`<?php $f = trim(characters: ' ', string: $x ?? $_GET['q']) === 'yes' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_assignment_in_named_mask", "wp-content/plugins/foo/mask-assignment.php",
			`<?php $x = trim(characters: $f = 'strlen', string: $_GET['q'] ?? ''); echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_after_named_mask_assignment", "wp-content/plugins/evil/mask-assignment.php",
			`<?php $f = trim(characters: $mask = ' ', string: $_GET['q'] ?? ''); $f('x');`, "q", "strlen", true, true},
		{"legit_trimmed_arm_choice", "wp-content/plugins/foo/arm-choice.php",
			`<?php $f = \trim(true ? $_GET['q'] : 'trim', ' ') ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_as_grouped_named_callback", "wp-content/plugins/evil/named-callback.php",
			`<?php call_user_func(trim(string: ($_GET['q'] ?? ''), characters: ' '), 'x');`, "q", "strlen", true, true},
		{"legit_after_assignment", "wp-content/plugins/foo/after.php",
			`<?php $f = 'strlen' and $_GET['q'] and true; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_separate_tags", "wp-content/plugins/foo/tags.php",
			`<?php $f = 'strlen' ?><?php echo $_GET['q'] ?><?php echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_as_later_named_default", "wp-content/plugins/evil/named-default.php",
			`<?php $f = trim(characters: ' ', string: $_GET['q'] ?? ''); $f('x');`, "q", "strlen", true, true},
		{"request_name_as_later_named_fallback", "wp-content/plugins/evil/named-fallback.php",
			`<?php $f = trim(characters: ' ', string: $_GET['q'] ?: ''); $f('x');`, "q", "strlen", true, true},
		{"request_name_as_later_named_arm", "wp-content/plugins/evil/named-arm.php",
			`<?php $f = trim(characters: ' ', string: true ? $_GET['q'] : 'trim'); $f('x');`, "q", "strlen", true, true},
		{"request_name_inside_and_condition", "wp-content/plugins/evil/inner-and.php",
			`<?php if ($f = ($_GET['q'] ?? '') and true) $f('x');`, "q", "strlen", true, true},
		{"request_name_beside_assigned_choice", "wp-content/plugins/evil/arm-assign.php",
			`<?php $f = (true ? $_GET['q'] : $x = 1 ? 2 : 3); $f('x');`, "q", "strlen", true, true},
		{"request_name_beside_joined_choice", "wp-content/plugins/evil/arm-join.php",
			`<?php $f = ($_GET['q'] ?? $x .= 1 ? 2 : 3); $f('x');`, "q", "strlen", true, true},
		{"request_name_beside_printed_choice", "wp-content/plugins/evil/arm-print.php",
			`<?php $f = ($_GET['q'] ?: print 1 ? 2 : 3); $f('x');`, "q", "strlen", true, true},
		{"request_name_beside_included_choice", "wp-content/plugins/evil/arm-include.php",
			`<?php $f = trim(true ? $_GET['q'] : include 1 ? 2 : 3); $f('x');`, "q", "strlen", true, true},
		{"request_name_beside_arrow_choice", "wp-content/plugins/evil/arm-arrow.php",
			`<?php $f = (true ? $_GET['q'] : fn() => 1 ? 2 : 3); $f('x');`, "q", "strlen", true, true},
		{"request_callback_beside_assigned_choice", "wp-content/plugins/evil/arm-callback.php",
			`<?php call_user_func($_GET['q'] ?? $x = 1 ? 2 : 3, 'x');`, "q", "strlen", true, true},
		{"request_callback_beside_printed_choice", "wp-content/plugins/evil/arm-callback-print.php",
			`<?php call_user_func($_GET['q'] ?: print 1 ? 2 : 3, 'x');`, "q", "strlen", true, true},
		{"legit_default_choice_with_assignments", "wp-content/plugins/foo/arm-choice-assign.php",
			`<?php $f = ($_GET['q'] ?? 'no') ? ($x = 'strlen') : ($x = 'trim'); echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_compared_default_choice", "wp-content/plugins/foo/arm-choice-compare.php",
			`<?php $f = ($_GET['q'] ?? $x = 'no') === 'yes' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_assigned_choice_callback", "wp-content/plugins/foo/arm-choice-callback.php",
			`<?php echo 'SAFE', call_user_func($x = $_GET['q'] ? 'strlen' : 'trim', 'x');`, "q", "yes", false, false},
		{"request_callback_default_with_mask", "wp-content/plugins/evil/mask-default.php",
			`<?php call_user_func(trim($x ?? $_GET['q'], ' '), 'x');`, "q", "strlen", true, true},
		{"request_callback_nested_default_with_mask", "wp-content/plugins/evil/mask-nested.php",
			`<?php call_user_func(trim($x ?? ($_GET['q'] ?: 'trim'), ' '), 'x');`, "q", "strlen", true, true},
		{"request_name_in_chained_assignment", "wp-content/plugins/evil/chain.php",
			`<?php $f = $h = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_grouped_assignment", "wp-content/plugins/evil/chain-group.php",
			`<?php $f = ($h['k'] = $_GET['q']); $f('x');`, "q", "strlen", true, true},
		{"request_name_in_trimmed_assignment", "wp-content/plugins/evil/chain-trim.php",
			`<?php $f = trim($h = $_GET['q'], ' '); $f('x');`, "q", "strlen", true, true},
		{"request_name_assigned_inside_array", "wp-content/plugins/evil/chain-array.php",
			`<?php $i = 0; $x[$i] = [$h = $_GET['q']]; $h('x');`, "q", "strlen", true, true},
		{"request_name_in_joined_group", "wp-content/plugins/evil/joined-group.php",
			`<?php $f = true ? ('' . (trim($_GET['q']))) : 'trim'; $f('x');`, "q", "strlen", true, true},
		{"legit_request_mask_with_default", "wp-content/plugins/foo/mask-other.php",
			`<?php echo 'SAFE', call_user_func(trim('-strlen-', $x ?? $_GET['q']), 'x');`, "q", "-", false, false},
		{"legit_negated_chain", "wp-content/plugins/foo/chain-negated.php",
			`<?php $f = !$h = $_GET['q']; $f = 'strlen'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_arrow_stores_property", "wp-content/plugins/foo/arrow-property.php",
			`<?php class S { public $page; function run() { $set = fn() => $this->page = $_GET['q'] ?? 1; $set(); echo 'SAFE'; } } (new S)->run();`, "q", "yes", false, false},
		{"legit_arrow_stores_element", "wp-content/plugins/foo/arrow-element.php",
			`<?php $d = []; $load = fn($k) => $d[$k] = trim($_GET[$k] ?? ''); array_map($load, ['q']); echo 'SAFE';`, "q", "yes", false, false},
		{"legit_choice_of_assignments", "wp-content/plugins/foo/choice-assign.php",
			`<?php empty($_GET['q']) ? $f = 'trim' : $h = $_GET['q']; $f = 'strlen'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_choice_of_element_assignments", "wp-content/plugins/foo/choice-element.php",
			`<?php empty($_GET['q']) ? $f = 'trim' : $o['m'] = $_GET['q']; $f = 'strlen'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_first_named_mask_callback", "wp-content/plugins/foo/named-mask-callback.php",
			`<?php echo 'SAFE', call_user_func(trim(characters: $_GET['q'], string: '-strlen-'), 'x');`, "q", "-", false, false},
		{"legit_first_named_mask_default", "wp-content/plugins/foo/named-mask-default.php",
			`<?php echo 'SAFE', call_user_func(trim(characters: ($x ?? $_GET['q']), string: '-strlen-'), 'x');`, "q", "-", false, false},
		{"legit_negated_element_chain", "wp-content/plugins/foo/chain-element-negated.php",
			`<?php $f = !$o['x'] = $_GET['q']; $f = 'strlen'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_tested_property_chain", "wp-content/plugins/foo/chain-property-tested.php",
			`<?php $o = new stdClass; $f = isset($o) && $o->x = $_GET['q']; $f = 'strlen'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_in_later_chained_arm", "wp-content/plugins/evil/chain-arm.php",
			`<?php $f = false ? 'trim' : $h = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_chained_property", "wp-content/plugins/evil/chain-property.php",
			`<?php $o = new stdClass; $f = $o->a['k'] = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_nested_chained_arm", "wp-content/plugins/evil/chain-nested-arm.php",
			`<?php $f = false ? (true ? $y = 'a' : 'b') : $h = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_named_chained_text", "wp-content/plugins/evil/chain-named.php",
			`<?php $f = trim(string: $h = $_GET['q']); $f('x');`, "q", "strlen", true, true},
		{"legit_list_target_condition", "wp-content/plugins/foo/list-condition.php",
			`<?php $f = ([$a, $b] = $_GET['q']) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_keyed_list_target_condition", "wp-content/plugins/foo/keyed-list-condition.php",
			`<?php $f = (['x' => $a] = $_GET['q'] ?? []) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_dynamic_target_comparison", "wp-content/plugins/foo/dynamic-compare.php",
			`<?php $k = 'v'; $f = ($$k = $_GET['q']) === 'yes' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_braced_target_comparison", "wp-content/plugins/foo/braced-compare.php",
			`<?php $f = (${'v'} = $_GET['q']) === 'yes' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_in_dynamic_chain", "wp-content/plugins/evil/chain-dynamic.php",
			`<?php $k = 'v'; $f = $$k = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_list_chain", "wp-content/plugins/evil/chain-list.php",
			`<?php $f = [$a] = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_choice_called", "wp-content/plugins/evil/value-choice-called.php",
			`<?php (true ? $_GET['q'] : 'a')('x');`, "q", "strlen", true, true},
		{"request_name_in_second_arm_called", "wp-content/plugins/evil/value-second-arm-called.php",
			`<?php (false ? 'a' : $_GET['q'])('x');`, "q", "strlen", true, true},
		{"request_name_in_array_element", "wp-content/plugins/evil/value-array-element.php",
			`<?php $x['k'] = $_GET['q']; $x['k']('x');`, "q", "strlen", true, true},
		{"request_name_in_unknown_element", "wp-content/plugins/evil/value-unknown-element.php",
			`<?php $i = 'k'; $x[$i] = $_GET['q']; $x['k']('x');`, "q", "strlen", true, true},
		{"request_name_in_nested_element", "wp-content/plugins/evil/value-nested-element.php",
			`<?php $x['a']['k'] = $_GET['q']; call_user_func($x['a']['k'], 'x');`, "q", "strlen", true, true},
		{"request_name_in_property", "wp-content/plugins/evil/value-property.php",
			`<?php $o = new stdClass; $o->k = $_GET['q']; ($o->k)('x');`, "q", "strlen", true, true},
		{"request_name_in_static_property", "wp-content/plugins/evil/value-static-property.php",
			`<?php class A { static $k; } A::$k = $_GET['q']; call_user_func(A::$k, 'x');`, "q", "strlen", true, true},
		{"request_name_in_method_property", "wp-content/plugins/evil/value-method-property.php",
			`<?php class A { function a() { $this->k = $_GET['q']; } function b() { ($this->k)('x'); } } $a = new A; $a->a(); $a->b();`, "q", "strlen", true, true},
		{"request_name_in_cast_group", "wp-content/plugins/evil/value-cast-group.php",
			`<?php $f = (string)($_GET['q']); $f('x');`, "q", "strlen", true, true},
		{"request_name_in_swapped_trim_callback", "wp-content/plugins/evil/value-swapped-trim-callback.php",
			`<?php call_user_func(trim(characters: ' ', string: $_GET['q']), 'x');`, "q", "strlen", true, true},
		{"request_name_in_swapped_callback", "wp-content/plugins/evil/value-swapped-callback.php",
			`<?php array_map(array: ['x'], callback: $_GET['q']);`, "q", "strlen", true, true},
		{"request_name_in_braced_string", "wp-content/plugins/evil/value-braced-string.php",
			`<?php $f = "{$_GET['q']}"; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_plain_string", "wp-content/plugins/evil/value-plain-string.php",
			`<?php $f = "$_GET[q]"; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_heredoc", "wp-content/plugins/evil/value-heredoc.php",
			`<?php $f = <<<A
{$_GET['q']}
A;
$f('x');`, "q", "strlen", true, true},
		{"request_name_in_match", "wp-content/plugins/evil/value-match.php",
			`<?php $f = match(true) { default => $_GET['q'] }; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_list_values", "wp-content/plugins/evil/value-list-values.php",
			`<?php [$f, $h] = [($_GET['q']), 'x']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_keyed_list", "wp-content/plugins/evil/value-keyed-list.php",
			`<?php ['b' => $h, 'a' => $f] = ['a' => $_GET['q'], 'b' => 'x']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_array_item", "wp-content/plugins/evil/value-array-item.php",
			`<?php $x = ['k' => $_GET['q']]; $x['k']('x');`, "q", "strlen", true, true},
		{"request_name_in_list_loop", "wp-content/plugins/evil/value-list-loop.php",
			`<?php foreach ([$_GET['q']] as $f) $f('x');`, "q", "strlen", true, true},
		{"request_name_in_method_chain", "wp-content/plugins/evil/value-method-chain.php",
			`<?php class A { function get() { return new stdClass; } } $o = new A; $f = $o->get()->x = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_list_in_chain", "wp-content/plugins/evil/value-list-in-chain.php",
			`<?php [$f] = [$h = $_GET['q']]; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_cast_chain", "wp-content/plugins/evil/value-cast-chain.php",
			`<?php $f = (string) $h = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_empty_text_chain", "wp-content/plugins/evil/value-empty-text-chain.php",
			`<?php $f = '' . $h = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_arrow_function_arm", "wp-content/plugins/evil/value-arrow-function-arm.php",
			`<?php $f = false ? fn(): int => 1 : $h = $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_braces_in_condition", "wp-content/plugins/evil/value-braces-in-condition.php",
			`<?php $z = ''; $h = ("{$z}" == '') ? $_GET['q'] : 'strlen'; $h('x');`, "q", "strlen", true, true},
		{"request_name_in_variable_join", "wp-content/plugins/evil/value-variable-join.php",
			`<?php $p = ''; $f = $p . $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_called_join", "wp-content/plugins/evil/value-called-join.php",
			`<?php $p = ''; call_user_func($p . $_GET['q'], 'x');`, "q", "strlen", true, true},
		{"request_name_in_possible_text_join", "wp-content/plugins/evil/value-possible-text-join.php",
			`<?php $p = ''; call_user_func((true ? $_GET['q'] : 'a') . $p, 'x');`, "q", "strlen", true, true},
		{"request_name_in_function_join", "wp-content/plugins/evil/value-function-join.php",
			`<?php $f = implode('', []) . $_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_fixed_prefix", "wp-content/plugins/evil/value-fixed-prefix.php",
			`<?php $f = 'str' . $_GET['q']; $f('x');`, "q", "len", true, true},
		{"request_name_in_string_of_two", "wp-content/plugins/evil/value-string-of-two.php",
			`<?php $p = ''; $f = "$p{$_GET['q']}"; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_bitwise_text", "wp-content/plugins/evil/value-bitwise-text.php",
			`<?php $f = $_GET['q'] ^ '      '; $f('x');`, "q", "STRLEN", true, true},
		{"request_name_in_inverted_text", "wp-content/plugins/evil/value-inverted-text.php",
			`<?php $f = ~$_GET['q']; $f('x');`, "q", "strlen", true, true},
		{"request_name_in_array_sum", "wp-content/plugins/evil/value-array-sum.php",
			`<?php $x = [] + $_GET; $x['q']('x');`, "q", "strlen", true, true},
		{"request_name_in_new_condition", "wp-content/plugins/evil/value-new-condition.php",
			`<?php new stdClass and $_GET['q']('x');`, "q", "strlen", true, true},
		{"request_name_in_new_close_tag", "wp-content/plugins/evil/value-new-close-tag.php",
			`<?php $o = new stdClass ?><?php $_GET['q']('x');`, "q", "strlen", true, true},
		{"legit_inverted_flags_assert", "wp-content/plugins/foo/value-inverted-flags.php",
			`<?php $n = (int) $_GET['q']; assert(~$n); echo 'SAFE';`, "q", "yes", false, false},
		{"legit_choice_condition", "wp-content/plugins/foo/value-choice-condition.php",
			`<?php $_GET['q'] ? 1 : 2; echo 'SAFE', ($_GET['q'] === 'a' ? 'strlen' : 'trim')('x');`, "q", "yes", false, false},
		{"legit_other_element", "wp-content/plugins/foo/value-other-element.php",
			`<?php $x = ['cb' => 'strlen']; $x['title'] = $_GET['q']; echo 'SAFE', $x['cb']('x');`, "q", "yes", false, false},
		{"legit_other_property", "wp-content/plugins/foo/value-other-property.php",
			`<?php $o = new stdClass; $o->cb = 'strlen'; $o->title = $_GET['q']; echo 'SAFE', ($o->cb)('x');`, "q", "yes", false, false},
		{"legit_method_named_as_property", "wp-content/plugins/foo/value-method-named-as-property.php",
			`<?php class A { public $k; function k($v) { return $v; } } $o = new A; $o->k = $_GET['q']; echo 'SAFE', $o->k('x');`, "q", "yes", false, false},
		{"legit_other_list_value", "wp-content/plugins/foo/value-other-list-value.php",
			`<?php [$t, $f] = [$_GET['q'], 'strlen']; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_match_subject", "wp-content/plugins/foo/value-match-subject.php",
			`<?php $f = match($_GET['q']) { 'a' => 'strlen', default => 'trim' }; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_prefixed_string", "wp-content/plugins/foo/value-prefixed-string.php",
			`<?php function show_yes($v) { return $v; } $f = "show_{$_GET['q']}"; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_braces_in_test", "wp-content/plugins/foo/value-braces-in-test.php",
			`<?php $f = "{$_GET['q']}" === 'a' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_chained_condition", "wp-content/plugins/foo/chain-choice.php",
			`<?php $f = ($h = $_GET['q']) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_chained_comparison", "wp-content/plugins/foo/chain-compare.php",
			`<?php $f = ($h = $_GET['q']) === 'yes' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_assignments_in_separate_arguments", "wp-content/plugins/foo/chain-arguments.php",
			`<?php max($f = 'strlen', $h = $_GET['q']); echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_copied", "wp-content/plugins/evil/copied.php",
			`<?php $a = $_GET['q']; $f = $a; $f('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"request_name_after_long_list", "wp-content/plugins/evil/long-list.php",
			"<?php $x = [" + strings.Repeat("0, ", 70000) + "$_GET['q']]; $x[70000]('x'); echo 'UNSAFE';", "q", "strlen", true, true},
		{"request_name_returned_by_own_function", "wp-content/plugins/evil/own.php",
			`<?php function same($v) { return $v; } $f = same($_GET['q']); $f('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"legit_copy_only_tested", "wp-content/plugins/foo/copied.php",
			`<?php $a = $_GET['q']; $b = $a; $f = $b === 'yes' ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"legit_own_function_picks_name", "wp-content/plugins/foo/own.php",
			`<?php function resolve($p) { return $p === 'yes' ? 'strlen' : 'trim'; } $f = resolve($_GET['q']); echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_with_trim_mask", "wp-content/plugins/foo/mask-call.php",
			`<?php (\trim(\strval($_GET['q']), ' '))('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"legit_request_is_trim_mask", "wp-content/plugins/foo/mask.php",
			`<?php $f = \trim('-strlen-', $_GET['mask']); echo 'SAFE', $f('x');`, "mask", "-", false, false},
		{"legit_trimmed_choice_with_default", "wp-content/plugins/foo/choice.php",
			`<?php $f = \trim($_GET['q'] ?? '') ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_trimmed_with_default", "wp-content/plugins/foo/default.php",
			`<?php $f = \trim($_GET['q'] ?? 'trim'); $f('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"request_name_default_direct_call", "wp-content/plugins/foo/default-call.php",
			`<?php \trim($_GET['q'] ?? 'trim')('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"legit_choice_inside_trim", "wp-content/plugins/foo/inner-choice.php",
			`<?php \trim($_GET['q'] ?? false ? 'strlen' : 'trim')('x'); echo 'SAFE';`, "q", "yes", false, false},
		{"legit_trimmed_grouped_choice", "wp-content/plugins/foo/grouped.php",
			`<?php $f = \trim(($_GET['q'] ?? '')) ? 'strlen' : 'trim'; echo 'SAFE', $f('x');`, "q", "yes", false, false},
		{"request_name_with_conditional_mask", "wp-content/plugins/foo/conditional-mask.php",
			`<?php \trim($_GET['q'] ?? 'trim', isset($_GET['dash']) ? '-' : ' ')('x'); echo 'UNSAFE';`, "q", "strlen", true, true},
		{"legit_trimmed_lookup", "wp-content/plugins/foo/lookup.php",
			`<?php function format_for($key) { return $key === 'x' ? 'trim' : 'strlen'; } \format_for(\trim($_GET['q']))('x'); echo 'SAFE';`, "q", "x", false, false},
		{"legit_trim_mask_on_method", "wp-content/plugins/foo/method.php",
			`<?php class Formatter { function trim($key, $fallback) { return $fallback; } } $obj = new Formatter; $obj->trim($_GET['q'], 'strlen')('x'); echo 'SAFE';`, "q", "x", false, false},
		{"request_name_through_global", "wp-content/plugins/evil/global.php",
			`<?php $f = $_GET['f']; function run() { global $f; $f($_GET['q']); } run();`, "q", "id", true, true},
		{"request_name_after_comparison", "wp-content/plugins/evil/choice.php",
			`<?php call_user_func($_GET['q'] === 'x' ? 'trim' : $_GET['f'], $_GET['q']);`, "q", "id", true, true},
		{"named_sink_after_comparison", "wp-content/plugins/evil/choice-lit.php",
			`<?php call_user_func($_GET['q'] === 'x' ? 'trim' : 'system', $_GET['q']);`, "q", "id", true, true},
		{"server_key_only_starts_like_a_fixed_one", "wp-content/plugins/evil/server-key.php",
			`<?php system($_SERVER['DOCUMENT_ROOT' === 'x' ? 'a' : 'HTTP_X']);`, "q", "id", true, true},
		{"namespace_relative_sink_in_global_block", "wp-content/plugins/evil/blocks.php",
			`<?php namespace A { class B {} } namespace { namespace\system($_GET['q']); }`, "q", "id", true, true},
		{"request_name_joined_with_nothing", "wp-content/plugins/evil/concat.php",
			`<?php call_user_func($_GET['q'] . '', 'x');`, "q", "trim", true, true},
		{"request_name_assigned_in_call", "wp-content/plugins/evil/assign.php",
			`<?php call_user_func($f = $_GET['q'], 'x');`, "q", "trim", true, true},
		{"request_name_after_empty_string", "wp-content/plugins/evil/prepend.php",
			`<?php call_user_func('' . trim($_GET['q']), 'x');`, "q", "trim", true, true},
		{"request_name_assigned_to_element", "wp-content/plugins/evil/element.php",
			`<?php call_user_func($callbacks['first'] = $_GET['q'], 'x');`, "q", "trim", true, true},
		{"request_name_in_first_arm", "wp-content/plugins/evil/first.php",
			`<?php call_user_func($_GET['q'] ? $_GET['q'] : ('x' === 'y' ? 'trim' : 'strlen'), 'x');`, "q", "trim", true, true},
		{"request_name_in_shorthand_choice", "wp-content/plugins/evil/shorthand.php",
			`<?php call_user_func(($_GET['q'] . "") ?: 'strlen', 'x');`, "q", "trim", true, true},
		{"request_name_with_default", "wp-content/plugins/evil/default.php",
			`<?php call_user_func($_GET['q'] ?? ('x' === 'y' ? 'trim' : 'strlen'), 'x');`, "q", "trim", true, true},
		{"assert_stored_request", "wp-content/plugins/evil/assert-var.php",
			`<?php $c = $_GET['x']; assert($c);`, "x", "1", true, true},
		{"assert_stripped_request", "wp-content/plugins/evil/assert-strip.php",
			`<?php @assert(stripslashes($_GET['x']));`, "x", "1", true, true},
		{"request_in_old_interpolation", "wp-content/plugins/evil/brace.php",
			`<?php system("${_GET['q']}");`, "q", "id", true, true},
		{"request_through_globals", "wp-content/plugins/evil/globals.php",
			`<?php system($GLOBALS['_GET']['q']);`, "q", "id", true, true},
		{"eval_hex_payload", "wp-content/plugins/evil/hex.php",
			`<?php eval(hex2bin('6563686f20313b'));`, "", "", true, true},
		{"padded_inside_function_name", "wp-content/plugins/evil/pad-key.php",
			"<?php $_GET[substr('fz', 0, /*" + strings.Repeat("x", 70000) + "*/1)]($_GET['q']);", "q", "id", true, true},
		{"padded_inside_condition", "wp-content/plugins/evil/pad-isset.php",
			"<?php $f = isset($_GET['q'], $_GET['f']/*" + strings.Repeat("x", 70000) + "*/) ? $_GET['f'] : ''; $f($_GET['q']);", "q", "id", true, true},
		{"blocked_upload_index", "wp-content/uploads/index.php",
			"<?php echo 'SAFE';", "", "", true, true},
		{"index_named_plugin_webshell", "wp-content/plugins/evil/index.php",
			"<?php function run() { system($_GET['c']); } echo 'UNSAFE';", "", "", true, true},

		// A weak single-letter parameter carrying an ordinary value is not a
		// webshell probe. These used to be logged and buried the real ones.
		{"legit_get_only_plugin_endpoint", "wp-content/plugins/woocommerce/api.php",
			"<?php echo isset($_GET['c']) ? 'SAFE' : 'MISSING';", "c", "", false, false},
		{"legit_pdo_method_exec", "wp-content/plugins/foo/db.php",
			"<?php function save($pdo) { $pdo->exec('SELECT 1'); } echo $_GET['c'] ? 'SAFE' : 'MISSING';", "c", "", false, false},
		{"legit_spaced_method_exec", "wp-content/plugins/foo/spaced-db.php",
			"<?php function save($pdo) { $pdo -> /* driver method */ exec('SELECT 1'); } echo $_GET['c'] ? 'SAFE' : 'MISSING';", "c", "", false, false},
		{"legit_static_method_exec", "wp-content/plugins/foo/static-db.php",
			"<?php function save() { Database :: exec('SELECT 1'); } echo $_GET['c'] ? 'SAFE' : 'MISSING';", "c", "", false, false},
		{"legit_exec_function_declaration", "wp-content/plugins/foo/namespaced.php",
			"<?php namespace ShieldTest; function exec($value) { return $value; } echo $_GET['c'] ? 'SAFE' : 'MISSING';", "c", "", false, false},
		{"legit_sink_names_in_comments_and_strings", "wp-content/plugins/foo/help.php",
			"<?php // Never call exec(\n$help = 'eval(base64_decode('; echo $_GET['c'] ? 'SAFE' : $help;", "c", "", false, false},
		{"legit_base64_decode_without_eval", "wp-content/plugins/foo/decode.php",
			"<?php echo base64_decode('U0FGRQ==');", "", "", false, false},
		{"legit_eval_without_request", "wp-content/plugins/foo/template.php",
			"<?php $t = 'echo 1;'; eval($t); echo 'SAFE';", "", "", false, false},
		{"legit_eval_method", "wp-content/plugins/foo/redis.php",
			"<?php function run($r) { return $r->eval($_GET['k']); } echo 'SAFE';", "", "", false, false},
		{"legit_sql_backticks", "wp-content/plugins/foo/sql.php",
			"<?php $t = 'wp_posts'; $id = isset($_GET['c']) ? 1 : 0; $q = \"SELECT * FROM `$t` WHERE `id` = $id\"; // `x`\necho 'SAFE';", "c", "", false, false},
		{"legit_request_argument_to_callback", "wp-content/plugins/foo/callback.php",
			"<?php $f = 'trim'; $x = isset($_GET['c']) ? $f($_GET['c']) : ''; echo 'SAFE';", "c", "", false, false},
		{"legit_request_condition", "wp-content/plugins/foo/condition.php",
			"<?php if (@$_GET['c']) ('trim')('x'); $a = array_map('trim', $_GET); echo 'SAFE';", "", "", false, false},
		{"legit_constant_named_eval", "wp-content/plugins/foo/const.php",
			`<?php class Cmd { const EVAL = 'EVAL'; } $id = isset($_GET['id']) ? (int) $_GET['id'] : 0; echo "SAFE";`, "id", "5", false, false},
		{"legit_same_name_in_two_functions", "wp-content/plugins/foo/scopes.php",
			`<?php function name() { $cb = isset($_GET['cb']) ? $_GET['cb'] : ''; return htmlspecialchars($cb); }
function each_item($items, $cb) { foreach ($items as $i) $cb($i); } echo "SAFE";`, "cb", "x", false, false},
		{"legit_action_dispatch", "wp-content/plugins/foo/dispatch.php",
			`<?php class Api { function status() { echo "SAFE"; } static function other() {} }
$action = isset($_GET['action']) ? $_GET['action'] : 'status'; $api = new Api;
if ($action === 'status') $api->$action(); else Api::$action();`, "action", "status", false, false},
		{"legit_assert_on_request_method", "wp-content/plugins/foo/assert.php",
			`<?php assert(isset($_GET['id'])); assert($_GET['id'] === '5'); echo "SAFE";`, "id", "5", false, false},
		{"legit_callback_chosen_by_request", "wp-content/plugins/foo/chosen.php",
			`<?php call_user_func($_GET['format'] === 'json' ? 'json_encode' : 'trim', 'x'); $f = isset($_GET['x']) ? 'trim' : 'strlen'; $f('a'); echo "SAFE";`, "format", "json", false, false},
		{"legit_callback_with_command_like_prefix", "wp-content/plugins/foo/prefix.php",
			`<?php function system_status($id) { echo "SAFE"; } call_user_func('system' . '_status', $_GET['id']);`, "id", "5", false, false},
		{"legit_callback_with_fixed_suffix", "wp-content/plugins/foo/suffix.php",
			`<?php function page_status() { echo "SAFE"; } call_user_func($_GET['page'] . '_status');`, "page", "page", false, false},
		{"legit_assert_joined_comparison", "wp-content/plugins/foo/compare.php",
			`<?php assert($_GET['id'] . 'px' === '5px'); echo "SAFE";`, "id", "5", false, false},
		{"legit_callback_chosen_by_joined_value", "wp-content/plugins/foo/format.php",
			`<?php call_user_func(($_GET['format'] . '.xml') === 'data.xml' ? 'trim' : 'strlen', 'x'); echo "SAFE";`, "format", "data", false, false},
		{"legit_callback_chosen_by_flags", "wp-content/plugins/foo/flags.php",
			`<?php call_user_func($_GET['flags'] & 1 ? 'trim' : 'strlen', 'x'); echo "SAFE";`, "flags", "1", false, false},
		{"legit_callback_assigned_fixed_name", "wp-content/plugins/foo/fixed.php",
			`<?php $f = $_GET['id']; call_user_func($f = 'trim', 'x'); echo "SAFE";`, "id", "5", false, false},
		{"legit_assert_assignment", "wp-content/plugins/foo/set.php",
			`<?php assert($ok = isset($_GET['id'])); echo "SAFE";`, "id", "5", false, false},
		{"legit_assert_bitmask", "wp-content/plugins/foo/mask.php",
			`<?php $flags = (int) $_GET['flags']; assert($flags & 1); echo "SAFE";`, "flags", "1", false, false},
		{"legit_assert_on_property_and_arithmetic", "wp-content/plugins/foo/property.php",
			`<?php class Box { public $item; function check() { $n = 4; assert($this->item instanceof Box); assert($n % 2 === 0); echo "SAFE"; } }
$id = $_GET['id']; $box = new Box; $box->item = $box; $box->check();`, "id", "5", false, false},
		{"legit_map_of_functions", "wp-content/plugins/foo/map.php",
			`<?php $map = array('5' => 'trim'); $f = $map[$_GET['id']]; $f('a'); echo "SAFE";`, "id", "5", false, false},
		{"legit_sink_availability_check", "wp-content/plugins/foo/available.php",
			`<?php $id = $_GET['id']; $can = function_exists('exec') && !in_array('exec', array('system')); echo "SAFE";`, "id", "5", false, false},
		{"legit_eval_beside_document_root", "wp-content/plugins/foo/root.php",
			`<?php $root = $_SERVER['DOCUMENT_ROOT']; eval('echo "SAFE";');`, "", "", false, false},
		{"legit_large_endpoint", "wp-content/plugins/foo/large.php",
			"<?php $x = isset($_GET['c']); " + strings.Repeat("$a = array('system(', \"exec\"); ", 8000) + "echo 'SAFE';", "", "", false, false},
		{"legit_large_literal", "wp-content/plugins/foo/literal.php",
			"<?php $x = isset($_GET['c']); $a = array(" + strings.Repeat("'k', ", 40000) + "); echo 'SAFE';", "", "", false, false},
		{"legit_data_after_halt_compiler", "wp-content/plugins/foo/halt.php",
			"<?php echo 'SAFE'; __halt_compiler(); system($_GET['c']); eval($_POST['x']);", "", "", false, false},
		{"normal_wordpress_front_controller", "index.php",
			"<?php function dormant_shell() { system($_GET['c']); } echo 'SAFE';", "c", "", false, false},

		// WordPress core's own asset loaders take c=0 as a compression flag.
		// Every admin page view hit this, which is how one scanner probe got
		// lost among thousands of ordinary requests.
		{"wordpress_core_style_loader", "wp-admin/load-styles.php",
			"<?php echo isset($_GET['c']) ? 'SAFE' : 'MISSING';", "c", "0", false, false},

		// A weak name still counts once the value looks like a command.
		{"weak_param_shell_metacharacter", "wp-content/plugins/foo/api.php",
			"<?php echo 'SAFE';", "c", ";id", false, true},
		{"weak_param_binary_path", "wp-content/plugins/foo/api2.php",
			"<?php echo 'SAFE';", "c", "/bin/sh", false, true},
		{"weak_param_bare_binary_name", "wp-content/plugins/foo/api3.php",
			"<?php echo 'SAFE';", "c", "whoami", false, true},

		// A parameter actually named cmd is a webshell convention whatever it
		// carries, so it is logged on its name alone.
		{"strong_param_name_always_logged", "wp-content/plugins/foo/api4.php",
			"<?php echo 'SAFE';", "cmd", "1", false, true},
		{"front_controller_parameter", "index.php",
			"<?php echo 'SAFE';", "cmd", "id", false, true},
		{"oversized_parameter_source", "index.php",
			"<?php echo 'SAFE'; /*" + strings.Repeat("x", 65536) + "*/", "cmd", "id", false, true},

		// A packed webshell builds its sink name at runtime, so source
		// inspection finds nothing and this event is the only trace. It hands
		// the command in base64: aWQ= is "id".
		{"weak_param_base64_command", "wp-content/plugins/foo/api5.php",
			"<?php echo 'SAFE';", "c", "aWQ=", false, true},

		// Base64 that decodes to nothing command-like stays quiet.
		{"weak_param_base64_noise", "wp-content/plugins/foo/api6.php",
			"<?php echo 'SAFE';", "c", "dGVzdA==", false, false},

		// base64url swaps +/ for -_ and is what a parameter actually carries:
		// aWQ-L3RtcC94 is "id>/tmp/x".
		{"weak_param_base64url_command", "wp-content/plugins/foo/api8.php",
			"<?php echo 'SAFE';", "c", "aWQ-L3RtcC94", false, true},

		// No ordinary flag is kilobytes long.
		{"weak_param_oversized_value", "wp-content/plugins/foo/api7.php",
			"<?php echo 'SAFE';", "c", strings.Repeat("A", 900), false, true},
	}
	for _, shieldCase := range shields {
		t.Run(shieldCase.name, func(t *testing.T) {
			web := phpShieldForWeb(t, shieldCase.content)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					caseDir := filepath.Join(base, shieldCase.name, tc.name)
					logPath := filepath.Join(caseDir, "events.log")
					content := phpShieldWithFileTransport(t, web, logPath)
					shield := filepath.Join(caseDir, "php_shield.php")
					script := filepath.Join(caseDir, tc.rel)
					if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(shield, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(script, []byte(tc.body), 0o644); err != nil {
						t.Fatal(err)
					}

					cmd := exec.Command(php, "-d", "auto_prepend_file="+bootstrap, script)
					cmd.Env = append(os.Environ(),
						"CSM_SHIELD_TEST_FILE="+shield,
						"CSM_SHIELD_TEST_PARAM="+tc.requestParam,
						"CSM_SHIELD_TEST_PARAM_VALUE="+tc.requestValue,
					)
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("php failed: %v (output: %q)", err, string(out))
					}
					blocked := strings.Contains(string(out), "403 Forbidden")
					if blocked != tc.blocked {
						t.Errorf("blocked=%v, want %v (output: %q)", blocked, tc.blocked, string(out))
					}
					if !tc.blocked && !strings.Contains(string(out), "SAFE") {
						t.Errorf("safe script did not run (output: %q)", string(out))
					}

					logged := false
					if data, readErr := os.ReadFile(logPath); readErr == nil {
						logged = strings.Contains(string(data), "ua=shield-test details=")
						if strings.Contains(string(data), "WEBSHELL_PARAM") {
							digest := "-"
							if len(tc.body) <= 65536 {
								digest = fmt.Sprintf("%x", sha256.Sum256([]byte(tc.body)))
							}
							if !strings.Contains(string(data), "WEBSHELL_PARAM sha256="+digest+" ip=") {
								t.Errorf("parameter event lacks its bounded source fingerprint: %q", data)
							}
						}
					} else if !os.IsNotExist(readErr) {
						t.Fatal(readErr)
					}
					if logged != tc.logged {
						t.Errorf("event logged=%v, want %v", logged, tc.logged)
					}
				})
			}
		})
	}
}

func phpShieldWithFileTransport(t *testing.T, content, logPath string) string {
	t.Helper()
	// Replace the availability check too. The file transport needs no socket.
	start := strings.Index(content, "$socket = false;")
	if start < 0 {
		t.Fatal("PHP Shield socket transport start not found")
	}
	const endMarker = "@fclose($socket);"
	end := strings.Index(content[start:], endMarker)
	if end < 0 {
		t.Fatal("PHP Shield socket transport end not found")
	}
	end += start + len(endMarker)
	phpPath := strings.ReplaceAll(filepath.ToSlash(logPath), "'", "\\'")
	replacement := "$sent = @file_put_contents('" + phpPath + "', $line, FILE_APPEND);"
	return content[:start] + replacement + content[end:]
}

// CLI builds can skip the entire Shield and always skip plugin preludes.
// Model PHP-FPM in the test copy so both decisions see a web request.
func phpShieldForWeb(t *testing.T, content string) string {
	t.Helper()
	if !strings.Contains(content, "PHP_SAPI") {
		t.Fatal("PHP Shield does not check PHP_SAPI")
	}
	return strings.ReplaceAll(content, "PHP_SAPI", "'fpm-fcgi'")
}
