package cmsconfig

import (
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
)

const (
	undecided = "?"
	absent    = "-"
	siteDir   = "/home/alice/public_html"
)

// wpCase is one wp-config.php. want maps a constant, or a variable written as
// $name, to its value, undecided or absent. The same table runs through real
// PHP in TestMatchesPHP.
type wpCase struct {
	name  string
	src   string
	files map[string]string
	want  map[string]string
	// phpRefuses marks a file PHP refuses to run, so there is no value to match.
	phpRefuses bool
}

const wpTail = "\nrequire_once ABSPATH . 'wp-settings.php';\n"

func db(want string) map[string]string     { return map[string]string{"DB_NAME": want} }
func prefix(want string) map[string]string { return map[string]string{"$table_prefix": want} }

var wpCases = []wpCase{
	{name: "stock file", src: `<?php
/** The name of the database for WordPress */
define( 'DB_NAME', 'real' );
define( "DB_USER", "u" );
define( 'DB_PASSWORD', 'p\'a\\ss"$x' );
define( 'DB_HOST', 'localhost:3307' );
define( 'AUTH_KEY', '*/ ?> <?php /* // # ' );
$table_prefix = 'wp_';
define( 'WP_DEBUG', false );
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
` + wpTail, want: map[string]string{
		"DB_NAME": "real", "DB_USER": "u", "DB_PASSWORD": `p'a\ss"$x`, "DB_HOST": "localhost:3307", "$table_prefix": "wp_",
	}},
	{name: "nothing set", src: "<?php" + wpTail, want: map[string]string{"DB_NAME": absent, "$table_prefix": absent}},

	// Decoys: PHP keeps the first constant and the last variable.
	{name: "second define", src: "<?php define('DB_NAME','real'); define('DB_NAME','decoy');", want: db("real")},
	{name: "block comment", src: "<?php define('DB_NAME','real');\n/*\ndefine('DB_NAME','decoy');\n*/", want: db("real")},
	{name: "comment first", src: "<?php\n/* define('DB_NAME','decoy'); */\ndefine('DB_NAME','real');", want: db("real")},
	{name: "unterminated comment", src: "<?php define('DB_NAME','real'); /* define('DB_NAME','decoy');", want: db("real")},
	{name: "line comment ends at close tag", src: "<?php // ?><?php define('DB_NAME','real');\ndefine('DB_NAME','decoy');", want: db("real")},
	{name: "line comment ends at carriage return", src: "<?php // x\rdefine('DB_NAME','real');\ndefine('DB_NAME','decoy');", want: db("real")},
	{name: "define in a string", src: "<?php $x = \"\ndefine('DB_NAME','decoy');\n\"; define('DB_NAME','real');", want: db("real")},
	{name: "define in inline text", src: "define('DB_NAME','decoy');\n<?php define('DB_NAME','real'); ?>\ndefine('DB_NAME','decoy');", want: db("real")},
	{name: "define after halt", src: "<?php $table_prefix='real_'; __halt_compiler(); $table_prefix='decoy_';", want: prefix("real_")},
	{name: "const statement", src: "<?php const DB_NAME = 'real', DB_USER = 'u'; define('DB_NAME','decoy');", want: map[string]string{"DB_NAME": "real", "DB_USER": "u"}},
	{name: "escaped key", src: `<?php define("DB\x5fNAME",'real'); define('DB_NAME','decoy');`, want: db("real")},
	{name: "octal escape", src: `<?php define("DB\137NAME","re\141l"); define('DB_NAME','decoy');`, want: db("real")},
	{name: "joined key", src: `<?php define('DB_'.'NAME','re'.'al'); define('DB_NAME','decoy');`, want: db("real")},
	{name: "qualified and cased call", src: `<?php \DEFINE('DB_NAME','real'); define('DB_NAME','decoy');`, want: db("real")},
	{name: "comment inside call", src: `<?php define /* x */ ( # y
 'DB_NAME' , 'real' ) ; define('DB_NAME','decoy');`, want: db("real")},
	{name: "two on one line", src: "<?php define('DB_NAME','real');define('DB_USER','u');", want: map[string]string{"DB_NAME": "real", "DB_USER": "u"}},
	{name: "value over two lines", src: "<?php define(\n'DB_NAME',\n'real'\n);", want: db("real")},
	{name: "unquoted number", src: "<?php define('DB_PASSWORD', 12345);", want: map[string]string{"DB_PASSWORD": "12345"}},
	{name: "other case is another constant", src: "<?php define('db_name','decoy'); define('DB_NAME','real');", want: db("real")},
	{name: "last prefix wins", src: "<?php $table_prefix='decoy_'; $table_prefix = 'real_';" + wpTail, want: prefix("real_")},
	{name: "prefix after WordPress loaded", src: "<?php $table_prefix='real_';" + wpTail + "$table_prefix='decoy_';", want: prefix("real_")},
	{name: "prefix after a relative path to WordPress", src: "<?php $table_prefix='real_'; require_once(dirname(__FILE__) . '/wp-settings.php'); $table_prefix='decoy_';", want: prefix("real_")},
	{name: "bootstrap with trailing slash", src: "<?php $table_prefix='early_'; @include __DIR__.'/wp-settings.php/'; $table_prefix='real_';" + wpTail, want: prefix("real_")},
	{name: "bootstrap with trailing dot", src: "<?php $table_prefix='early_'; @include __DIR__.'/wp-settings.php/.'; $table_prefix='real_';" + wpTail, want: prefix("real_")},
	{name: "prefix text elsewhere", src: "<?php $table_prefix='real_'; $x = '$table_prefix'; $y['table_prefix']='decoy_';" + wpTail, want: prefix("real_")},
	{name: "prefix built in steps", src: "<?php $a = 're'; $table_prefix = $a . 'al'; $table_prefix .= '_';" + wpTail, want: prefix("real_")},
	{name: "prefix unset", src: "<?php $table_prefix='decoy_'; unset($table_prefix);" + wpTail, want: prefix(absent)},
	{name: "ignored assignment to a superglobal", src: "<?php $_SERVER['HTTPS']='on'; define('DB_NAME','real');", want: db("real")},

	{name: "upper case hex escape", src: `<?php define("DB\X5fNAME","re\X61l"); define('DB_NAME','other');`, want: db("real")},
	{name: "cast with horizontal space", src: "<?php define('DB_NAME',( String\t) -2);", want: db("-2")},
	{name: "legacy close tag in line comment", src: "<?php // %>\ndefine('DB_NAME','one'); ?><?php define('DB_NAME','two');", want: db(undecided)},
	{name: "markup in line comment", src: "<?php // <b>x</b> </script>\ndefine('DB_NAME','real');", want: db("real")},
	{name: "cast separated by a comment", src: "<?php define('string',1); define('DB_NAME',(string /* comment */) -2);", want: db(undecided)},
	{name: "cast separated by newline", src: "<?php define('string',1); define('DB_NAME',(string\n) -2);", want: db(undecided)},
	{name: "qualified magic name", src: `<?php define('__DIR__',''); if (\__DIR__) define('DB_NAME','other'); define('DB_NAME','real');`, want: db(undecided)},
	{name: "case insensitive redefinition", src: "<?php define('DB_NAME','one',true); define('DB_NAME','two');", want: db(undecided)},
	{name: "extra define arguments", src: "<?php define('DB_NAME','one',false,1); define('DB_NAME','two');", want: db(undecided)},
	{name: "unset evaluates its key", src: "<?php $a=[]; unset($a[define('DB_NAME','real')]); define('DB_NAME','other');", want: db(undecided)},
	{name: "isset skips later keys", src: "<?php $a=[]; $b=null; isset($b,$a[define('DB_NAME','other')]); define('DB_NAME','real');", want: db(undecided)},
	{name: "isset unknown first argument", src: "<?php $a=[]; isset($wp_did_header,$a[define('DB_NAME','real')]); define('DB_NAME','other');", want: db(undecided)},
	{name: "index computed before right side", src: "<?php $a=[]; $i=0; $a[$i=1]=($i=2); define('DB_NAME',$i);", want: db(undecided)},
	{name: "deferred operand", src: "<?php $x='one'; define('DB_NAME',$x.($x='two'));", want: db(undecided)},
	{name: "deferred array key", src: "<?php $i=1; $a=[$i=>($i=2)]; define('DB_NAME',$a[1] ?? 'none');", want: db(undecided)},
	{name: "compound write", src: "<?php $x='one'; $x.=($x='two'); define('DB_NAME',$x);", want: db(undecided)},
	{name: "string offset assignment result", src: "<?php $x='start'; define('DB_NAME',$x[0]='abc');", want: db(undecided)},
	{name: "autoload class constant", src: "<?php function __autoload($class) { define('DB_NAME','real'); } $x=Example::VALUE; define('DB_NAME','other');", want: db(undecided)},

	{name: "non ASCII constant is not a cast", src: "<?php define('str\u0130ng',1); define('DB_NAME',(str\u0130ng) -2);", want: db(undecided)},
	{name: "non ASCII magic name", src: "<?php define('__D\u0130R__',false); if (__D\u0130R__) define('DB_NAME','other'); define('DB_NAME','real');", want: db(undecided)},
	{name: "invalid third argument on older PHP", src: "<?php define('DB_NAME','other',[]); define('DB_NAME','real');", want: db(undecided)},
	{name: "dirname levels require PHP 7", src: "<?php if (dirname(__FILE__,1)) define('DB_NAME','other'); define('DB_NAME','real');", want: db(undecided)},
	{name: "constant defined while storing", src: "<?php $a=['x'=>'real']; $a[DB_USER]=define('DB_USER','x'); define('DB_NAME',isset($a['DB_USER'])?'real':'other');", want: db(undecided)},
	{name: "a log can create an include", src: "<?php $p=__DIR__.'/generated.php'; error_log('text',3,$p); define('DB_NAME',file_exists($p)?'real':'other');", want: db(undecided)},
	{name: "warning creates a file", src: `<?php
$p=__DIR__.'/warning.log';
ini_set('error_log',$p);
ini_set('log_errors','1');
error_reporting(-1);
$x=$undefined;
define('DB_NAME',file_exists($p)?'real':'other');`, want: db(undecided)},
	{name: "warning can overwrite php_errormsg", src: "<?php $php_errormsg='first'; error_reporting(-1); $x=$missing; define('DB_NAME',$php_errormsg==='first'?'one':'two');", want: db(undecided)},
	{name: "logging with fixed settings", src: "<?php ini_set('error_log',__DIR__.'/warning.log'); define('DB_NAME','real');", want: db("real")},

	// Branches.
	{name: "false branch", src: "<?php if (false) { define('DB_NAME','decoy'); } define('DB_NAME','real');", want: db("real")},
	{name: "zero branch", src: "<?php if (0): define('DB_NAME','decoy'); elseif (''): define('DB_NAME','decoy2'); else: define('DB_NAME','real'); endif; define('DB_NAME','decoy3');", want: db("real")},
	{name: "dangling else", src: "<?php if (true) if (false) define('DB_NAME','decoy'); else define('DB_NAME','real');", want: db("real")},
	{name: "defined guard", src: "<?php if (!defined('DB_NAME')) { define('DB_NAME','real'); } defined('DB_NAME') || define('DB_NAME','decoy');", want: db("real")},
	{name: "defined or", src: "<?php defined('DB_NAME') or define('DB_NAME','real'); defined('DB_NAME') and $table_prefix='real_';" + wpTail, want: map[string]string{"DB_NAME": "real", "$table_prefix": "real_"}},
	{name: "ABSPATH is already set", src: "<?php if (!defined('ABSPATH')) { define('DB_NAME','decoy'); } define('DB_NAME','real');", want: db("real")},
	{name: "exit without WordPress", src: "<?php if (!defined('ABSPATH')) exit; if ($_SERVER['X'] ?? '') { die('no'); } define('DB_NAME','real');", want: db("real")},
	{name: "host branch", src: "<?php if ($_SERVER['HTTP_HOST']=='a') { define('DB_NAME','decoy'); } else { define('DB_NAME','real'); }", want: db(undecided)},
	{name: "host branch around one value", src: "<?php if ($_SERVER['HTTP_HOST']=='a') { define('DB_NAME','real'); } define('DB_NAME','decoy');", want: db(undecided)},
	{name: "host branch, same value", src: "<?php if ($_SERVER['HTTP_HOST']=='a') { define('DB_NAME','real'); define('WP_DEBUG',true); } else { define('DB_NAME','real'); }", want: db("real")},
	{name: "host branch after the value", src: "<?php define('DB_NAME','real'); if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strpos($_SERVER['HTTP_X_FORWARDED_PROTO'],'https')!==false) { $_SERVER['HTTPS']='on'; } define('DB_USER','u');", want: map[string]string{"DB_NAME": "real", "DB_USER": "u"}},
	{name: "entry point constant", src: "<?php if (defined('WP_USE_THEMES')) { define('DB_NAME','real'); } define('DB_NAME','decoy');", want: db(undecided)},
	{name: "own constant", src: "<?php define('WP_USE_THEMES',false); if (!WP_USE_THEMES) { define('DB_NAME','decoy'); } define('DB_NAME','real');", want: db(undecided)},
	{name: "unknown choice", src: "<?php define('DB_NAME', isset($_GET['x']) ? 'a' : 'b');", want: db(undecided)},
	{name: "known choice", src: "<?php define('DB_NAME', false ? 'decoy' : 'real'); $none = null; $table_prefix = $none ?? 'real_';" + wpTail, want: map[string]string{"DB_NAME": "real", "$table_prefix": "real_"}},
	{name: "variable set by WordPress", src: "<?php if (isset($wp_did_header)) { define('DB_NAME','real'); } define('DB_NAME','decoy');", want: db(undecided)},
	{name: "numeric strings", src: "<?php if ('1e1' == '10') { define('DB_NAME','real'); } define('DB_NAME','decoy');", want: db(undecided)},
	{name: "string comparison", src: "<?php $e='live'; if ($e === 'dev') { define('DB_NAME','decoy'); } elseif ($e == 'live') { define('DB_NAME','real'); }", want: db("real")},
	{name: "location comparison", src: "<?php if (__DIR__ === '" + siteDir + "') { define('DB_NAME','decoy'); } define('DB_NAME','real');", want: db(undecided)},
	{name: "return stops", src: "<?php $table_prefix='real_'; return; $table_prefix='decoy_';", want: prefix("real_")},
	{name: "exit after WordPress loaded in a branch", src: "<?php if ($_SERVER['X'] ?? '') { $table_prefix='real_'; require ABSPATH.'wp-settings.php'; exit; } $table_prefix='decoy_';" + wpTail, want: prefix(undecided)},
	{name: "loop", src: "<?php define('DB_NAME','real'); foreach (array('a','b') as $k => $v) { $y = $v; } $table_prefix='real_';" + wpTail, want: map[string]string{"DB_NAME": "real", "$table_prefix": "real_"}},
	{name: "loop sets the prefix", src: "<?php $table_prefix='decoy_'; foreach (array('a','b') as $v) { $table_prefix=$v; }" + wpTail, want: prefix(undecided)},
	{name: "loop carries a value", src: "<?php $a='decoy'; $b='decoy'; for ($i=0;$i<3;$i++) { $table_prefix=$b; $b=$a; $a='real'; }" + wpTail, want: prefix(undecided)},
	{name: "loop breaks", src: "<?php $table_prefix='real_'; while (true) { break; $table_prefix='decoy_'; }" + wpTail, want: prefix("real_")},
	{name: "loop second round", src: "<?php foreach (array(1,2) as $i) { if (defined('DB_USER')) define('DB_NAME','real'); define('DB_USER','u'); } define('DB_NAME','decoy');", want: map[string]string{"DB_NAME": undecided}},

	// Code that cannot be followed keeps what was already set.
	{name: "eval", src: "<?php define('DB_USER','u'); eval(\"define('DB_NAME','real');\"); define('DB_NAME','decoy');", want: map[string]string{"DB_USER": "u", "DB_NAME": undecided}},
	{name: "own function", src: "<?php function f() { define('DB_NAME','real'); } f(); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "own function, never called", src: "<?php if (!function_exists('f')) { function f() { define('DB_NAME','decoy'); } } define('DB_NAME','real');", want: db("real")},
	{name: "callback", src: "<?php call_user_func('define','DB_NAME','real'); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "variable function", src: "<?php $f='define'; $f('DB_NAME','real'); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "string function", src: "<?php 'define'('DB_NAME','real'); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "call inside a string", src: "<?php $f='define'; $x=\"{$f('DB_NAME','real')}\"; define('DB_NAME','decoy');", want: db(undecided)},
	{name: "call inside a heredoc", src: "<?php $f='define'; $x=<<<E\n{$f('DB_NAME','real')}\nE;\ndefine('DB_NAME','decoy');", want: db(undecided)},
	{name: "heredoc hides a decoy", src: "<?php $x=<<<'E'\n';define('DB_NAME','decoy');\nE;\ndefine('DB_NAME','real');", want: db("real")},
	{name: "heredoc that versions end differently", src: "<?php $x=<<<E\na\n  E;define('DB_NAME','real');\nE;\ndefine('DB_NAME','decoy');", want: db(undecided)},
	{name: "closure", src: "<?php (function(){ define('DB_NAME','real'); })(); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "object", src: "<?php class A { function __construct() { define('DB_NAME','real'); } } new A; define('DB_NAME','decoy');", want: db(undecided)},
	{name: "variable variable", src: "<?php $table_prefix='decoy_'; $n='table_prefix'; $$n='real_';" + wpTail, want: prefix(undecided)},
	{name: "GLOBALS", src: "<?php $table_prefix='decoy_'; $GLOBALS['table_prefix']='real_';" + wpTail, want: prefix(undecided)},
	{name: "reference", src: "<?php $table_prefix='decoy_'; $a=&$table_prefix; $a='real_';" + wpTail, want: prefix(undecided)},
	{name: "foreach by reference", src: "<?php $a=array('x'); foreach ($a as &$table_prefix) {} $table_prefix='decoy_'; $b=1;" + wpTail, want: prefix(undecided)},
	{name: "extract", src: "<?php $table_prefix='decoy_'; extract(array('table_prefix'=>'real_'));" + wpTail, want: prefix(undecided)},
	{name: "destructuring", src: "<?php $table_prefix='decoy_'; list($table_prefix)=array('real_');" + wpTail, want: prefix(undecided)},
	{name: "goto", src: "<?php goto a; define('DB_NAME','decoy'); a: define('DB_NAME','real');", want: db(undecided)},
	{name: "switch", src: "<?php define('DB_USER','u'); switch (1) { case 1: define('DB_NAME','real'); } define('DB_NAME','decoy');", want: map[string]string{"DB_USER": "u", "DB_NAME": undecided}},
	{name: "try", src: "<?php try { define('DB_NAME','real'); } finally { } define('DB_NAME','decoy');", want: db(undecided)},
	{name: "environment", src: "<?php define('DB_NAME', getenv('DB_NAME')); define('DB_USER', $_ENV['U'] ?? 'x');", want: map[string]string{"DB_NAME": undecided, "DB_USER": undecided}},
	{name: "case-insensitive define", src: "<?php define('db_name','real',true);", want: db(undecided)},
	{name: "unknown constant name", src: "<?php define($_SERVER['X'] ?? 'DB_NAME','real'); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "array value", src: "<?php define('DB_USER',array('x')); if (!defined('DB_USER')) { define('DB_NAME','real'); } define('DB_NAME','decoy');", want: db(undecided)},
	{name: "shell in backticks", src: "<?php $x=`true`; define('DB_NAME','real');", want: db(undecided)},
	{name: "socket setting", src: "<?php ini_set('mysqli.default_socket','/x'); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "harmless setting", src: "<?php @ini_set('display_errors', 0); @ini_set( 'memory_limit', '256M' ); set_time_limit(0); define('DB_NAME','real');", want: db("real")},
	{name: "polyfill with a side effect", src: "<?php if (!function_exists('str_contains')) { function str_contains($a,$b) { define('DB_NAME','real'); } } str_contains('a','b'); define('DB_NAME','decoy');", want: db(undecided)},
	{name: "arithmetic", src: "<?php define('DB_NAME', 1+1); define('WP_MEMORY_LIMIT', 64 * 1024); define('DB_USER','u');", want: map[string]string{"DB_NAME": undecided, "DB_USER": "u"}},
	{name: "class constant in an array", src: "<?php $a = array(\\PDO::ATTR_ERRMODE => 1, 'x' => PDO::class); define('DB_NAME','real');", want: db("real")},

	// Includes.
	{name: "local file", src: "<?php if (file_exists(__DIR__.'/local.php')) { include __DIR__.'/local.php'; } else { define('DB_NAME','decoy'); }",
		files: map[string]string{"local.php": "<?php define('DB_NAME','real');"}, want: db("real")},
	{name: "missing local file", src: "<?php if (file_exists(dirname(__FILE__).'/local.php')) { include dirname(__FILE__).'/local.php'; } else { define('DB_NAME','real'); }", want: db("real")},
	{name: "missing include", src: "<?php @include __DIR__.'/none.php'; define('DB_NAME','real');", want: db("real")},
	{name: "include before the define", src: "<?php include_once __DIR__ . DIRECTORY_SEPARATOR . 'inc/a.php'; define('DB_NAME','decoy');",
		files: map[string]string{"inc/a.php": "<?php require __DIR__.'/b.php';", "inc/b.php": "<?php define('DB_NAME','real');"}, want: db("real")},
	{name: "include above the site", src: "<?php require dirname(__DIR__).'/db.php'; require ABSPATH.'../db2.php';",
		files: map[string]string{"../db.php": "<?php define('DB_NAME','real');", "../db2.php": "<?php define('DB_NAME','decoy');"}, want: db("real")},
	{name: "include returns", src: "<?php $c = include __DIR__.'/c.php'; define('DB_NAME',$c['db']['name']); $table_prefix = $c['prefix'];" + wpTail,
		files: map[string]string{"c.php": "<?php return ['db'=>['name'=>'real'],'prefix'=>'real_']; "}, want: map[string]string{"DB_NAME": "real", "$table_prefix": "real_"}},
	{name: "include shares variables", src: "<?php $n='real'; include __DIR__.'/c.php'; define('DB_NAME',$m);",
		files: map[string]string{"c.php": "<?php $m=$n; return; $m='decoy';"}, want: db("real")},
	{name: "include loads WordPress", src: "<?php $table_prefix='decoy_'; include __DIR__.'/c.php'; $table_prefix='decoy_';",
		files: map[string]string{"c.php": "<?php $table_prefix='real_'; require ABSPATH.'wp-settings.php';"}, want: prefix("real_")},
	{name: "file named like WordPress elsewhere", src: "<?php $table_prefix='decoy_'; require __DIR__.'/x/wp-settings.php';" + wpTail,
		files: map[string]string{"x/wp-settings.php": "<?php $table_prefix='real_';"}, want: prefix("real_")},
	{name: "include_once twice", src: "<?php include_once __DIR__.'/c.php'; $table_prefix='real_'; include_once __DIR__.'/c.php';" + wpTail,
		files: map[string]string{"c.php": "<?php $table_prefix='decoy_';"}, want: prefix(undecided)},
	{name: "relative include", src: "<?php include 'c.php'; define('DB_NAME','decoy');", files: map[string]string{"c.php": "<?php define('DB_NAME','real');"}, want: db(undecided)},
	{name: "include that calls out", src: "<?php define('DB_USER','u'); include __DIR__.'/c.php'; define('DB_NAME','decoy');",
		files: map[string]string{"c.php": "<?php (function(){define('DB_NAME','real');})();"}, want: map[string]string{"DB_USER": "u", "DB_NAME": undecided}},
	{name: "include in a condition", src: "<?php if ((include __DIR__.'/c.php') === 'yes') { define('DB_NAME','real'); } define('DB_NAME','decoy');",
		files: map[string]string{"c.php": "<?php return 'yes';"}, want: db("real")},
	{name: "missing require", src: "<?php $table_prefix='real_'; if ($_SERVER['X'] ?? '') { require __DIR__.'/none.php'; }" + wpTail, want: prefix("real_")},

	{name: "halt in an include", src: "<?php $x=include __DIR__.'/c.php'; define('DB_NAME',$x === 1 ? 'real' : 'other');",
		files: map[string]string{"c.php": "<?php __halt_compiler(); data"}, want: db("real")},
	{name: "include binds below or", src: "<?php include __DIR__.'/c.php' or die; define('DB_NAME','real');",
		files: map[string]string{"c.php": "<?php define('DB_NAME','other');"}, want: db(undecided)},
	{name: "included file has a canonical name", src: "<?php include __DIR__.'/./c.php'; define('DB_NAME','real');",
		files: map[string]string{"c.php": "<?php include dirname(__FILE__).'local.php';", ".local.php": "<?php define('DB_NAME','other');"}, want: db("real")},
	{name: "dirname retains dot before suffix", src: "<?php include dirname(__DIR__.'/./unused').'local.php'; define('DB_NAME','other');",
		files: map[string]string{".local.php": "<?php define('DB_NAME','real');"}, want: db("real")},
	{name: "oversized bootstrap path", src: "<?php $table_prefix='early_'; @include __DIR__.'" + strings.Repeat("/", 4096) + "wp-settings.php'; $table_prefix='real_';" + wpTail, want: prefix(undecided)},
	{name: "bootstrap through uncertain parent", src: "<?php $table_prefix='early_'; @include __DIR__.'/absent/../wp-settings.php'; $table_prefix='late_';" + wpTail, want: prefix(undecided)},
	{name: "dirname with parent component", src: "<?php include dirname(__DIR__.'/folder/../sub/c.php').'/d.php'; define('DB_NAME','other');", want: db(undecided)},

	// Files PHP refuses, or reads differently from one version to the next.
	{name: "namespace", src: "<?php namespace a; const DB_NAME='decoy'; \\define('DB_NAME','real');", want: db(undecided)},
	{name: "attribute or comment", src: "<?php\n#[A] define('DB_NAME','decoy');\ndefine('DB_NAME','real');", want: db(undecided), phpRefuses: true},
	{name: "short open tag", src: "<? define('DB_NAME','real'); ?><?php define('DB_NAME','decoy');", want: db(undecided)},
	{name: "script tag", src: "<script language=\"php\">define('DB_NAME','real');</script><?php define('DB_NAME','decoy');", want: db(undecided)},
	{name: "named argument", src: "<?php define(value: 'real', constant_name: 'DB_NAME'); define('DB_NAME','decoy');", want: db(undecided), phpRefuses: true},
	{name: "syntax error", src: "<?php define('DB_NAME','real'; ", want: db(undecided), phpRefuses: true},
}

// readFrom serves the files of a case. A name the case does not list is missing.
func readFrom(files map[string]string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		for rel, body := range files {
			if path.Join(siteDir, rel) == path.Clean(name) {
				return []byte(body), nil
			}
		}
		return nil, fs.ErrNotExist
	}
}

var wpNames = []string{"DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST"}

func wpOptions(files map[string]string) Options {
	return Options{
		Path:   siteDir + "/wp-config.php",
		Consts: wpNames,
		Preset: map[string]Value{"ABSPATH": Path(siteDir + "/")},
		Vars:   map[string]Value{"table_prefix": {}},
		Stop:   siteDir + "/wp-settings.php",
		Read:   readFrom(files),
	}
}

func render(v Value) string {
	switch s, err := v.Text(); {
	case errors.Is(err, ErrUndecidable):
		return undecided
	case !v.Set():
		return absent
	default:
		return s
	}
}

func lookup(r *Result, name string) string {
	if v, ok := strings.CutPrefix(name, "$"); ok {
		return render(r.Var(v))
	}
	return render(r.Const(name))
}

func TestWordPressConfig(t *testing.T) {
	for _, tc := range wpCases {
		t.Run(tc.name, func(t *testing.T) {
			r := Eval([]byte(tc.src), wpOptions(tc.files))
			for _, name := range slices.Sorted(maps.Keys(tc.want)) {
				if got := lookup(r, name); got != tc.want[name] {
					t.Errorf("%s = %q, want %q", name, got, tc.want[name])
				}
			}
		})
	}
}

// WordPress may live below the folder of its wp-config.php. ABSPATH is then
// set, but not to a folder this reader knows.
func TestUnknownWordPressFolder(t *testing.T) {
	opts := wpOptions(map[string]string{"c.php": "<?php define('DB_NAME','decoy');"})
	opts.Preset = map[string]Value{"ABSPATH": Path("")}
	opts.Stop = "wp-settings.php"
	r := Eval([]byte("<?php if (!defined('ABSPATH')) define('DB_NAME','decoy'); define('DB_NAME','real'); $table_prefix='real_';"+wpTail+"$table_prefix='decoy_';"), opts)
	if lookup(r, "DB_NAME") != "real" || lookup(r, "$table_prefix") != "real_" {
		t.Errorf("name %q, prefix %q", lookup(r, "DB_NAME"), lookup(r, "$table_prefix"))
	}
	r = Eval([]byte("<?php include ABSPATH.'c.php'; define('DB_NAME','decoy');"), opts)
	if got := lookup(r, "DB_NAME"); got != undecided {
		t.Errorf("include below an unknown folder gave %q", got)
	}
	r = Eval([]byte("<?php $table_prefix='early_'; @include __DIR__.'/wp-settings.php'; $table_prefix='real_';"+wpTail), opts)
	if got := lookup(r, "$table_prefix"); got != "real_" {
		t.Errorf("missing file beside config stopped evaluation with prefix %q", got)
	}
}

func TestReadFailureIsNotAMissingFile(t *testing.T) {
	opts := wpOptions(nil)
	opts.Read = func(string) ([]byte, error) { return nil, fs.ErrPermission }
	for _, src := range []string{
		"<?php include __DIR__.'/c.php'; define('DB_NAME','decoy');",
		"<?php if (!file_exists(__DIR__.'/c.php')) { define('DB_NAME','decoy'); }",
	} {
		if got := lookup(Eval([]byte(src), opts), "DB_NAME"); got != undecided {
			t.Errorf("%s: DB_NAME = %q", src, got)
		}
	}
	opts.Read = nil
	if got := lookup(Eval([]byte("<?php include __DIR__.'/c.php'; define('DB_NAME','decoy');"), opts), "DB_NAME"); got != undecided {
		t.Errorf("without a reader: DB_NAME = %q", got)
	}
}

func TestReturnedArray(t *testing.T) {
	src := `<?php
return [
    'cache' => ['frontend' => ['default' => ['host' => 'decoy', 'dbname' => 'decoy', 7 => [1.5, -1, null]]]],
    'db' => [
        /* 'table_prefix' => 'decoy_', */
        'connection' => [
            'indexer' => ['dbname' => 'decoy'],
            'default' => array('host' => "h", 'dbname' => 'first', 'dbname' => 'real', 'active' => '1',
                'driver_options' => [1014 => false, \PDO::MYSQL_ATTR_SSL_CA => 'x']),
        ],
        'table_prefix' => '',
    ],
    'x' => env('X'),
];
`
	r := Eval([]byte(src), Options{Path: "/x/env.php"})
	if got := render(r.Returned("db", "connection", "default", "dbname")); got != undecided {
		t.Errorf("a call inside the array: dbname = %q", got)
	}
	r = Eval([]byte(strings.Replace(src, "env('X')", "getenv('X')", 1)), Options{Path: "/x/env.php"})
	for want, keys := range map[string][]string{
		"real":    {"db", "connection", "default", "dbname"},
		"h":       {"db", "connection", "default", "host"},
		"":        {"db", "table_prefix"},
		absent:    {"db", "connection", "other", "dbname"},
		undecided: {"db", "connection", "default", "driver_options", "1014"},
		"decoy":   {"cache", "frontend", "default", "dbname"},
	} {
		if got := render(r.Returned(keys...)); got != want {
			t.Errorf("%v = %q, want %q", keys, got, want)
		}
	}
	if got := render(Eval([]byte("<?php $a = 1;"), Options{}).Returned("db")); got != absent {
		t.Errorf("no return: %q", got)
	}
	if got := render(Eval([]byte("<?php if ($_GET) { return ['a'=>'x']; } return ['a'=>'x','b'=>'y'];"), Options{}).Returned("b")); got != undecided {
		t.Errorf("two returns: b = %q", got)
	}
}

func TestVariableArrays(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"literal", "<?php $d = ['default'=>['default'=>['database'=>'real']]];", "real"},
		{"path", "<?php $d['default']['default'] = array('database'=>'real');", "real"},
		{"replaced", "<?php $d['default']['default'] = array('database'=>'decoy'); $d['default']['default'] = array('database'=>'real');", "real"},
		{"one field replaced", "<?php $d['default']['default'] = array('database'=>'decoy'); $d['default']['default']['database'] = 'real';", "real"},
		{"other connection", "<?php $d['old']['default'] = array('database'=>'decoy'); $d['default']['default'] = array('database'=>'real'); $d['new'][]=array('database'=>'decoy');", "real"},
		{"decoy in a comment", "<?php /* $d['default']['default'] = array('database'=>'decoy'); */ $d['default']['default'] = array('database'=>'real');", "real"},
		{"unknown key", "<?php $d['default']['default'] = array('database'=>'decoy'); $d[$_SERVER['X']] = array('default'=>array('database'=>'real'));", undecided},
		{"unknown branch", "<?php $d['default']['default'] = array('database'=>'decoy'); if ($_SERVER['X']) { $d['default']['default']['database'] = 'real'; }", undecided},
		{"unknown branch elsewhere", "<?php $d['default']['default'] = array('database'=>'real'); if ($_SERVER['X']) { $d['other'] = 1; }", "real"},
		{"field unset", "<?php $d['default']['default'] = array('database'=>'decoy'); unset($d['default']['default']['database']);", undecided},
		{"copied, then changed", "<?php $d['default']['default'] = array('database'=>'real'); $e = $d; $e['default']['default']['database'] = 'decoy';", "real"},
		{"integer-like key", "<?php $d['default']['default']['database'] = 'real'; $n['1'] = 'decoy'; $n[1] = 'real'; $d['default']['default']['database'] = $n['1'];", "real"},
		{"included with the folder variables", "<?php $d['default']['default']['database']='decoy'; if (file_exists($app_root . '/' . $site_path . '/local.php')) { include $app_root . '/' . $site_path . '/local.php'; }", "real"},
		{"never set", "<?php $other = 1;", absent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Eval([]byte(tc.src), Options{
				Path: siteDir + "/sites/default/settings.php",
				Vars: map[string]Value{"app_root": Path(siteDir), "site_path": String("sites/default")},
				Read: readFrom(map[string]string{"sites/default/local.php": "<?php $d['default']['default']['database']='real';"}),
			})
			if got := render(r.Var("d", "default", "default", "database")); got != tc.want {
				t.Errorf("database = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClassProperties(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"stock", "<?php\nclass JConfig {\n\tpublic $offline = '0';\n\tpublic $db = 'real';\n\tpublic $a = array('x' => 1);\n}", "real"},
		{"commented", "<?php\nclass JConfig {\npublic $db = 'real';\n/*\npublic $db = 'decoy';\n*/\n}", "real"},
		{"other class", "<?php class A { public $db = 'decoy'; } class jconfig { var $x = 1, $db = 'real'; } class B { public $db = 'decoy'; }", "real"},
		{"typed", "<?php final class JConfig { const X = 1; public ?string $db = 'real'; public static $y; function m() { $db = 'decoy'; } }", "real"},
		{"private", "<?php class JConfig { private $db = 'x'; protected $y = 1; }", absent},
		{"missing", "<?php class JConfig { public $x = 1; }", absent},
		{"no class", "<?php $db = 'decoy';", absent},
		{"constructor", "<?php class JConfig { public $db = 'decoy'; function __construct() { $this->db = 'real'; } }", undecided},
		{"old constructor", "<?php class JConfig { public $db = 'decoy'; function JCONFIG() { $this->db = 'real'; } }", undecided},
		{"parent", "<?php class JConfig extends A { public $db = 'decoy'; } class A { function __construct() { $this->db = 'real'; } }", undecided},
		{"trait", "<?php class JConfig { use T; public $db = 'decoy'; }", undecided},
		{"constant", "<?php class JConfig { const A = 'real'; public $db = self::A; }", undecided},
		{"joined", "<?php class JConfig { public $db = 're' . 'al'; }", "real"},
		{"dead branch", "<?php if (false) { class JConfig { public $db = 'decoy'; } } else { class JConfig { public $db = 'real'; } }", "real"},
		{"host branch", "<?php if ($_SERVER['X']) { class JConfig { public $db = 'decoy'; } } else { class JConfig { public $db = 'real'; } }", undecided},
		{"after code that cannot be followed", "<?php f(); class JConfig { public $db = 'real'; }", "real"},
		{"in a branch after such code", "<?php f(); if (!class_exists('JConfig')) { class JConfig { public $db = 'decoy'; } }", undecided},
		{"property hook", "<?php class JConfig { public $db = 'decoy' { get => 'real'; } }", undecided},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Eval([]byte(tc.src), Options{Path: siteDir + "/configuration.php", Class: "JConfig"})
			if got := render(r.Property("db")); got != tc.want {
				t.Errorf("db = %q, want %q", got, tc.want)
			}
		})
	}
}

// Every limit has to end in "cannot tell", never in a value or a long run.
func TestLimits(t *testing.T) {
	deep := strings.Repeat("(", maxNesting+10) + "1" + strings.Repeat(")", maxNesting+10)
	blocks := strings.Repeat("if (true) {", maxNesting+10) + strings.Repeat("}", maxNesting+10)
	double := "$a='xxxxxxxxxxxxxxxx';" + strings.Repeat("$a=$a.$a;", 64)
	nested := "$a=['x']; $b=['x'];" + strings.Repeat("$a=[$a,$a]; $b=[$b,$b];", 64) + "if ($_GET) { $c=$a; } else { $c=$b; }"
	grow := "while ($_GET) { $a[] = [$a, $a]; }"
	work := strings.Repeat("$a[]=1;", maxSteps)
	for name, src := range map[string]string{
		"joined strings": "$a='" + strings.Repeat("x", maxString-1) + "';" + strings.Repeat("$b[]=$a.'x';", 250),
		"prefix chain":   strings.Repeat("++", maxNesting+1) + "$a;",
		"nesting":        "$x=" + deep + ";", "blocks": blocks, "work": work, "nested values": nested, "chain": "$x=1" + strings.Repeat(".1", maxChain+10) + ";",
	} {
		r := Eval([]byte("<?php define('DB_USER','u'); "+src+" define('DB_NAME','decoy');"), wpOptions(nil))
		if got := lookup(r, "DB_NAME"); got != undecided {
			t.Errorf("%s: DB_NAME = %q", name, got)
		}
	}
	for name, src := range map[string]string{"doubling": double, "growing": grow} {
		r := Eval([]byte("<?php define('DB_NAME','real'); "+src), wpOptions(nil))
		if got := lookup(r, "DB_NAME"); got != "real" && got != undecided {
			t.Errorf("%s: DB_NAME = %q", name, got)
		}
		if v := r.Var("a"); len(v.s) > maxString {
			t.Errorf("%s: kept a string of %d bytes", name, len(v.s))
		}
	}

	files := map[string]string{"c.php": "<?php include __DIR__.'/c.php'; define('DB_NAME','decoy');"}
	if got := lookup(Eval([]byte("<?php include __DIR__.'/c.php'; define('DB_NAME','decoy');"), wpOptions(files)), "DB_NAME"); got != undecided {
		t.Errorf("a file that includes itself: DB_NAME = %q", got)
	}
}
