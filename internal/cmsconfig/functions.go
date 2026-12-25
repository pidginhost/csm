package cmsconfig

import (
	"errors"
	"io/fs"
	"strings"
)

// harmless lists functions that change nothing a later line can see. None takes
// a callback, writes to an argument or loads a class in a way that runs code.
var harmless = set(`
	array_flip array_key_exists array_key_first array_key_last array_keys array_merge array_reverse array_search
	array_slice array_sum array_unique array_values base64_decode base64_encode basename bin2hex boolval checkdate chr constant
	count crc32 ctype_alnum ctype_alpha ctype_digit ctype_xdigit date date_default_timezone_get date_default_timezone_set
	error_reporting explode extension_loaded file_get_contents filemtime filesize floatval function_exists gc_enable
	get_cfg_var getcwd getenv gethostname getmypid gmdate hash header header_remove hex2bin htmlspecialchars http_build_query
	http_response_code ignore_user_abort implode in_array ini_get intval is_array is_bool is_dir is_float is_int is_link is_null
	is_numeric is_string is_writable json_decode json_encode lcfirst ltrim max mb_internal_encoding mb_strtolower md5
	memory_get_usage microtime min mktime mt_rand nl2br number_format ord php_sapi_name php_uname phpversion pow preg_quote
	putenv rand range rawurldecode rawurlencode realpath round rtrim set_time_limit setlocale sha1 sizeof sprintf
	str_contains str_ends_with str_pad str_repeat str_replace str_starts_with strcasecmp strcmp stripos stripslashes
	stristr strlen strncasecmp strncmp strpos strrchr strrev strripos strrpos strstr strtolower strtotime strtoupper strtr
	strval substr substr_count time trim ucfirst ucwords umask uniqid urldecode urlencode usleep version_compare
`)

// outputArgs gives the position of an argument a harmless function writes to.
var outputArgs = map[string]int{"str_replace": 3}

// fileFunctions take a path. PHP 7 creates the objects a phar:// file holds,
// so only a plain path is harmless.
var fileFunctions = set("file_exists file_get_contents filemtime filesize is_dir is_file is_link is_readable is_writable realpath")

// settings lists the PHP settings a file may change without an effect on
// which files it can include or which database server it reaches.
var settings = set(`
	default_charset default_socket_timeout display_errors display_startup_errors error_reporting html_errors
	max_execution_time max_input_time max_input_vars memory_limit output_buffering post_max_size
	upload_max_filesize user_agent zlib.output_compression arg_separator.output url_rewriter.tags
`)

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func harmlessSetting(name string) bool {
	return settings[name] || strings.HasPrefix(name, "session.") || strings.HasPrefix(name, "pcre.") ||
		strings.HasPrefix(name, "opcache.") || strings.HasPrefix(name, "date.")
}

func (e *evaluator) call(x callExpr, st **state) Value {
	// PHP lets a file declare a function its version lacks.
	if e.functions[x.name] {
		return e.lost(st)
	}
	args := make([]Value, len(x.args))
	for i, arg := range x.args {
		if args[i] = e.expr(arg, st); *st == nil {
			return unknownValue
		}
	}
	if fileFunctions[x.name] {
		for _, arg := range args {
			if arg.kind != location && (arg.kind != text || strings.Contains(arg.s, ":")) {
				return e.lost(st)
			}
		}
	}
	switch x.name {
	case "define":
		return e.defineCall(args, st)
	case "defined":
		if len(args) == 1 && args[0].kind == text && e.owned[args[0].s] {
			c, ok := (*st).consts[args[0].s]
			if c.maybe {
				return unknownValue
			}
			return boolValue(ok)
		}
		return unknownValue
	case "dirname":
		return dirname(args)
	case "file_exists", "is_file", "is_readable":
		return e.fileExists(args)
	case "ini_set":
		if len(args) == 2 && args[0].kind == text {
			switch name := args[0].s; {
			case name == "error_log" || name == "log_errors":
				// A warning can create or change a file PHP checks later.
				e.opts.Read = nil
				return unknownValue
			case harmlessSetting(name):
				return unknownValue
			}
		}
		return e.lost(st)
	case "session_start", "ob_start":
		if x.name == "ob_start" && len(args) == 0 {
			return unknownValue
		}
		return e.lost(st)
	}
	if at, ok := outputArgs[x.name]; !harmless[x.name] || ok && len(args) > at {
		return e.lost(st)
	}
	return unknownValue
}

func (e *evaluator) defineCall(args []Value, st **state) Value {
	if len(args) < 2 || args[0].kind == unknown || args[0].kind == location || args[0].kind == array {
		return e.lost(st)
	}
	name, err := args[0].Text()
	if err != nil {
		return e.lost(st)
	}
	if len(args) > 2 {
		// Before PHP 8 a case-insensitive definition could be hidden
		// by a later exact-case definition, even with the same spelling.
		if fold, err := args[2].Bool(); len(args) != 3 || args[2].kind == array || err != nil || fold {
			return e.lost(st)
		}
	}
	e.define(name, args[1], *st)
	return unknownValue
}

func dirname(args []Value) Value {
	// The second argument is only supported from PHP 7 onwards.
	if len(args) != 1 || args[0].kind != location || args[0].base {
		return unknownValue
	}
	p := strings.TrimRight(args[0].s, "/")
	// PHP cuts off the last name without resolving parent components.
	if strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") || strings.HasSuffix(p, "/.") {
		return unknownValue
	}
	// A later suffix can turn a remaining "." into part of a filename.
	last := strings.LastIndexByte(p, '/')
	if last < 0 {
		return unknownValue
	}
	if dir := strings.TrimRight(p[:last], "/"); dir != "" {
		return Path(dir)
	}
	return Path("/")
}

func (e *evaluator) fileExists(args []Value) Value {
	if len(args) != 1 || e.opts.Read == nil {
		return unknownValue
	}
	name, ok := filePath(args[0])
	if !ok {
		return unknownValue
	}
	e.charge(includeCost)
	src, err := e.opts.Read(name)
	e.charge(len(src) / bytesPerStep)
	switch {
	case err == nil:
		return boolValue(true)
	case errors.Is(err, fs.ErrNotExist):
		return boolValue(false)
	}
	return unknownValue
}
