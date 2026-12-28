<?php
/**
 * CSM PHP Shield -- Runtime Protection
 *
 * Deployed via: csm install --php-shield
 * Loaded via: auto_prepend_file in php.ini or .user.ini
 *
 * Features:
 * 1. Blocks PHP execution from dangerous paths (uploads, tmp)
 * 2. Blocks directly-executed wp-content scripts whose source matches a
 *    webshell signature (commands or code from request input, a function the
 *    request names, or a packed eval loader)
 * 3. Blocks command parameters backed by an exec sink in an inspected script
 * 4. Detects eval() abuse at runtime via shutdown handler
 * 5. Root-listed exempt accounts: would-be blocks are logged, not denied
 * 6. IP allowlisting from shield.conf.php
 * 7. Cross-account event isolation via a daemon-owned datagram socket
 * 8. Loads a root-listed plugin prelude (Wordfence and similar) after its
 *    checks, in place of the per-directory setting CSM switched off
 *
 * This reference copy is kept in sync with the deployed shield embedded in
 * cmd/csm/installer.go (shieldContent). Behaviour must match; only the naming
 * and documentation differ.
 *
 * Safety: fails open -- if the shield file is deleted or errors, PHP continues.
 */

// Fail open: wrap everything in try/catch so errors don't break sites
try {

    define('CSM_SHIELD_VERSION', '2.4.0');
    define('CSM_SHIELD_SOCKET', '/var/log/csm-php-shield/events.sock');
    define('CSM_SHIELD_CONF', '/opt/csm/shield.conf.php');
    define('CSM_SHIELD_EXEMPT', '/opt/csm/shield/exempt');
    define('CSM_SHIELD_PRELUDES', '/opt/csm/shield/preludes.json');

    $csm_script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    if ($csm_script !== '' && $csm_script !== __FILE__) csm_shield_checks($csm_script);

} catch (Throwable $e) {
} catch (Exception $e) {
    // Fail open -- don't break sites if shield has a bug
}

// --- Plugin prelude, after the checks on every request they did not deny ---
// Included at file scope, where PHP would have run it as auto_prepend_file.
if (isset($csm_script) && $csm_script !== '' && $csm_script !== __FILE__) {
    $csm_prelude = null;
    try {
        $csm_prelude = csm_shield_prelude_for($csm_script);
        if ($csm_prelude !== null && !CSMShieldPreludeStream::prepare($csm_prelude)) $csm_prelude = null;
    } catch (Throwable $e) {
        $csm_prelude = null;
    } catch (Exception $e) {
        $csm_prelude = null;
    }
    // No finally: the Shield also loads into PHP 5 versions without it.
    if ($csm_prelude !== null) {
        try {
            include_once 'csmshield://prelude';
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }
        try {
            CSMShieldPreludeStream::release();
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }
    }
    unset($csm_prelude);
}

/**
 * Run the Shield's checks for one request. A block exits; returning lets the
 * request continue.
 */
function csm_shield_checks($csm_script) {
    $csm_conf = csm_shield_load_config();

    // --- IP allowlist (plain IPs and CIDR) ---
    $csm_ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
    if ($csm_ip !== '' && csm_shield_ip_allowed($csm_ip, $csm_conf['allowed_ips'])) return;

    $csm_script_lower = strtolower($csm_script);
    $csm_facts = null;

    // --- 1. Block PHP execution from dangerous paths (uploads/tmp) ---
    // No path is allowlisted here: an attacker who learns a "safe" prefix drops
    // the shell there. Cache/plugin/theme directories are covered by content
    // inspection below instead of a blanket path skip.
    foreach ($csm_conf['blocked_paths'] as $blocked) {
        if (strpos($csm_script_lower, $blocked) !== false) {
            csm_shield_block('BLOCK_PATH', $csm_script, 'PHP execution from blocked path');
            break;
        }
    }

    // --- 2. Content-based webshell block for direct wp-content script hits ---
    // A normal request executes the document-root index.php, outside
    // wp-content. Any entry script under wp-content is a direct hit.
    if (strpos($csm_script_lower, '/wp-content/') !== false) {
        $csm_facts = csm_shield_inspect($csm_script);
        if ($csm_facts !== null && csm_shield_is_webshell($csm_facts)) {
            csm_shield_block('BLOCK_WEBSHELL', $csm_script, 'Webshell signature in directly-executed script');
        }
    }

    // --- 3. Command parameter backed by an exec sink in the inspected script ---
    // A named parameter like cmd= or shell= is a webshell convention on its
    // own. The single letters are not: WordPress core's own load-styles.php
    // and load-scripts.php take c=0 as a compression flag, so logging every
    // one of those buried real probes under ordinary admin traffic. For the
    // weak names the value has to look like a command before it is worth
    // recording. Blocking is unchanged and still keyed on the exec sink.
    $csm_cmd_params = array('cmd', 'command', 'exec', 'execute', 'shell');
    $csm_weak_cmd_params = array('c', 'e');
    foreach (array_merge($csm_cmd_params, $csm_weak_cmd_params) as $param) {
        if (isset($_REQUEST[$param])) {
            if (in_array($param, $csm_cmd_params, true) || csm_shield_is_command_value($_REQUEST[$param])) {
                csm_shield_log('WEBSHELL_PARAM', $csm_script, 'Request contains command parameter: ' . $param);
            }
            if ($csm_facts !== null && $csm_facts['exec']) {
                csm_shield_block('BLOCK_WEBSHELL', $csm_script, 'Command parameter with exec sink: ' . $param);
            }
            break;
        }
    }

    // --- 4. Shutdown handler to detect eval() chains that fatal ---
    register_shutdown_function(function() {
        $error = error_get_last();
        if ($error !== null && $error['type'] === E_ERROR) {
            if (strpos($error['message'], 'eval()') !== false) {
                csm_shield_log('EVAL_FATAL', $error['file'],
                    'Fatal error in eval(): ' . substr($error['message'], 0, 200));
            }
        }
    });
}

/**
 * Read what the webshell rules need to know about a script, or null when it
 * cannot be read:
 *   exec    calls a command-execution function or the backtick operator
 *   request reads request input
 *   eval    evaluates a string as code
 *   decode  calls a decode or inflate function
 *   call    lets request input name the function it calls
 *   named, sunk, called  variables that hold a function name from the request,
 *           variables that hold the name of a command function, variables called
 *
 * Tokens separate code from comments and strings, so help text and inert
 * literals cannot turn a legitimate endpoint into a hit. They take far more
 * memory than the source, so the script is read in pieces, each cut at the
 * end of a statement or list item.
 */
function csm_shield_inspect($path) {
    $facts = array('exec' => false, 'request' => false, 'eval' => false, 'decode' => false,
        'call' => false, 'named' => array(), 'sunk' => array(), 'called' => array(),
        'scope' => 0, 'scopes' => array(), 'functions' => 0, 'opening' => 0, 'globals' => array(), 'alias' => array(), 'namespace' => false);
    if (!function_exists('token_get_all')) {
        $src = @file_get_contents($path);
        return $src === false ? null : csm_shield_inspect_text($src, $facts);
    }
    $piece = 65536;
    $step = $piece;
    $offset = 0;
    $buffer = '';
    $open = '';
    do {
        $chunk = @file_get_contents($path, false, null, $offset, $step);
        if ($chunk === false) return $offset === 0 ? null : $facts;
        $offset += strlen($chunk);
        $end = strlen($chunk) < $step;
        $buffer .= $chunk;
        $tokens = @token_get_all($open . $buffer);
        $cut = $end ? count($tokens) : csm_shield_cut($tokens);
        if (!$end) {
            $read = '';
            for ($i = 0; $i < $cut; $i++) $read .= is_array($tokens[$i]) ? $tokens[$i][1] : $tokens[$i];
            // Old PHP versions drop characters they do not know. A cut would
            // then land in the wrong place, so read on and take it whole.
            if ($cut === 0 || strncmp($open . $buffer, $read, strlen($read)) !== 0) {
                $step = strlen($buffer);
                continue;
            }
            $buffer = (string) substr($buffer, strlen($read) - strlen($open));
            $open = '<?php ';
            $step = $piece;
        }
        if (!csm_shield_inspect_tokens($tokens, $cut, $facts)) break;
    } while (!$end);
    return $facts;
}

/**
 * Return how many tokens end at the last statement or list item, 0 for none.
 * One inside an interpolated string is no place to resume reading.
 */
function csm_shield_cut($tokens) {
    $cut = 0;
    $item = 0;
    $open = array();
    $nested = 0;
    foreach ($tokens as $i => $token) {
        if (is_array($token)) {
            if ($token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                $open[] = '$';
                $nested++;
            }
        } elseif ($token === '{' || $token === '(' || $token === '[') {
            $open[] = $token;
        } elseif ($token === '}' || $token === ')' || $token === ']') {
            if (array_pop($open) === '$') $nested--;
        } elseif ($nested === 0) {
            if ($token === ';' && (!$open || end($open) === '{')) $cut = $i + 1;
            if ($token === ',') $item = $i + 1;
        }
    }
    // shortcut: a statement of this many tokens is read in parts, so the memory stays bounded.
    return $cut === 0 && count($tokens) > 65536 ? $item : $cut;
}

/**
 * Add what the first $count tokens show to $facts. Returns false once the
 * code ends at __halt_compiler, which only data follows.
 */
function csm_shield_inspect_tokens($tokens, $count, &$facts) {
    $sinks = array('system' => 1, 'passthru' => 1, 'shell_exec' => 1, 'proc_open' => 1, 'popen' => 1, 'exec' => 1);
    $decoders = array('gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1,
        'base64_decode' => 1, 'openssl_decrypt' => 1);
    // Ordinary libraries use these near an eval, so they count only inside its argument.
    $unpackers = array('hex2bin' => 1, 'pack' => 1, 'urldecode' => 1, 'rawurldecode' => 1,
        'convert_uudecode' => 1, 'bzdecompress' => 1, 'strrev' => 1, 'html_entity_decode' => 1);
    // The argument at this position names, or on old PHP versions is, the code to run.
    $callers = array('call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'assert' => 0,
        'register_shutdown_function' => 0, 'forward_static_call' => 0, 'forward_static_call_array' => 0, 'ob_start' => 0,
        'array_filter' => 1, 'array_walk' => 1, 'array_walk_recursive' => 1, 'array_reduce' => 1,
        'usort' => 1, 'uasort' => 1, 'uksort' => 1, 'preg_replace_callback' => 1, 'iterator_apply' => 1);
    $qualified = defined('T_NAME_FULLY_QUALIFIED') ? constant('T_NAME_FULLY_QUALIFIED') : -1;
    $relative = defined('T_NAME_RELATIVE') ? constant('T_NAME_RELATIVE') : -1;
    $pass = csm_shield_pass();

    // The server sets these, not the visitor.
    $fixed = array('document_root' => 1, 'script_filename' => 1, 'request_time' => 1, 'request_time_float' => 1);
    $evalEnd = 0;
    $named = $facts['namespace'];
    $more = true;
    $code = array();
    $key = -1;
    for ($i = 0; $i < $count; $i++) {
        if (!is_array($tokens[$i])) {
            // Only a complete key counts, not the start of an expression.
            if ($tokens[$i] === ']' && $key === count($code) - 1) $code[$key - 2][1] = '$_SERVER_FIXED';
            // namespace { ... } returns to the global namespace.
            if ($tokens[$i] === '{' && $code && $code[count($code) - 1][0] === T_NAMESPACE) $named = false;
            $code[] = array(0, $tokens[$i]);
            continue;
        }
        $id = $tokens[$i][0];
        if ($id === T_WHITESPACE || $id === T_COMMENT || $id === T_DOC_COMMENT) continue;
        if ($id === T_HALT_COMPILER) {
            $more = false;
            break;
        }
        $text = $tokens[$i][1];
        if ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE || $id === T_INLINE_HTML) {
            // A binary prefix is outside the quotes. A B inside is part of the name.
            $name = '';
            $literal = '';
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $start = ($text[0] === 'b' || $text[0] === 'B') ? 2 : 1;
                $name = strtolower(substr($text, $start, -1));
                if ($name === 'php://input') $facts['request'] = true;
                // Keep empty strings distinct from other literals in joined names.
                if ($name === '') $literal = '""';
                $name = ltrim($name, '\\');
            }
            $text = isset($sinks[$name]) ? "'" . $name : $literal;
            if ($name !== '' && $name[0] === '_' && csm_shield_is_request('$' . strtoupper($name))) {
                $prev = $code ? $code[count($code) - 1][1] : '';
                $var = count($code) > 1 ? $code[count($code) - 2][1] : '';
                if (($prev === '[' && $var === '$GLOBALS') || ($prev === '{' && $var === '$')) $facts['request'] = true;
            } elseif (isset($fixed[$name]) && count($code) > 1 && $code[count($code) - 1][1] === '[' &&
                $code[count($code) - 2][1] === '$_SERVER') {
                $key = count($code);
            }
        }
        if ($id === T_STRING_VARNAME && csm_shield_is_request('$' . $text)) $facts['request'] = true;
        // Before PHP 8 a leading backslash is a separate token. Keep the
        // wrapper together so nested calls have the same boundaries.
        $n = count($code);
        if ($n && $code[$n - 1][0] === T_NAMESPACE && $id !== T_NS_SEPARATOR) $named = true;
        if ($id === T_STRING && $n && $code[$n - 1][0] === T_NS_SEPARATOR && isset($pass[strtolower($text)]) &&
            ($n === 1 || ($code[$n - 2][0] !== T_STRING && ($code[$n - 2][0] !== T_NAMESPACE || !$named)))) {
            array_pop($code);
            if ($n > 1 && $code[$n - 2][0] === T_NAMESPACE) array_pop($code);
            $text = '\\' . $text;
        } elseif ($id === $relative && !$named && isset($pass[strtolower(substr($text, 10))])) {
            // Outside a namespace, namespace\name is the global function.
            $id = $qualified;
            $text = substr($text, 9);
        }
        $code[] = array($id, $text);
    }
    // The rules look at most two tokens past the one they judge.
    $last = count($code);
    for ($i = 0; $i < 3; $i++) $code[] = array(0, '');

    for ($i = 0; $i < $last; $i++) {
        $id = $code[$i][0];
        $text = $code[$i][1];
        $next = $code[$i + 1][1];
        // Two functions may use one variable name for different things.
        if ($id === T_FUNCTION && $code[$i + ($next === '&' ? 2 : 1)][1] !== '(' &&
            ($i === 0 || $code[$i - 1][0] !== T_USE)) {
            $facts['opening'] = ++$facts['functions'];
        } elseif ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            $facts['scopes'][] = $facts['scope'];
            if ($facts['opening']) $facts['scope'] = $facts['opening'];
            $facts['opening'] = 0;
        } elseif ($text === '}') {
            $facts['scope'] = (int) array_pop($facts['scopes']);
        } elseif ($text === ';') {
            $facts['opening'] = 0;
        }
        $scope = $facts['scope'];
        if ($id === T_GLOBAL) {
            for ($j = $i + 1; $code[$j][0] === T_VARIABLE; $j += 2) $facts['globals'][$scope . $code[$j][1]] = '0' . $code[$j][1];
        }
        if ($id === T_NAMESPACE && $next !== '\\') $facts['namespace'] = $next !== '{';
        if ($text !== '' && $text[0] === "'") {
            // 'name'(...), ('name')(...) and $f = 'name'.
            if (csm_shield_is_called($code, $i, $i + 1)) $facts['exec'] = true;
            foreach (csm_shield_targets($code, $i, $i + 1) as $target) $facts['sunk'][$scope . $target] = true;
        } elseif ($id === T_VARIABLE) {
            if (csm_shield_is_request($text)) {
                $facts['request'] = true;
                $end = csm_shield_element_end($code, $i);
                if ($end > $i + 1 && csm_shield_is_called($code, $i, $end)) $facts['call'] = true;
                foreach (csm_shield_targets($code, $i, $end) as $target) $facts['named'][$scope . $target] = true;
            } elseif (csm_shield_global_call($code, $i, $facts['namespace'])) {
                if (csm_shield_is_called($code, $i, csm_shield_element_end($code, $i))) $facts['called'][$scope . $text] = true;
            }
        } elseif ($text === "\x60") {
            $facts['exec'] = true;
        } elseif ($id === T_EVAL) {
            if ($next === '(' && csm_shield_global_call($code, $i, $facts['namespace'])) {
                $facts['eval'] = true;
                if ($i >= $evalEnd) $evalEnd = csm_shield_argument($code, $i + 2, 1);
            }
        } elseif ($next === '(' && ($id === T_STRING || $id === $qualified || $id === $relative)) {
            $name = strtolower(ltrim($text, '\\'));
            if ($id === $relative) {
                if ($facts['namespace']) continue;
                $name = substr($name, 10);
            }
            if (isset($facts['alias'][$name])) $name = 'system';
            if (!csm_shield_global_call($code, $i, $facts['namespace'])) continue;
            if (isset($decoders[$name]) || ($i < $evalEnd && isset($unpackers[$name]))) $facts['decode'] = true;
            if (!isset($sinks[$name]) && !isset($callers[$name])) continue;
            if (isset($sinks[$name])) {
                $facts['exec'] = true;
                continue;
            }
            $j = csm_shield_argument($code, $i + 2, $callers[$name]);
            csm_shield_callback($code, $j, $pass, $name === 'assert', $facts);
        } elseif ($id === T_USE && $code[$i + 1][0] === T_FUNCTION) {
            for ($j = $i + 2; $j < $last && $code[$j][1] !== ';'; $j++) {
                if ($code[$j][0] === T_AS && isset($sinks[strtolower(ltrim($code[$j - 1][1], '\\'))])) {
                    $facts['alias'][strtolower($code[$j + 1][1])] = true;
                }
            }
        }
    }
    return $more;
}

function csm_shield_is_request($name) {
    return $name === '$_REQUEST' || $name === '$_GET' || $name === '$_POST' || $name === '$_COOKIE' || $name === '$_SERVER';
}

/**
 * Tell a call of the global function from a method, static method,
 * constructor, function declaration or namespaced function of that name.
 */
function csm_shield_global_call($code, $i, $namespace) {
    if ($i === 0) return true;
    $previous = $code[$i - 1][0];
    if ($previous === T_NS_SEPARATOR) {
        return $i === 1 || ($code[$i - 2][0] !== T_STRING && ($code[$i - 2][0] !== T_NAMESPACE || !$namespace));
    }
    return $previous !== T_OBJECT_OPERATOR && $previous !== T_DOUBLE_COLON && $previous !== T_FUNCTION && $previous !== T_NEW &&
        (!defined('T_NULLSAFE_OBJECT_OPERATOR') || $previous !== constant('T_NULLSAFE_OBJECT_OPERATOR'));
}

/**
 * Return the index after the variable at $i and its [key] parts.
 */
function csm_shield_element_end($code, $i) {
    $i++;
    // Braces are the old spelling of an array key.
    while (isset($code[$i]) && ($code[$i][1] === '[' || $code[$i][1] === '{')) {
        $depth = 0;
        do {
            if ($code[$i][1] === '[' || $code[$i][1] === '{') $depth++;
            if ($code[$i][1] === ']' || $code[$i][1] === '}') $depth--;
            $i++;
        } while ($depth > 0 && isset($code[$i]));
    }
    // A key the piece does not close ends at the padding.
    return min($i, count($code) - 1);
}

/**
 * True if the value from $i up to $end is called as a function, directly or
 * from inside parentheses.
 */
function csm_shield_is_called($code, $i, $end) {
    $end = csm_shield_value_end($code, $i, $end, csm_shield_pass(), true);
    return isset($code[$end]) && $code[$end][1] === '(';
}

/** Functions that return the text they are given. */
function csm_shield_pass() {
    return array_flip(array('trim', 'ltrim', 'rtrim', 'stripslashes', 'strtolower', 'strval', 'urldecode', 'rawurldecode',
        'base64_decode', 'str_rot13', 'strrev', 'hex2bin', 'htmlspecialchars', 'html_entity_decode'));
}

/** Report if a text function's argument at $j is not its text. A label decides before the position. */
function csm_shield_other_argument($code, $j, $later) {
    if ($code[$j][0] !== T_STRING || $code[$j + 1][1] !== ':') return $later;
    return !in_array($code[$j][1], array('string', 'value'), true);
}

// Earlier named arguments can contain calls and assignments of their own.
function csm_shield_argument_open($code, $j) {
    for ($depth = 0; $j > 0; $j--) {
        if ($code[$j][1] === ')') $depth++;
        if ($code[$j][1] === '(' && --$depth < 0) break;
    }
    return $j;
}

// An assignment, print, include, yield, throw or arrow function takes the whole
// expression on its right, so a condition after it does not test the value before it.
function csm_shield_takes_rest($token) {
    return in_array($token[0], array(T_PRINT, T_YIELD, T_THROW, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE), true) ||
        preg_match('/^yield\W/i', $token[1]) || (preg_match('/=>?$/', $token[1]) &&
        !in_array($token[1], array('==', '===', '!=', '!==', '<=', '>=', '<=>'), true));
}

/** Find argument $n (zero based), or the closing parenthesis if $n is omitted. */
function csm_shield_argument($code, $j, $n = null, $default = false) {
    $rest = false;
    for ($depth = 0; $n !== 0 && isset($code[$j + 3]); $j++) {
        $text = $code[$j][1];
        if ($text === '(' || $text === '[' || $text === '{') $depth++;
        if (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) return $j;
        // A full ternary uses the default as a condition, not as the name.
        if ($default && !$depth) {
            if ($text === ',' || ($text === '?' && !$rest && $code[$j + 1][1] !== ':')) return $j;
            $rest = $rest || csm_shield_takes_rest($code[$j]);
        }
        if ($text === ',' && $depth === 0 && $n !== null) $n--;
    }
    return $j;
}

// A test on a grouped or trimmed value still uses it as a condition.
// Skip the other arguments of a wrapper, such as a trim mask.
function csm_shield_value_end($code, $i, $end, $pass, $calling = false, &$start = null) {
    $start = $i;
    for ($j = $i - 1; $j >= 0 && isset($code[$end + 3]); $j--) {
        // Empty suffixes can be inside the parentheses of a condition.
        while ($code[$end][1] === '.' && $code[$end + 1][1] === '""') $end += 2;
        if ($code[$j][1] === '@') continue;
        $label = $code[$j][1] === ':' && $j >= 3 && $code[$j - 1][0] === T_STRING &&
            ($code[$j - 2][1] === '(' || $code[$j - 2][1] === ',');
        if ($label) {
            if (csm_shield_other_argument($code, $j - 1, false)) break;
            $j = csm_shield_argument_open($code, $j - 2);
        }
        if ($code[$j][1] !== '(') break;
        $wrapper = $j > 0 && isset($pass[strtolower(ltrim($code[$j - 1][1], '\\'))]) && csm_shield_global_call($code, $j - 1, true);
        if ($label && !$wrapper) break;
        if (!$wrapper && $calling && $j > 0) {
            // A condition or lookup can select an unrelated callable.
            $before = $code[$j - 1];
            if (strpos($before[1], '\\') !== false || in_array($before[0], array(T_IF, T_ELSEIF, T_WHILE, T_SWITCH, T_FOREACH,
                T_STRING, T_ISSET, T_EMPTY, T_VARIABLE, T_ARRAY, T_FUNCTION, T_USE, T_LIST), true)) break;
        }
        if ($code[$end][1] === '??' || ($code[$end][1] === '?' && $code[$end + 1][1] === ':')) {
            $end = csm_shield_argument($code, $end + ($code[$end][1] === '?' ? 2 : 1), null, true);
        }
        if ($wrapper) {
            $j--;
            if ($code[$end][1] === ',') $end = csm_shield_argument($code, $end + 1);
        }
        if ($code[$end][1] !== ')') break;
        $start = $j;
        $end++;
    }
    return $end;
}

/**
 * A condition can select a fixed callback without naming it. Inspect the
 * values on either side of a default or in each arm of a conditional.
 */
function csm_shield_callback($code, $start, $pass, $assertion, &$facts) {
    $tests = array('===', '!==', '==', '!=', '<>', '<', '>', '<=', '>=', '<=>', '&&', '||', 'and', 'or', 'xor', 'instanceof');
    $values = array();
    $depth = 0;
    $groups = $skips = array();
    // A comparison applies to one operand of a default. A ternary
    // condition includes the whole default expression.
    $arm = $operand = 0;
    for ($i = $start; isset($code[$i + 3]); $i++) {
        $text = $code[$i][1];
        // Look through grouping and text wrappers, but not inside a
        // lookup key, another call's arguments or a closure body.
        if ($i === $start) {
            if ($text === '@' || (isset($pass[strtolower(ltrim($text, '\\'))]) && $code[$i + 1][1] === '(')) {
                $start++;
                continue;
            }
            if ($text === '(') {
                $groups[] = array($arm, $operand, $i);
                $arm = $operand = count($values);
                $start++;
                continue;
            }
            if (!$assertion && $text === '""' && $code[$i + 1][1] === '.') {
                $start += 2;
                $i++;
                continue;
            }
            $values[] = $i;
        }
        if ($text === '(' || $text === '[' || $text === '{') $depth++;
        if ($text === ')' && !$depth && $groups) {
            list($arm, $operand) = array_pop($groups);
            continue;
        }
        if (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) break;
        if ($depth !== 0) continue;
        if ($text === ',') {
            if (!$groups) break;
            // Later arguments do not change the text, unless this one is the mask.
            $group = end($groups);
            $close = csm_shield_argument($code, $i + 1);
            if (!csm_shield_other_argument($code, $group[2] + 1, false)) $skips[$i] = $close;
            $i = $close - 1;
            continue;
        }
        if (csm_shield_takes_rest($code[$i])) $arm = $operand = count($values);
        // A test consumes the whole expression on its left, including
        // joined strings. In a shorthand conditional the test is also a result.
        if ($text === '?' || $text === ':') {
            if ($text === '?' && $code[$i + 1][1] !== ':') {
                while (count($values) > $arm) array_pop($values);
            }
            $arm = $operand = count($values);
            $start = $i + 1;
        } elseif ($text === '??' || $text === '??=' || $text === '=') {
            // An assignment returns its right side. A default can return either side.
            $operand = count($values);
            $start = $i + 1;
        } elseif (in_array(strtolower($text), $tests, true)) {
            while (count($values) > $operand) array_pop($values);
        }
    }
    foreach ($values as $j) {
        if ($j >= $i) continue;
        $arg = $code[$j];
        $end = csm_shield_element_end($code, $j);
        if ($assertion && $arg[1] === '"') {
            while ($end < $i && $code[$end][1] !== '"') $end++;
            $end++;
        }
        $after = csm_shield_value_end($code, $j, $end, $pass);
        // A group around the whole conditional opens before its first arm.
        while ($after < $i) {
            if ($code[$after][1] === ')') $after++;
            elseif (!empty($skips[$after])) $after = $skips[$after];
            elseif ($code[$after][1] === '.' && $code[$after + 1][1] === '""') $after += 2;
            else break;
        }
        if ($after < $i) {
            $operator = $code[$after][1];
            if ($operator === '.') {
                // A fixed suffix builds a different name.
                if (!$assertion && ($arg[0] !== T_VARIABLE || $code[$after + 1][0] === T_CONSTANT_ENCAPSED_STRING)) continue;
            } elseif (!in_array($operator, array(':', '??', '??='), true) &&
                !($operator === '?' && $code[$after + 1][1] === ':')) continue;
        }
        if ($assertion) {
            if ($arg[0] === T_VARIABLE || $arg[0] === T_CONSTANT_ENCAPSED_STRING || $arg[1] === '"') $facts['eval'] = true;
        } elseif ($arg[1] !== '' && $arg[1][0] === "'") {
            $facts['exec'] = true;
        } elseif ($arg[0] === T_VARIABLE) {
            if (!csm_shield_is_request($arg[1])) $facts['called'][$facts['scope'] . $arg[1]] = true;
            elseif ($end > $j + 1) $facts['call'] = true;
        }
    }
}

function csm_shield_assignment_end($code, $end, $ends) {
    $after = $code[$end][1];
    return in_array($after, array(';', ':', '??', ')', ',', ']'), true) ||
        in_array($code[$end][0], $ends, true) || ($after === '?' && $code[$end + 1][1] === ':');
}

function csm_shield_is_label($code, $j) {
    return $j > 1 && $code[$j - 1][0] === T_STRING && ($code[$j - 2][1] === '(' || $code[$j - 2][1] === ',');
}

/** Return the first token of the target assigned at $j, such as $a, $a['k'] or $o->k. */
function csm_shield_target_start($code, $j) {
    $members = array('->', '?->', '::');
    for ($depth = 0, $j--; $j > 0; $j--) {
        $text = $code[$j][1];
        if ($text === ']' || $text === '}') $depth++;
        $previous = $code[$j - 1];
        if ($text === '[' || $text === '{') {
            // A bracket that follows no value opens a list of targets.
            if (--$depth < 0 || (!$depth && $text === '[' && $previous[0] !== T_VARIABLE && $previous[0] !== T_STRING &&
                !in_array($previous[1], array(']', '}', ')'), true))) break;
        } elseif (!$depth && !in_array($text, $members, true) && $previous[1] !== '$' && !in_array($previous[1], $members, true)) break;
    }
    return $j;
}

/** Return the question mark that belongs to the colon at $j, or 0. */
function csm_shield_choice_start($code, $j) {
    for ($depth = 0, $open = 1, $j--; $j > 0; $j--) {
        $text = $code[$j][1];
        if ($text === ')' || $text === ']' || $text === '}') $depth++;
        if (($text === '(' || $text === '[' || $text === '{') && --$depth < 0) return 0;
        if ($depth) continue;
        if ($text === ';') return 0;
        if ($text === ':') $open++;
        if ($text === '?' && !--$open) return $j;
    }
    return 0;
}

/**
 * Return the variables that receive the value from $i up to $end: by an
 * assignment, alone or as one side of a default, or by foreach.
 */
function csm_shield_targets($code, $i, $end) {
    $found = array();
    if (!isset($code[$end + 1])) return $found;
    if ($code[$end][0] === T_AS) {
        for ($j = $end + 1; isset($code[$j]) && $code[$j][1] !== ')'; $j++) {
            if ($code[$j][0] === T_VARIABLE) $found[] = $code[$j][1];
        }
        return $found;
    }
    $pass = csm_shield_pass();
    $end = csm_shield_value_end($code, $i, $end, $pass, false, $start);
    // A close tag ends the statement. The word operators bind more loosely than assignment.
    $ends = array(T_LOGICAL_OR, T_LOGICAL_AND, T_LOGICAL_XOR, T_CLOSE_TAG);
    if (!csm_shield_assignment_end($code, $end, $ends)) return $found;
    // The value goes on unchanged from after one of these.
    $before = array('=', '(', '@', '?', ':', '??', '??=');
    $list = $assigned = false;
    $other = null;
    // Walk back over the condition of a default to the assignment.
    for ($j = $i - 1, $depth = 0; $j > 0; $j--) {
        $text = $code[$j][1];
        if ($text === ')' || $text === ']') $depth++;
        if (($text === '(' || $text === '[') && --$depth < 0) {
            $depth = 0;
            $opener = $code[$j - 1];
            if ($text === '[' ? $opener[1] === '=' : $opener[0] === T_ARRAY) {
                $list = true;
            } elseif ($text === '(' && isset($pass[strtolower(ltrim($opener[1], '\\'))])) {
                // Only the text argument supplies the name, never a trim mask.
                if ($other === null) $other = csm_shield_other_argument($code, $j + 1, false);
                if ($other || !csm_shield_global_call($code, $j - 1, true)) return $found;
            } elseif ($text === '[' || !(in_array($opener[1], $before, true) || ($opener[1] === '.' && $code[$j - 2][1] === '""'))) {
                return $found;
            }
            // An earlier arm may separate the value from its opening parenthesis.
            // Check whether the whole group is just a condition.
            if (!$list && $j < $start) {
                if (in_array($code[$end][0], $ends, true)) return $found;
                if ($code[$end][1] === ':') $end = csm_shield_argument($code, $end + 1, null, true);
                $end = csm_shield_value_end($code, $j + 1, $end, $pass, false, $start);
                if (!csm_shield_assignment_end($code, $end, $ends)) return $found;
            }
            $other = null;
        }
        if ($text === ';' || $text === '{' || $text === '}' || (!$depth && in_array($code[$j][0], $ends, true))) return $found;
        if ($assigned && !$depth) {
            // An arrow function keeps the assignment for later. The other arm has assignments of its own.
            if ($text === '=>') return $found;
            if ($text === ':' && !csm_shield_is_label($code, $j)) {
                $j = csm_shield_choice_start($code, $j);
                if (!$j) return $found;
                continue;
            }
        }
        if ($text === ',' && $depth === 0) {
            if ($other === null) $other = csm_shield_other_argument($code, $j + 1, true);
            if (!$other) {
                $j = csm_shield_argument_open($code, $j) + 1;
                continue;
            }
            if ($assigned || !in_array($code[$end][1], array(',', ')', ']'), true)) return $found;
        }
        if (($text === '=' || $text === '??=') && $depth === 0) {
            if (!$list) {
                // The value of an assignment can go on to another one, but not through a test or a sum.
                $assigned = true;
                if ($code[$j - 1][0] === T_VARIABLE) $found[] = $code[$j - 1][1];
                $j = csm_shield_target_start($code, $j);
                if ($j > 0 && in_array($code[$j - 1][1], $before, true)) continue;
                return $found;
            }
            if ($code[$j - 1][1] !== ')' && $code[$j - 1][1] !== ']') return $found;
            $kept = $found;
            for ($j -= 2; $j >= 0 && $code[$j][1] !== '(' && $code[$j][1] !== '['; $j--) {
                if ($code[$j][0] === T_VARIABLE) $found[] = $code[$j][1];
            }
            return $j <= 0 || $code[$j][1] === '[' && $code[$j - 1][0] === T_VARIABLE ? $kept : $found;
        }
    }
    return $found;
}

/**
 * The same facts for a PHP build without the tokenizer, from the plain text.
 */
function csm_shield_inspect_text($src, $facts) {
    $request = '\$_(?:REQUEST|GET|POST|COOKIE|SERVER)\b';
    $sinks = '(?:system|passthru|shell_exec|proc_open|popen|exec)\s*\(/i';
    $facts['exec'] = (bool) preg_match('/(?<![\w>:\\\\])\\\\?' . $sinks, preg_replace('/(?:->|::)\s*' . $sinks, '', $src));
    $facts['request'] = (bool) preg_match('/' . $request . '|php:\/\/input/i', $src);
    $facts['decode'] = (bool) preg_match('/(?:gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|openssl_decrypt)\s*\(|' .
        'eval\s*\([^;]*(?:hex2bin|pack|urldecode|convert_uudecode|bzdecompress|strrev|html_entity_decode)\s*\(/i', $src);
    // A page's own JavaScript may call eval too, so the request has to be in it.
    $facts['eval'] = (bool) preg_match('/(?<![\w>:$])eval\s*\(' . ($facts['decode'] ? '' : '[^;]*(?:' . $request . '|php:\/\/input)') . '/i', $src);
    $facts['call'] = (bool) preg_match('/' . $request . '\s*(?:\[[^\]]*\]\s*)+\(/', $src);
    return $facts;
}

/**
 * True if the script looks like a webshell: it reads request input and runs
 * commands or evaluates code, evaluates code it unpacks, or lets the request
 * name the function to call.
 */
function csm_shield_is_webshell($facts) {
    // A variable a function declares global is the script's own.
    foreach ($facts['globals'] as $local => $global) {
        foreach (array('named', 'sunk', 'called') as $kind) {
            if (isset($facts[$kind][$local])) $facts[$kind][$global] = true;
        }
    }
    return ($facts['request'] && ($facts['exec'] || $facts['eval'])) ||
        ($facts['eval'] && $facts['decode']) ||
        $facts['call'] ||
        (bool) array_intersect_key($facts['named'], $facts['called']) ||
        ($facts['request'] && (bool) array_intersect_key($facts['sunk'], $facts['called']));
}

/**
 * True if a request value looks like a command rather than an ordinary
 * argument. Used only for the single-letter parameter names, which collide
 * with legitimate application parameters (WordPress core's own c=0).
 *
 * A shell command needs a separator, a path, or the name of a binary. A bare
 * number or word is none of those.
 */
function csm_shield_is_command_value($value, $depth = 0) {
    if (is_array($value)) {
        foreach ($value as $item) {
            if (csm_shield_is_command_value($item, $depth)) return true;
        }
        return false;
    }
    if (!is_string($value)) return false;
    $v = trim($value);
    if ($v === '') return false;
    // No ordinary application flag is this long. Treating an oversized value as
    // uninteresting would hand an attacker a way to stay silent by padding.
    if (strlen($v) > 512) return true;
    // Shell metacharacters, or anything the shell would read as more than one word.
    if (preg_match('/[;|&\x60$(){}<>\\\\\s\'"]/', $v)) return true;
    // A path, absolute or traversing.
    if (strpos($v, '/') !== false || strpos($v, '..') !== false) return true;
    // A bare binary name.
    if (preg_match('/^(?:ls|id|pwd|whoami|uname|cat|head|tail|wget|curl|nc|ncat|socat|telnet|ftp|tftp|sh|bash|zsh|dash|python[0-9.]*|perl|ruby|node|php|awk|sed|env|base64|xxd|openssl|busybox|chmod|chown|rm|mv|cp|kill|ps|netstat|ifconfig|ipconfig|dir|type|systeminfo|net|tasklist)$/i', $v)) return true;
    // A packed webshell builds its sink name at runtime, so the source scan
    // finds nothing and this event is the only trace it leaves. Those hand the
    // command in base64, so look one level through it.
    if ($depth === 0 && preg_match('/^[A-Za-z0-9+\/_=-]{4,}$/', $v)) {
        // base64url swaps +/ for -_; a packed shell translates it back
        // before decoding, so normalise before the strict decode.
        $decoded = base64_decode(strtr($v, '-_', '+/'), true);
        if (is_string($decoded) && $decoded !== '' && $decoded === preg_replace('/[^\x20-\x7e]/', '', $decoded)) {
            return csm_shield_is_command_value($decoded, 1);
        }
    }
    return false;
}

/**
 * Emit a 403 and stop. Shared by every block path.
 */
function csm_shield_deny() {
    http_response_code(403);
    echo "<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body>\n";
    echo "<h1>403 Forbidden</h1>\n";
    echo "<p>PHP execution is not allowed from this location.</p>\n";
    echo "<hr><small>Security Policy</small></body></html>\n";
    exit;
}

/**
 * Check if an IP matches any entry in the allowlist (plain IP or CIDR).
 */
function csm_shield_ip_allowed($ip, $allowlist) {
    $ip_long = ip2long($ip);
    if ($ip_long === false) return false;

    foreach ($allowlist as $entry) {
        if (strpos($entry, '/') !== false) {
            list($subnet, $bits) = explode('/', $entry, 2);
            $subnet_long = ip2long($subnet);
            $mask = -1 << (32 - (int)$bits);
            if (($ip_long & $mask) === ($subnet_long & $mask)) return true;
        } else {
            if ($ip === $entry) return true;
        }
    }
    return false;
}

/**
 * Report whether the script lies in a home on the root-owned exempt list.
 * A missing or unreadable list exempts nobody.
 */
function csm_shield_exempt($script) {
    // All exemption checks fail closed, including on pools with disabled file functions.
    foreach (array('lstat', 'file', 'realpath') as $fn) {
        if (!function_exists($fn)) return false;
    }
    if ($script === '' || $script[0] !== '/' || preg_match('#/(?:\.{1,2}(?:/|$)|/|$)|[\x00\r\n]#', $script)) return false;
    if (!csm_shield_trusted_list(CSM_SHIELD_EXEMPT)) return false;
    $homes = @file(CSM_SHIELD_EXEMPT);
    if (!is_array($homes)) return false;
    foreach ($homes as $line) {
        $home = rtrim($line, "\n");
        if (substr_count($home, '/') < 2 || strpos($script, $home . '/') !== 0) continue;
        $resolved = @realpath($script);
        return $resolved !== false && strpos($resolved, $home . '/') === 0;
    }
    return false;
}

/**
 * Report whether a list under /opt/csm/shield is a real file in a real
 * directory, both owned by root and writable by nobody else.
 */
function csm_shield_trusted_list($path) {
    $dir = @lstat(dirname($path));
    $list = @lstat($path);
    $owner = 0;
    return $dir && $list && $dir['uid'] === $owner && $list['uid'] === $owner &&
        ($dir['mode'] & 0170022) === 0040000 && ($list['mode'] & 0170022) === 0100000;
}

/**
 * Return the plugin prelude listed for the script's directory, or null. A
 * .user.ini entry reaches only scripts inside the document root, as PHP reads
 * .user.ini files no higher than it. Apache's PHP module ignores .user.ini.
 * An .htaccess entry reaches its subtree.
 * The command line never reads per-directory settings, so it chains nothing.
 */
function csm_shield_prelude_for($script) {
    if (PHP_SAPI === 'cli') return null;
    if (PHP_SAPI === 'phpdbg' || PHP_SAPI === 'cli-server' || !csm_shield_trusted_list(CSM_SHIELD_PRELUDES)) return null;
    if (!function_exists('json_decode')) return null;
    $list = json_decode(@file_get_contents(CSM_SHIELD_PRELUDES), true);
    if (!is_array($list)) return null;
    $dir = dirname($script);
    $resolved = @realpath($script);
    if ($resolved === false) return null;
    $root = !empty($_SERVER['DOCUMENT_ROOT']) ? @realpath($_SERVER['DOCUMENT_ROOT']) : false;
    $best = null;
    foreach ($list as $entry) {
        if (!isset($entry['dir'], $entry['prelude'], $entry['kind'], $entry['file_id'])) continue;
        $d = $entry['dir'];
        if (!is_string($d) || $d === '' || ($dir !== $d && strpos($dir, $d . '/') !== 0) ||
            strpos($resolved, $d . '/') !== 0) continue;
        if ($entry['kind'] === 'user_ini') {
            if (PHP_SAPI === 'apache2handler') continue;
            if ($root === false || ($d !== $root && strpos($d, rtrim($root, '/') . '/') !== 0)) continue;
        } elseif ($entry['kind'] !== 'htaccess') {
            continue;
        }
        if ($best === null || strlen($d) > strlen($best['dir'])) $best = $entry;
    }
    return $best;
}

// PHP includes by name. Give it the open file checked against the daemon's
// record, while keeping __FILE__, __DIR__ and include_once at the plugin path.
class CSMShieldPreludeStream {
    public $context;
    private static $file;
    private static $path;

    public static function prepare($entry) {
        foreach (array('fopen', 'fstat', 'fclose', 'realpath', 'is_file', 'stream_wrapper_register', 'stream_wrapper_unregister') as $fn) {
            if (!function_exists($fn)) return false;
        }
        $path = $entry['prelude'];
        if ($path === __FILE__ || @realpath($path) !== $path || !@is_file($path)) return false;
        $file = @fopen($path, 'rbne');
        if (!$file) return false;
        $st = fstat($file);
        if (!$st || ($st['mode'] & 0170000) !== 0100000 ||
            $st['dev'] . ':' . $st['ino'] . ':' . $st['uid'] !== $entry['file_id'] ||
            !@stream_wrapper_register('csmshield', __CLASS__)) {
            fclose($file);
            return false;
        }
        self::$file = $file;
        self::$path = $path;
        return true;
    }

    public static function release() {
        stream_wrapper_unregister('csmshield');
        fclose(self::$file);
        self::$file = null;
    }

    public function stream_open($path, $mode, $options, &$opened_path) {
        $opened_path = self::$path;
        return $path === 'csmshield://prelude' && $mode === 'rb';
    }

    public function stream_read($count) { return fread(self::$file, $count); }
    public function stream_eof() { return feof(self::$file); }
    public function stream_stat() { return fstat(self::$file); }
    public function stream_set_option($option, $arg1, $arg2) { return false; }
}

/**
 * Deny the request, or for an exempt account record that it was allowed.
 */
function csm_shield_block($type, $script, $details) {
    if (csm_shield_exempt($script)) {
        csm_shield_log('EXEMPT_' . $type, $script, $details);
        return;
    }
    csm_shield_log($type, $script, $details);
    csm_shield_deny();
}

/**
 * Load shield config from /opt/csm/shield.conf.php.
 * Falls back to hardcoded defaults if file doesn't exist.
 */
function csm_shield_load_config() {
    $defaults = array(
        'blocked_paths' => array(
            '/wp-content/uploads/',
            '/wp-content/upgrade/',
            '/tmp/',
            '/dev/shm/',
            '/var/tmp/',
        ),
        'allowed_ips' => array(),
    );

    if (@file_exists(CSM_SHIELD_CONF)) {
        $custom = @include CSM_SHIELD_CONF;
        if (is_array($custom)) {
            if (isset($custom['blocked_paths']) && is_array($custom['blocked_paths'])) {
                $defaults['blocked_paths'] = $custom['blocked_paths'];
            }
            if (isset($custom['allowed_ips']) && is_array($custom['allowed_ips'])) {
                $defaults['allowed_ips'] = $custom['allowed_ips'];
            }
        }
    }

    return $defaults;
}

/**
 * Send one bounded datagram to the root daemon. The shared CageFS directory is
 * not tenant-writable; only the socket accepts writes, and the archive remains
 * root-only.
 */
function csm_shield_log($event_type, $script, $details) {
    // Capture content evidence before sending: the daemon may receive this
    // after the file changes. A missing or incomplete read earns no suppression.
    $digest = '-';
    if ($event_type === 'WEBSHELL_PARAM' && function_exists('hash') && function_exists('file_get_contents')) {
        $source = @file_get_contents($script, false, null, 0, 65537);
        if ($source !== false && strlen($source) <= 65536) $digest = hash('sha256', $source);
    }
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '-';
    $uri = isset($_SERVER['REQUEST_URI']) ? substr($_SERVER['REQUEST_URI'], 0, 200) : '-';
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr($_SERVER['HTTP_USER_AGENT'], 0, 100) : '-';
    $clean = function($value) { return str_replace(array("\r", "\n"), ' ', $value); };

    $line = sprintf("[%s] %s sha256=%s ip=%s script=%s uri=%s ua=%s details=%s\n",
        date('Y-m-d H:i:s'),
        $clean($event_type),
        $digest,
        $clean($ip),
        $clean($script),
        $clean($uri),
        $clean($ua),
        $clean($details)
    );

    $socket = @stream_socket_client('udg://' . CSM_SHIELD_SOCKET, $errno, $errstr, 0.05);
    if ($socket === false) {
        if (!defined('CSM_SHIELD_LOG_WARNED')) {
            define('CSM_SHIELD_LOG_WARNED', true);
            error_log('CSM PHP Shield: event socket unavailable');
        }
        return;
    }
    // A full daemon receive queue must never stall another tenant's request.
    @stream_set_blocking($socket, false);
    $sent = @fwrite($socket, $line);
    @fclose($socket);
    if ($sent !== strlen($line) && !defined('CSM_SHIELD_LOG_WARNED')) {
        define('CSM_SHIELD_LOG_WARNED', true);
        error_log('CSM PHP Shield: event socket write failed');
    }
}
