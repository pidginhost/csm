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
        $code[] = array($id, $text, $tokens[$i][1]);
    }
    // The rules look at most two tokens past the one they judge.
    $last = count($code);
    for ($i = 0; $i < 6; $i++) $code[] = array(0, "", "");

    $scopes = $calls = array();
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
        $scopes[$i] = $scope = $facts['scope'];
        if ($id === T_GLOBAL) {
            for ($j = $i + 1; $code[$j][0] === T_VARIABLE; $j += 2) $facts['globals'][$scope . $code[$j][1]] = true;
        }
        if ($id === T_NAMESPACE && $next !== '\\') $facts['namespace'] = $next !== '{';
        if ($id === T_VARIABLE) {
            if (csm_shield_is_request($text)) $facts['request'] = true;
        } elseif ($text === "\x60") {
            $facts['exec'] = true;
        } elseif ($id === T_EVAL) {
            if ($next === '(' && csm_shield_global_call($code, $i, $facts['namespace'])) {
                $facts['eval'] = true;
                if ($i >= $evalEnd) $evalEnd = csm_shield_argument_end($code, $i + 2);
            }
        } elseif ($next === '(' && ($id === T_STRING || $id === $qualified || $id === $relative)) {
            $name = strtolower(ltrim($text, '\\'));
            if (isset($pass[$name]) && csm_shield_global_call($code, $i, true)) $calls[$i] = 'text';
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
            $calls[$i] = $name === 'assert' ? 'assert' : $callers[$name];
        } elseif ($id === T_USE && $code[$i + 1][0] === T_FUNCTION) {
            for ($j = $i + 2; $j < $last && $code[$j][1] !== ';'; $j++) {
                if ($code[$j][0] === T_AS && isset($sinks[strtolower(ltrim($code[$j - 1][1], '\\'))])) {
                    $facts['alias'][strtolower($code[$j + 1][1])] = true;
                }
            }
        }
    }
    csm_shield_follow($code, $last, $scopes, $calls, $facts);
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

/** Functions that return the text they are given. */
function csm_shield_pass() {
    return array_flip(array('trim', 'ltrim', 'rtrim', 'stripslashes', 'strtolower', 'strval', 'urldecode', 'rawurldecode',
        'base64_decode', 'str_rot13', 'strrev', 'hex2bin', 'htmlspecialchars', 'html_entity_decode'));
}

/** Return the end of the argument at $j. */
function csm_shield_argument_end($code, $j) {
    for ($depth = 0; isset($code[$j + 3]); $j++) {
        $text = $code[$j][1];
        if ($text === '(' || $text === '[' || $text === '{') $depth++;
        if (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) break;
        if ($text === ',' && !$depth) break;
    }
    return $j;
}

/**
 * Follow the values in one piece of code: which variables receive a name from
 * the request or the name of a command function, and what is called.
 *
 * The code is read forward, one expression at a time. A node is what an
 * expression can return:
 *   v  its possible values: #A a request array, #R a request value, #S the name
 *      of a command function, #L other text, #E empty text, #I a string built
 *      from variables, #P a request value after fixed text, #N made from bits,
 *      #U anything else, or a variable (its key, as in t)
 *   t  the variable or element an assignment to it changes: the scope and the
 *      name, then each key after a NUL byte: [name, ->name, [] for a new item,
 *      or * for a key only known at run time
 *   i  the items of an array, or the targets of a list, by key
 *   u  what the items with an unknown key hold
 *   y  what the keys of an array can be
 *   n  the number of items, when all are numbered in order
 *   k  a literal, as an array key
 */
function csm_shield_follow($code, $last, $scopes, $calls, &$facts) {
    $s = new stdClass();
    $s->code = $code;
    $s->last = $last;
    $s->scopes = $scopes;
    $s->calls = $calls;
    $s->facts = &$facts;
    $s->i = 0;
    csm_shield_statements($s, false);
}

/** Read statements up to the end, or up to the brace that closes a function body. */
function csm_shield_statements($s, $body) {
    $heads = array(T_IF, T_ELSEIF, T_WHILE, T_SWITCH, T_FOR, T_DECLARE, T_CATCH);
    for ($depth = 0; $s->i < $s->last;) {
        $at = $s->i;
        list($id, $text) = $s->code[$at];
        if ($text === '{') $depth++;
        if ($text === '}' && --$depth < 0 && $body) return;
        if ($text === '#[') {
            csm_shield_items($s, ']');
            continue;
        }
        if ($id === T_FUNCTION) {
            while ($s->i < $s->last && !in_array($s->code[$s->i][1], array('(', ';', '{'), true)) $s->i++;
            if ($s->code[$s->i][1] === '(') csm_shield_arguments($s);
        } elseif ($id === T_FOREACH && $s->code[$at + 1][1] === '(') {
            $s->i += 2;
            $from = csm_shield_expression($s, 0);
            if ($s->code[$s->i][0] !== T_AS) continue;
            $s->i++;
            $to = csm_shield_expression($s, 0);
            if ($s->code[$s->i][1] === '=>') {
                $s->i++;
                $keys = isset($from['y']) ? $from['y'] : array('v' => array());
                if (isset($from['v']['#A']) || isset($from['v']['#R'])) $keys['v']['#R'] = 1;
                csm_shield_assign($s, $to, $keys);
                $to = csm_shield_expression($s, 0);
            }
            csm_shield_assign($s, $to, csm_shield_pick($from, '*'));
            if ($s->code[$s->i][1] === ')') $s->i++;
        } elseif (in_array($id, $heads, true) && $s->code[$at + 1][1] === '(') {
            // What follows the condition is a statement of its own, not a call.
            $s->i++;
            csm_shield_arguments($s);
        } else {
            csm_shield_expression($s, 0);
        }
        if ($s->i === $at) $s->i++;
    }
}

/** Read an expression whose operators bind at least as tightly as $min. */
function csm_shield_expression($s, $min) {
    static $levels = array('or' => 8, 'xor' => 9, 'and' => 10, '?' => 20, '??' => 25, '||' => 30, '&&' => 35,
        '|' => 40, '^' => 40, '&' => 40, '==' => 45, '!=' => 45, '===' => 45, '!==' => 45, '<>' => 45, '<=>' => 45,
        '<' => 50, '<=' => 50, '>' => 50, '>=' => 50, '.' => 60, '<<' => 65, '>>' => 65, '+' => 70, '-' => 70,
        '*' => 80, '/' => 80, '%' => 80, 'instanceof' => 90, '**' => 95);
    $at = $s->i;
    $node = csm_shield_operand($s);
    if ($s->i === $at) return $node;
    while ($s->i < $s->last) {
        $operator = strtolower($s->code[$s->i][1]);
        if (!isset($levels[$operator]) || $levels[$operator] < $min) break;
        $s->i++;
        if ($operator === '?') {
            // Only a shorthand conditional can return its condition.
            if ($s->code[$s->i][1] !== ':') $node = csm_shield_expression($s, 0);
            if ($s->code[$s->i][1] === ':') $s->i++;
            $node = csm_shield_either($node, csm_shield_expression($s, 21));
        } elseif ($operator === '??') {
            $node = csm_shield_either($node, csm_shield_expression($s, 25));
        } elseif ($operator === '.') {
            $node = csm_shield_join($node, csm_shield_expression($s, 61));
        } elseif ($levels[$operator] === 40 || $operator === '+') {
            // Texts combine bit by bit, and arrays add up.
            $node = csm_shield_bits(csm_shield_either($node, csm_shield_expression($s, $levels[$operator] + 1)));
        } else {
            // A test or a number is neither of its sides.
            csm_shield_expression($s, $levels[$operator] + 1);
            $node = array('v' => array('#U' => 1));
        }
    }
    return $node;
}

/** Read one operand with its prefixes, keys, members, calls and assignment. */
function csm_shield_operand($s) {
    static $rest = array('print' => 1, 'throw' => 1, 'include' => 1, 'include_once' => 1, 'require' => 1, 'require_once' => 1);
    $none = array('v' => array('#U' => 1));
    $lost = $string = $bits = false;
    for (;; $s->i++) {
        list($id, $text) = $s->code[$s->i];
        $next = $s->code[$s->i + 1][0];
        if ($text === '#[') {
            csm_shield_items($s, ']');
            $s->i--;
            continue;
        }
        if ($text === '@' || $text === '&' || $id === T_ARRAY_CAST || $id === T_OBJECT_CAST) continue;
        if ($id === T_STATIC && ($next === T_FUNCTION || (defined('T_FN') && $next === constant('T_FN')))) continue;
        if ($id === T_STRING_CAST) $string = true;
        elseif ($text === '~') $bits = true;
        elseif (in_array($text, array('!', '-', '+'), true) || in_array($id, array(T_INC, T_DEC, T_INT_CAST,
            T_DOUBLE_CAST, T_BOOL_CAST, T_UNSET_CAST, T_CLONE), true)) $lost = true;
        else break;
    }
    $node = $none;
    if ($id === T_VARIABLE) {
        $s->i++;
        $node = csm_shield_variable($s, $text);
    } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
        $s->i++;
        $value = $text === '""' ? '#E' : ($text === '' ? '#L' : '#S');
        $node = array('v' => array($value => 1), 'k' => csm_shield_literal($s->code[$s->i - 1]));
    } elseif ($id === T_LNUMBER || $id === T_DNUMBER) {
        $s->i++;
        $node['k'] = csm_shield_literal($s->code[$s->i - 1]);
    } elseif ($text === '(') {
        $s->i++;
        $node = csm_shield_expression($s, 0);
        csm_shield_close($s, ')');
    } elseif ($text === '[') {
        $node = csm_shield_items($s, ']');
    } elseif (($id === T_ARRAY || $id === T_LIST) && $s->code[$s->i + 1][1] === '(') {
        $s->i++;
        $node = csm_shield_items($s, ')');
    } elseif ($text === '"' || $text === 'b"' || $text === 'B"' || $text === "\x60" || $id === T_START_HEREDOC) {
        $node = csm_shield_string($s);
    } elseif ($text === '$') {
        while ($s->code[$s->i][1] === '$') $s->i++;
        $s->i++;
        if ($s->code[$s->i - 1][1] === '{') {
            csm_shield_expression($s, 0);
            csm_shield_close($s, '}');
        }
    } elseif ($id === T_FUNCTION) {
        csm_shield_function($s);
    } elseif (defined('T_FN') && $id === constant('T_FN')) {
        $s->i++;
        if ($s->code[$s->i][1] === '&') $s->i++;
        if ($s->code[$s->i][1] === '(') csm_shield_arguments($s);
        while ($s->i < $s->last && $s->code[$s->i][1] !== '=>') $s->i++;
        $s->i++;
        csm_shield_expression($s, 15);
    } elseif (defined('T_MATCH') && $id === constant('T_MATCH')) {
        $node = csm_shield_match($s);
    } elseif ($id === T_NEW) {
        csm_shield_new($s);
    } elseif (isset($rest[strtolower($text)]) || ($id !== T_STRING && strncasecmp($text, 'yield', 5) === 0)) {
        // These take everything on their right.
        $s->i++;
        csm_shield_expression($s, 15);
    } elseif (in_array($id, array(T_ISSET, T_EMPTY, T_EXIT, T_EVAL), true)) {
        $s->i++;
        if ($s->code[$s->i][1] === '(') csm_shield_arguments($s);
    } elseif ($id === T_STRING || $id === T_NS_SEPARATOR || $id === T_NAMESPACE || $id === T_STATIC ||
        ($id !== 0 && $text !== '' && ($text[0] === '\\' || strpos($text, '\\') || strncmp($text, '__', 2) === 0))) {
        $node = csm_shield_name($s);
    } else {
        return $none;
    }
    $node = csm_shield_postfix($s, $node, true);
    $operator = $s->code[$s->i][1];
    // Only a variable can stand before an assignment, so it binds here
    // whatever operator came first.
    if ($operator === '=' || $operator === '??=') {
        $s->i++;
        $value = csm_shield_expression($s, 15);
        csm_shield_assign($s, $node, $value);
        $node = $operator === '=' ? $value : csm_shield_either($node, $value);
    } elseif (strlen($operator) > 1 && substr($operator, -1) === '=' &&
        !in_array($operator, array('==', '===', '!=', '!==', '<=', '>='), true)) {
        $s->i++;
        $value = csm_shield_expression($s, 15);
        if ($operator === '.=') $value = csm_shield_join($node, $value);
        elseif (in_array($operator, array('+=', '|=', '&=', '^='), true)) $value = csm_shield_bits(csm_shield_either($node, $value));
        else $value = $none;
        csm_shield_assign($s, $node, $value);
        $node = $value;
    }
    if ($lost) return $none;
    if ($bits) $node = csm_shield_bits($node);
    return $string ? array('v' => $node['v']) : $node;
}

/** Return the node of the variable $name, just before the current position. */
function csm_shield_variable($s, $name) {
    if (csm_shield_is_request($name)) return array('v' => array('#A' => 1));
    $key = $s->scopes[$s->i - 1] . $name;
    // All methods share $this, and a global is the script's own variable.
    if ($name === '$this' || isset($s->facts['globals'][$key])) $key = '0' . $name;
    return array('v' => array($key => 1), 't' => $key);
}

/** Read the keys, members and calls after an operand. Without $calling, stop at the arguments. */
function csm_shield_postfix($s, $node, $calling) {
    while ($s->i < $s->last) {
        list($id, $text) = $s->code[$s->i];
        if ($text === '[') {
            $node = csm_shield_pick($node, csm_shield_key($s, ']'));
        } elseif ($text === '{' && $id === 0 && (isset($node['t']) || isset($node['v']['#R']) || isset($node['v']['#A']))) {
            // Braces are the old spelling of an array key. In a string they open the next variable.
            $at = $s->i;
            $key = csm_shield_key($s, '}');
            if ($key === null) {
                $s->i = $at;
                break;
            }
            $node = csm_shield_pick($node, $key);
        } elseif ($text === '->' || $text === '?->' || $text === '::') {
            $s->i++;
            list($id, $name) = $s->code[$s->i++];
            $request = false;
            if ($id === T_VARIABLE) {
                $request = csm_shield_is_request($name);
                $node = $text === '::' ? array('v' => array('0::' . $name => 1), 't' => '0::' . $name) : csm_shield_pick($node, '*');
                if ($request) $node = csm_shield_postfix($s, array('v' => array('#A' => 1)), false);
            } elseif ($name === '{' || $name === '$') {
                $key = '*';
                if ($name === '{') {
                    $s->i--;
                    $key = (string) csm_shield_key($s, '}');
                    if ($key === '') csm_shield_close($s, '}');
                    $key = $key !== '' && $key[0] === '[' ? '->' . substr($key, 1) : '*';
                } else {
                    $s->i++;
                }
                $node = csm_shield_pick($node, $key);
            } else {
                $node = $text === '::' ? array('v' => array('#U' => 1)) : csm_shield_pick($node, '->' . $name);
            }
            // A method is not the property of that name.
            if ($calling && $s->code[$s->i][1] === '(') {
                if ($request) csm_shield_call($s, $node);
                csm_shield_arguments($s);
                $node = array('v' => array('#U' => 1));
            }
        } elseif ($text === '(' && $calling) {
            csm_shield_arguments($s);
            csm_shield_call($s, $node);
            $node = array('v' => array('#U' => 1));
        } elseif ($id === T_INC || $id === T_DEC) {
            $s->i++;
            $node = array('v' => array('#U' => 1));
        } else {
            break;
        }
    }
    return $node;
}

/** Read a constant, class or function name, and the call when arguments follow. */
function csm_shield_name($s) {
    while ($s->code[$s->i][0] === T_NS_SEPARATOR || $s->code[$s->i][0] === T_NAMESPACE) $s->i++;
    $at = $s->i++;
    while ($s->code[$s->i][0] === T_NS_SEPARATOR) {
        $at = $s->i + 1;
        $s->i += 2;
    }
    $node = array('v' => array('#U' => 1));
    if ($s->code[$s->i][1] !== '(') return $node;
    $arguments = csm_shield_arguments($s);
    if (!isset($s->calls[$at])) return $node;
    $call = $s->calls[$at];
    $wanted = $call === 'text' ? array('string', 'value') : array('callback', 'assertion');
    foreach ($arguments as $n => $argument) {
        // A label decides before the position.
        if ($argument[0] === '...') {
            if ($n > (int) $call) continue;
        } elseif ($argument[0] !== '' ? !in_array($argument[0], $wanted, true) : $n !== (int) $call) {
            continue;
        }
        if ($call === 'text') return array('v' => $argument[1]['v']);
        if ($call !== 'assert') {
            csm_shield_call($s, $argument[1]);
            continue;
        }
        // A test of some flags is no code.
        if (isset($argument[1]['v']['#N'])) continue;
        foreach ($argument[1]['v'] as $value => $_) {
            if (strpos($value, '->') === false && $value !== '#E' && $value !== '#U') $s->facts['eval'] = true;
        }
    }
    return $node;
}

/** Read arguments, parameters or a condition. Returns a label and a node by position. */
function csm_shield_arguments($s) {
    $found = array();
    $label = '';
    $n = 0;
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== ')';) {
        $at = $s->i;
        if ($s->code[$at + 1][1] === ':') {
            $label = $s->code[$at][1];
            $s->i += 2;
        }
        $spread = $s->code[$s->i][1] === '...';
        if ($spread) $s->i++;
        $node = csm_shield_expression($s, 0);
        $text = $s->code[$s->i][1];
        // A type before a parameter is no argument.
        if ($s->i > $at && ($text === ',' || $text === ')')) {
            if ($spread && isset($node['n'])) {
                foreach ($node['i'] as $key => $item) $found[$n + (int) substr($key, 1)] = array('', $item);
                $n += $node['n'];
            } else {
                // Unpacked values can fill any later position.
                $found[$n++] = $spread ? array('...', csm_shield_pick($node, '*')) : array($label, $node);
            }
            $label = '';
        }
        if ($s->i === $at || $text === ',') $s->i++;
    }
    csm_shield_end($s);
    return $found;
}

/** Read the items of an array or a list. */
function csm_shield_items($s, $close) {
    // Fixed text is nothing to follow, and data files hold a lot of it.
    $fixed = array('#L' => 1, '#E' => 1, '#U' => 1);
    $node = array('v' => array('#U' => 1), 'i' => array(), 'u' => array('v' => array()), 'y' => array('v' => array()));
    $n = 0;
    $known = $numbered = true;
    $empty = true;
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== $close;) {
        $at = $s->i;
        if ($s->code[$at][1] === ',') {
            // A list can leave out a target.
            if ($empty) $n++;
            $empty = true;
            $s->i++;
            continue;
        }
        $empty = false;
        $spread = $s->code[$at][1] === '...';
        if ($spread) $s->i++;
        $item = csm_shield_expression($s, 0);
        if ($spread && $known && isset($item['n'])) {
            foreach ($item['i'] as $key => $part) $node['i']['[' . ($n + (int) substr($key, 1))] = $part;
            $n += $item['n'];
            continue;
        }
        if ($spread) {
            $item = csm_shield_pick($item, '*');
            $key = '*';
        } elseif ($s->code[$s->i][1] === '=>') {
            $numbered = false;
            csm_shield_add($node['y'], array('v' => array_diff_key($item['v'], $fixed)));
            $key = isset($item['k']) ? $item['k'] : '*';
            if (preg_match('/^\[(?:0|[1-9]\d*)$/D', $key)) $n = max($n, (int) substr($key, 1) + 1);
            $s->i++;
            $item = csm_shield_expression($s, 0);
        } else {
            $key = $known ? '[' . $n++ : '*';
        }
        // Items after an unknown key can have any number.
        if ($key === '*') {
            $known = false;
            csm_shield_add($node['u'], $item);
            $key .= $at;
        }
        if (isset($item['t']) || !empty($item['i']) || array_diff_key($item['v'], $fixed)) $node['i'][$key] = $item;
        else unset($node['i'][$key]);
        if ($s->i === $at) $s->i++;
    }
    csm_shield_end($s);
    if ($known && $numbered) $node['n'] = $n;
    return $node;
}

/** Step over a closing token. Unfinished code has none. */
function csm_shield_end($s) {
    if ($s->i < $s->last) $s->i++;
}

/** Read a string with variables in it. One that holds a single value and no other text returns that value. */
function csm_shield_string($s) {
    $close = $s->code[$s->i][0] === T_START_HEREDOC ? '' : substr($s->code[$s->i][1], -1);
    $node = null;
    $text = false;
    for ($s->i++; $s->i < $s->last; ) {
        list($id, $token) = $s->code[$s->i];
        if ($close === '' ? $id === T_END_HEREDOC : $token === $close) break;
        $at = $s->i++;
        if ($id === T_ENCAPSED_AND_WHITESPACE) {
            // The indent and the last line break of a heredoc are no part of its text.
            if ($close !== '' || trim($s->code[$at][2]) !== '') $text = true;
            continue;
        }
        if ($id === T_VARIABLE || $s->code[$s->i][0] === T_STRING_VARNAME) {
            if ($id !== T_VARIABLE) $token = '$' . $s->code[$s->i++][1];
            $part = csm_shield_postfix($s, csm_shield_variable($s, $token), false);
        } else {
            $part = csm_shield_expression($s, 0);
        }
        if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) csm_shield_close($s, '}');
        $node = $node === null ? $part : csm_shield_join($node, $part);
    }
    csm_shield_end($s);
    if ($close === "\x60") return array('v' => array('#U' => 1));
    if ($text) return array('v' => array('#L' => 1));
    return array('v' => $node === null ? array('#E' => 1) : $node['v'] + array('#I' => 1));
}

function csm_shield_function($s) {
    while ($s->i < $s->last && $s->code[$s->i][1] !== '{') {
        if ($s->code[$s->i][1] === '(') csm_shield_arguments($s);
        else $s->i++;
    }
    csm_shield_end($s);
    csm_shield_statements($s, true);
    csm_shield_end($s);
}

function csm_shield_match($s) {
    $node = array('v' => array('#U' => 1));
    $s->i++;
    if ($s->code[$s->i][1] === '(') csm_shield_arguments($s);
    if ($s->code[$s->i][1] !== '{') return $node;
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== '}';) {
        $at = $s->i;
        if ($s->code[$at][1] === '=>') {
            $s->i++;
            $node = csm_shield_either($node, csm_shield_expression($s, 0));
        } else {
            csm_shield_expression($s, 0);
        }
        if ($s->i === $at) $s->i++;
    }
    csm_shield_end($s);
    return $node;
}

function csm_shield_new($s) {
    $s->i++;
    list($id, $text) = $s->code[$s->i];
    if ($id === T_CLASS) {
        csm_shield_function($s);
        return;
    }
    $node = array('v' => array('#U' => 1));
    if ($id === T_VARIABLE || $text === '(') {
        $s->i++;
        if ($text === '(') {
            $node = csm_shield_expression($s, 0);
            csm_shield_close($s, ')');
        } else {
            $node = csm_shield_variable($s, $text);
        }
        $node = csm_shield_postfix($s, $node, false);
    } else {
        while (in_array($s->code[$s->i][0], array(T_STRING, T_STATIC, T_NS_SEPARATOR, T_NAMESPACE), true) ||
            strpos($s->code[$s->i][1], '\\') !== false) $s->i++;
    }
    if ($s->code[$s->i][1] !== '(') return;
    // The request can name a class as well.
    if (isset($node['v']['#R'])) $s->facts['call'] = true;
    csm_shield_arguments($s);
}

/** Read a key. Returns null when no expression and closing bracket follow. */
function csm_shield_key($s, $close) {
    $s->i++;
    if ($s->code[$s->i][1] === $close && $close === ']') {
        $s->i++;
        return '[]';
    }
    if ($s->code[$s->i + 1][1] === $close) {
        $key = csm_shield_literal($s->code[$s->i]);
        if ($key !== '*') {
            $s->i += 2;
            return $key;
        }
    }
    csm_shield_expression($s, 0);
    if ($s->code[$s->i][1] !== $close && $close === '}') return null;
    csm_shield_close($s, $close);
    return '*';
}

/** Return the key a literal stands for, or * when only running the code tells. */
function csm_shield_literal($token) {
    if ($token[0] === T_LNUMBER || $token[0] === T_NUM_STRING) {
        if (preg_match('/^0x[0-9a-f]+$/Di', $token[1])) return '[' . hexdec($token[1]);
        return preg_match('/^(?:0|[1-9]\d*)$/D', $token[1]) ? '[' . $token[1] : '*';
    }
    if ($token[0] !== T_CONSTANT_ENCAPSED_STRING || strpos($token[2], '\\') !== false) return '*';
    return '[' . substr($token[2], strcspn($token[2], '\'"') + 1, -1);
}

function csm_shield_close($s, $close) {
    while ($s->i < $s->last && $s->code[$s->i][1] !== $close) {
        $at = $s->i;
        csm_shield_expression($s, 0);
        if ($s->i === $at) $s->i++;
    }
    csm_shield_end($s);
}

/** Return what the element or property $key of a node holds. */
function csm_shield_pick($node, $key) {
    $found = array('v' => array());
    if (isset($node['v']['#A']) || isset($node['v']['#R'])) $found['v']['#R'] = 1;
    foreach ($node['v'] as $value => $_) {
        if ($value[0] !== '#') $found['v'][$value . "\0" . $key] = 1;
    }
    if (isset($node['t'])) $found['t'] = $node['t'] . "\0" . $key;
    if (!empty($node['i'])) {
        if ($key === '*') {
            foreach ($node['i'] as $item) csm_shield_add($found, $item);
        } else {
            // An array cast to an object turns its keys into properties.
            if ($key[0] === '-') $key = '[' . substr($key, 2);
            csm_shield_add($found, $node['u']);
            if (isset($node['i'][$key])) csm_shield_add($found, $node['i'][$key]);
        }
    }
    if (!$found['v']) $found['v']['#U'] = 1;
    return $found;
}

/** Add the values and items $b can hold to $a. */
function csm_shield_add(&$a, $b) {
    $a['v'] += $b['v'];
    if (empty($b['i'])) return;
    if (empty($a['i'])) {
        $a['i'] = $b['i'];
        $a['u'] = $b['u'];
        return;
    }
    foreach ($b['i'] as $key => $item) {
        if (isset($a['i'][$key])) csm_shield_add($a['i'][$key], $item);
        else $a['i'][$key] = $item;
    }
    csm_shield_add($a['u'], $b['u']);
}

/** Return a node that can hold the values of either one. */
function csm_shield_either($a, $b) {
    unset($a['t'], $a['k'], $a['n'], $a['y']);
    csm_shield_add($a, $b);
    return $a;
}

/** Mark a value made from bits. It is new text, or most often just a number. */
function csm_shield_bits($node) {
    unset($node['v']['#L'], $node['v']['#E']);
    $node['v']['#N'] = 1;
    return $node;
}

/** Return the node of two joined texts. A side that is not surely fixed text can be empty when the code runs. */
function csm_shield_join($a, $b) {
    $fixed = array('#L' => 1, '#S' => 1);
    $before = !array_diff_key($a['v'], $fixed);
    $after = !array_diff_key($b['v'], $fixed);
    $node = array('v' => $after ? array() : $a['v']);
    if (!$before) {
        $node['v'] += $b['v'];
    } elseif (isset($b['v']['#A']) || isset($b['v']['#R']) || isset($b['v']['#P'])) {
        // Fixed text builds a different name, but a request value can still complete it.
        $node['v']['#P'] = 1;
    }
    if ($before || $after || isset($a['v']['#L']) || isset($b['v']['#L'])) $node['v']['#L'] = 1;
    // Only two empty texts are surely empty.
    if ($a['v'] !== $b['v']) unset($node['v']['#E']);
    return $node;
}

/** Give the variable, or the targets of the list, in $to what $from holds. */
function csm_shield_assign($s, $to, $from) {
    if (isset($to['t'])) {
        if (isset($from['v']['#A']) || isset($from['v']['#R']) || isset($from['v']['#P'])) $s->facts['named'][$to['t']] = true;
        if (isset($from['v']['#S'])) $s->facts['sunk'][$to['t']] = true;
    } elseif (empty($to['i'])) {
        return;
    }
    foreach (isset($to['t']) ? (isset($from['i']) ? $from['i'] : array()) : $to['i'] as $key => $item) {
        if ($key[0] === '*') $key = '*';
        if (isset($to['t'])) csm_shield_assign($s, array('t' => $to['t'] . "\0" . $key), $item);
        else csm_shield_assign($s, $item, csm_shield_pick($from, $key));
    }
}

/** Note that the value of $node is called as a function. */
function csm_shield_call($s, $node) {
    foreach ($node['v'] as $value => $_) {
        if ($value === '#R') $s->facts['call'] = true;
        elseif ($value === '#S') $s->facts['exec'] = true;
        elseif ($value[0] !== '#') $s->facts['called'][$value] = true;
    }
}

/** True if a called variable or element can be one of $named, or lies inside one. */
function csm_shield_meets($named, $called) {
    $all = $open = $exact = array();
    foreach ($named as $name => $_) {
        // An object and an array hold the same names.
        $name = str_replace("\0->", "\0[", $name);
        $exact[$name] = true;
        $parts = explode("\0", $name);
        $all[$parts[0]][] = $parts;
        if (in_array('*', $parts, true) || in_array('[]', $parts, true)) $open[$parts[0]][] = $parts;
    }
    foreach ($called as $name => $_) {
        $parts = explode("\0", str_replace("\0->", "\0[", $name));
        $path = $parts[0];
        if (!isset($all[$path])) continue;
        // Known keys are looked up, so a long list of them stays cheap.
        $keys = in_array('*', $parts, true) ? $all : $open;
        foreach (isset($keys[$path]) ? $keys[$path] : array() as $key) {
            if (count($key) > count($parts)) continue;
            foreach ($key as $n => $part) {
                if ($part === $parts[$n] || $part === '*' || $parts[$n] === '*') continue;
                // A new item gets a number.
                if ($part !== '[]' || !preg_match('/^\[\d+$/D', $parts[$n])) continue 2;
            }
            return true;
        }
        for ($n = 1; !isset($exact[$path]); $n++) {
            if (!isset($parts[$n])) continue 2;
            $path .= "\0" . $parts[$n];
        }
        return true;
    }
    return false;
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
    return ($facts['request'] && ($facts['exec'] || $facts['eval'])) ||
        ($facts['eval'] && $facts['decode']) ||
        $facts['call'] ||
        csm_shield_meets($facts['named'], $facts['called']) ||
        ($facts['request'] && csm_shield_meets($facts['sunk'], $facts['called']));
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
 * .user.ini files no higher than it; an .htaccess entry reaches its subtree.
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
