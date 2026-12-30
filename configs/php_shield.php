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
 * Errors before a block decision fail open. Once the Shield blocks a script,
 * it stops execution even if PHP cannot log the event or set the status.
 */

// A disabled define() must not turn a path into the name of an undefined
// constant on old PHP. Only publishing these settings to the site needs it.
class CSMShieldPaths {
    const SOCKET = '/var/log/csm-php-shield/events.sock';
    const CONF = '/opt/csm/shield.conf.php';
    const EXEMPT = '/opt/csm/shield/exempt';
    const PRELUDES = '/opt/csm/shield/preludes.json';
}

try {
    @define('CSM_SHIELD_VERSION', '2.4.0');
    @define('CSM_SHIELD_SOCKET', CSMShieldPaths::SOCKET);
    @define('CSM_SHIELD_CONF', CSMShieldPaths::CONF);
    @define('CSM_SHIELD_EXEMPT', CSMShieldPaths::EXEMPT);
    @define('CSM_SHIELD_PRELUDES', CSMShieldPaths::PRELUDES);
} catch (Throwable $e) {
} catch (Exception $e) {
}

// A displayed warning can send a 200 before a block sets 403. Keep the
// fatal errors that PHP 8 leaves visible under @, subject to the site's mask.
$csm_level = null;
$csm_display = null;
$csm_quiet = false;
try {
    // Probe separately: @ changes the level and function_exists can be disabled.
    if (@error_reporting() !== null) {
        $csm_mask = error_reporting() & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR | E_RECOVERABLE_ERROR);
        $csm_level = error_reporting($csm_mask);
        if (error_reporting() !== $csm_mask) $csm_level = null;
    }
    // Older PHP can disable or lock the level. Hide output without losing the log.
    if ($csm_level === null) {
        $csm_display = @ini_set('display_errors', '0');
        if ($csm_display === false) $csm_display = null;
    }
    $csm_quiet = $csm_level !== null || $csm_display !== null;
    if (!$csm_quiet) {
        $csm_current = @ini_get('display_errors');
        $csm_quiet = $csm_current === '0' || $csm_current === '';
    }
} catch (Throwable $e) {
} catch (Exception $e) {
}

// Fail open if a check cannot reach a decision.
try {
    $csm_script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    if ($csm_script !== '' && $csm_script !== __FILE__) {
        if ($csm_quiet) csm_shield_checks($csm_script);
        else @csm_shield_checks($csm_script);
    }

} catch (Throwable $e) {
} catch (Exception $e) {
    // Fail open -- don't break sites if shield has a bug
}
if ($csm_level !== null) error_reporting($csm_level);
if ($csm_display !== null) ini_set('display_errors', $csm_display);
unset($csm_level, $csm_mask, $csm_display, $csm_quiet, $csm_current);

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
    register_shutdown_function('csm_shield_log_eval_fatal');
}

function csm_shield_log_eval_fatal() {
    $error = error_get_last();
    if ($error !== null && $error['type'] === E_ERROR && strpos($error['message'], 'eval()') !== false) {
        csm_shield_log('EVAL_FATAL', $error['file'], 'Fatal in eval(): ' . substr($error['message'], 0, 200));
    }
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
 *   copies  the variables each variable can take its value from
 *   roles, own, sent  variables that hold a callable, whether each function of
 *           the script only returns its argument, and values passed to a callable
 *
 * Tokens separate code from comments and strings, so help text and inert
 * literals cannot turn a legitimate endpoint into a hit. They take far more
 * memory than the source, so the script is read in pieces, each cut at the
 * end of a statement. A very long list is shortened, or cut at an item.
 */
function csm_shield_inspect($path) {
    $facts = array('exec' => false, 'request' => false, 'eval' => false, 'decode' => false,
        'call' => false, 'named' => array(), 'sunk' => array(), 'called' => array(), 'paths' => array(array()),
        'lists' => 0, 'limits' => array(), 'decoded' => array(),
        'copies' => array(), 'roles' => array(), 'own' => array(), 'sent' => array(),
        'captures' => array(), 'classes' => array(), 'class_open' => false,
        'scope' => 0, 'scopes' => array(), 'functions' => 0, 'opening' => 0, 'globals' => array(), 'alias' => array(),
        'namespace' => 0, 'namespaces' => array(), 'fallback' => array());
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
        unset($tokens);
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
            $new = strlen($read) - strlen($open);
            $buffer = (string) substr($buffer, $new);
            $step = $piece;
            // Inside a long list, keep the expression around the items to come.
            $short = $new > 0 && $tokens[$cut - 1] === ',' ? csm_shield_compact($tokens, $cut) : null;
            $open = $short === null ? '<?php ' : $short;
            if ($short !== null) continue;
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
    $body = false;
    $attribute = defined('T_ATTRIBUTE') ? constant('T_ATTRIBUTE') : -1;
    foreach ($tokens as $i => $token) {
        if (is_array($token)) {
            if ($token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                $open[] = '$';
                $nested++;
            } elseif ($token[0] === $attribute) {
                $open[] = '[';
            } elseif (!$open && ($token[0] === T_FUNCTION || $token[0] === T_CLASS)) {
                $body = csm_shield_anonymous($tokens, $i);
            }
        } elseif ($token === '{' && !$open) {
            // Named declarations and control blocks can span pieces. An anonymous
            // body belongs to the expression that started before its opening brace.
            if ($body) $open[] = '{';
            $body = false;
        } elseif ($token === '{' || $token === '(' || $token === '[') {
            $open[] = $token;
        } elseif ($token === '}' || $token === ')' || $token === ']') {
            if (array_pop($open) === '$') $nested--;
        } elseif ($nested === 0) {
            if ($token === ';' && !$open) {
                $cut = $i + 1;
                $body = false;
            }
            if ($token === ',') $item = $i + 1;
        }
    }
    // shortcut: a statement of this many tokens is read in parts, so the memory stays bounded.
    return $cut === 0 && count($tokens) > 65536 ? $item : $cut;
}

/** Tell an opening bracket (1) from a closing one (-1) and other code (0). */
function csm_shield_bracket($token) {
    if (is_array($token)) {
        return $token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES ||
            (defined('T_ATTRIBUTE') && $token[0] === constant('T_ATTRIBUTE')) ? 1 : 0;
    }
    if ($token === '(' || $token === '[' || $token === '{') return 1;
    return $token === ')' || $token === ']' || $token === '}' ? -1 : 0;
}

/**
 * Return the code of the first $count tokens with the plain items of each
 * unfinished array left out. %5, which is no valid code, stands for five items
 * made of numbers, fixed text and constants. Returns null if too much remains.
 */
function csm_shield_compact($tokens, $count) {
    static $plain = null, $names = null;
    if ($plain === null) {
        $plain = array_flip(array(T_LNUMBER, T_DNUMBER, T_STRING, T_ARRAY, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT));
        $names = csm_shield_sinks() + array('php://input' => 1);
    }
    $open = array();
    for ($i = 0; $i < $count; $i++) {
        $side = csm_shield_bracket($tokens[$i]);
        if ($side > 0) $open[] = $i;
        elseif ($side < 0) array_pop($open);
    }
    $open = array_flip($open);
    $out = $lists = array();
    // $size parts are kept so far. The last one that has a meaning ends at $used.
    $size = $used = $previous = 0;
    for ($i = 0; $i < $count; $i++) {
        $token = $tokens[$i];
        $id = is_array($token) ? $token[0] : 0;
        $text = is_array($token) ? $token[1] : $token;
        $n = count($lists) - 1;
        if ($token === ',' && isset($lists[$n])) {
            list($start, $mark, $items, $keyed) = $lists[$n];
            if ($keyed || $used > $start) {
                $out[$size++] = ',';
                $used = $size;
            } else {
                if ($mark !== $start - 1) {
                    $mark = $start++;
                    $items = 0;
                }
                $items++;
                $out[$mark] = '%' . $items . ',';
                $size = $start;
            }
            $lists[$n] = array($size, $mark, $items, false);
            $previous = 0;
            continue;
        }
        $side = csm_shield_bracket($token);
        $counts = false;
        if ($side > 0) {
            $array = $text === '[' || ($text === '(' && $previous === T_ARRAY);
            $counts = !$array;
            $lists[] = $array && isset($open[$i]) ? array($size + 1, -1, 0, false) : null;
        } elseif ($side < 0) {
            array_pop($lists);
        } elseif ($id === T_DOUBLE_ARROW) {
            // A later write to the same key replaces an earlier one.
            if (isset($lists[$n])) $lists[$n][3] = true;
        } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
            $counts = strpos($text, '\\') !== false || isset($names[strtolower(trim($text, "bB'\""))]);
        } else {
            $counts = !isset($plain[$id]) && $text !== ',' && $text !== '-' && $text !== '+' && $text !== '.';
        }
        $comment = $id === T_COMMENT || $id === T_DOC_COMMENT;
        $out[$size++] = $comment || $id === T_INLINE_HTML ? ' ' : $text;
        if ($counts) $used = $size;
        // shortcut: with this much to keep the list is cut at an item, so the memory stays bounded.
        if ($used > 16384) return null;
        if (!$comment && $id !== T_WHITESPACE) $previous = $id;
    }
    $short = implode('', array_slice($out, 0, $size));
    return strlen($short) > 65536 ? null : $short;
}

/** A class without a name may go straight to its base class or body. */
function csm_shield_anonymous($tokens, $i) {
    $class = $tokens[$i][0] === T_CLASS;
    while (isset($tokens[++$i])) {
        $token = $tokens[$i];
        if (is_array($token)) {
            if ($token[1] === '&' || in_array($token[0], array(T_WHITESPACE, T_COMMENT, T_DOC_COMMENT), true)) continue;
            return $class && ($token[0] === T_EXTENDS || $token[0] === T_IMPLEMENTS);
        }
        if ($token !== '&') return $token === '(' || ($class && $token === '{');
    }
    return false;
}

/**
 * Add what the first $count tokens show to $facts. Returns false once the
 * code ends at __halt_compiler, which only data follows.
 */
function csm_shield_inspect_tokens(&$tokens, $count, &$facts) {
    $sinks = csm_shield_sinks();
    $decoders = array('gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1,
        'base64_decode' => 1, 'openssl_decrypt' => 1);
    // Ordinary libraries use these near an eval, so they count only inside its argument.
    $unpackers = array('hex2bin' => 1, 'pack' => 1, 'urldecode' => 1, 'rawurldecode' => 1,
        'convert_uudecode' => 1, 'bzdecompress' => 1, 'strrev' => 1, 'html_entity_decode' => 1);
    $callers = csm_shield_callers();
    $qualified = defined('T_NAME_FULLY_QUALIFIED') ? constant('T_NAME_FULLY_QUALIFIED') : -1;
    $relative = defined('T_NAME_RELATIVE') ? constant('T_NAME_RELATIVE') : -1;
    // PHP 5.2 has no namespace tokens.
    $namespace = defined('T_NAMESPACE') ? constant('T_NAMESPACE') : -1;
    $separator = defined('T_NS_SEPARATOR') ? constant('T_NS_SEPARATOR') : -1;
    $nameToken = defined('T_NAME_QUALIFIED') ? constant('T_NAME_QUALIFIED') : -1;
    $pass = csm_shield_pass();

    // The server sets these, not the visitor.
    $fixed = array('DOCUMENT_ROOT' => 1, 'SCRIPT_FILENAME' => 1, 'REQUEST_TIME' => 1, 'REQUEST_TIME_FLOAT' => 1);
    $evalEnd = 0;
    $named = $facts['namespace'];
    $more = true;
    $code = array();
    $key = -1;
    for ($i = 0; $i < $count; $i++) {
        // Release each tokenizer record as we replace it. PHP 5 arrays are large.
        $token = $tokens[$i];
        unset($tokens[$i]);
        if (!is_array($token)) {
            if (($token === ']' || $token === '}') && $key >= 2) {
                // A fixed key may be written in parts. Only the complete name
                // can identify server metadata or a particular global array.
                $base = $key - 2;
                $value = $code[$key][2];
                $n = count($code);
                for ($j = $key + 1; $j + 1 < $n && $code[$j][1] === '.' &&
                    $code[$j + 1][0] === T_CONSTANT_ENCAPSED_STRING; $j += 2) $value .= $code[$j + 1][2];
                $key = -1;
                if ($code[$base][1] === '$_SERVER') {
                    if ($j === $n && isset($fixed[$value])) $code[$base][1] = '$_SERVER_FIXED';
                } elseif (csm_shield_is_request('$' . $value)) {
                    if ($j === $n) {
                        $code[$base] = array(T_VARIABLE, '$' . $value);
                        while (--$n > $base) array_pop($code);
                        continue;
                    }
                    // A variable tail can be empty.
                    if ($code[$j][1] === '.') $facts['request'] = true;
                }
            }
            // namespace { ... } returns to the global namespace.
            if ($token === '{' && $code && $code[count($code) - 1][0] === $namespace) $named = false;
            $code[] = array(0, $token);
            continue;
        }
        $id = $token[0];
        if ($id === T_WHITESPACE || $id === T_COMMENT || $id === T_DOC_COMMENT) continue;
        if ($id === T_HALT_COMPILER) {
            $more = false;
            break;
        }
        $text = $token[1];
        if ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE || $id === T_INLINE_HTML) {
            // A binary prefix is outside the quotes. A B inside is part of the name.
            $value = '';
            $literal = '';
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $quote = ($text[0] === 'b' || $text[0] === 'B') ? 1 : 0;
                $value = $token[1] = csm_shield_unescape((string) substr($text, $quote + 1, -1), $text[$quote]);
                if (strcasecmp($value, 'php://input') === 0) $facts['request'] = true;
                // Keep empty strings distinct from other literals in joined names.
                if ($value === '') $literal = '""';
            }
            // Only function names ignore case and a leading namespace separator.
            $name = strtolower(ltrim($value, '\\'));
            $text = isset($sinks[$name]) ? "'" . $name : $literal;
            $n = count($code);
            if ($id === T_CONSTANT_ENCAPSED_STRING && $n >= 2 && in_array($code[$n - 1][1], array('[', '{'), true) &&
                ($n === 2 || !in_array($code[$n - 3][1], array('::', '->', '?->'), true))) {
                $var = $code[$n - 2][1];
                if ($var === '$_SERVER' || $var === '$GLOBALS' || ($var === '$' && $code[$n - 1][1] === '{')) $key = $n;
            }
        }
        if ($id === T_STRING_VARNAME && csm_shield_is_request('$' . $text)) $facts['request'] = true;
        // Before PHP 8 a leading backslash is a separate token. Keep the
        // wrapper together so nested calls have the same boundaries.
        $n = count($code);
        if ($n && $code[$n - 1][0] === $namespace && $id !== $separator) $named = true;
        if ($id === T_STRING && $n && $code[$n - 1][0] === $separator && isset($pass[strtolower($text)]) &&
            ($n === 1 || ($code[$n - 2][0] !== T_STRING && ($code[$n - 2][0] !== $namespace || !$named)))) {
            array_pop($code);
            if ($n > 1 && $code[$n - 2][0] === $namespace) array_pop($code);
            $text = '\\' . $text;
        } elseif ($id === $relative && !$named && isset($pass[strtolower(substr($text, 10))])) {
            // Outside a namespace, namespace\name is the global function.
            $id = $qualified;
            $text = substr($text, 9);
        }
        $code[] = $id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE ?
            array($id, $text, $token[1]) : array($id, $text);
    }
    $tokens = array();
    // Pad lookahead even for an incomplete final statement.
    $last = count($code);
    for ($i = 0; $i < 6; $i++) $code[] = array(0, "", "");

    $scopes = $calls = $groups = array();
    $importing = false;
    $arrow = defined('T_FN') ? constant('T_FN') : -1;
    $trait = defined('T_TRAIT') ? constant('T_TRAIT') : -1;
    $enum = defined('T_ENUM') ? constant('T_ENUM') : -1;
    for ($i = 0; $i < $last; $i++) {
        $id = $code[$i][0];
        $text = $code[$i][1];
        $next = $code[$i + 1][1];
        if ($text === '(' || $text === '[' || $text === '#[') $groups[] = $i;
        if (($text === ')' || $text === ']') && $groups) $code[array_pop($groups)][2] = $i;
        // A method and an unrelated function can have the same name.
        if (($id === T_CLASS && (!$i || $code[$i - 1][1] !== '::')) || $id === $trait || $id === $enum) {
            $facts['class_open'] = true;
        }
        // Closures have their own locals. Only explicit captures and globals
        // can refer to an outer variable with the same name.
        if ($id === T_FUNCTION && (!$i || $code[$i - 1][0] !== T_USE)) {
            if (isset($facts['classes'][count($facts['scopes'])])) $code[$i][2] = true;
            $facts['opening'] = ++$facts['functions'];
        } elseif ($id === T_USE && $next === '(' && $facts['opening']) {
            for ($j = $i + 2; $j < $last && $code[$j][1] !== ')'; $j++) {
                if ($code[$j][1] === ',' || $code[$j][1] === '&') continue;
                if ($code[$j][0] !== T_VARIABLE) break;
                // The enclosing expression may itself be an arrow. Resolve
                // its binding when we reach this capture in the expression.
                $scopes[$j] = $facts['scope'];
                $code[$j][2] = $facts['opening'];
            }
        } elseif ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            $facts['scopes'][] = $facts['scope'];
            if ($facts['class_open']) {
                $facts['classes'][count($facts['scopes'])] = true;
                $facts['class_open'] = false;
            }
            if ($facts['opening']) $facts['scope'] = $facts['opening'];
            $facts['opening'] = 0;
        } elseif ($text === '}') {
            unset($facts['classes'][count($facts['scopes'])]);
            $facts['scope'] = (int) array_pop($facts['scopes']);
        } elseif ($text === ';') {
            $facts['opening'] = 0;
            $importing = false;
        }
        if ($id === $arrow) $scopes[$i] = $facts['scope'];
        if (($id === T_VARIABLE || $id === T_STRING_VARNAME) && !isset($scopes[$i])) {
            // A default value is assigned to the parameter, not to an outer variable.
            $scopes[$i] = $facts['opening'] ? $facts['opening'] : $facts['scope'];
        }
        if ($id === T_GLOBAL) {
            for ($j = $i + 1; $code[$j][0] === T_VARIABLE; $j += 2) {
                $facts['globals'][$facts['scope'] . $code[$j][1]] = true;
                if ($code[$j + 1][1] !== ',') break;
            }
        }
        if ($id === $namespace && $next !== '\\') {
            $ns = 0;
            for ($j = $i + 1; $j < $last; $j++) {
                if ($code[$j][0] === $separator) continue;
                if ($code[$j][0] !== T_STRING && $code[$j][0] !== $nameToken) break;
                $ns = csm_shield_namespace($facts, $ns, $code[$j][1]);
            }
            $facts['namespace'] = $ns;
            $facts['alias'] = array();
        }
        if ($facts['namespace'] && ($id === T_FUNCTION || $next === '(')) $code[$i][3] = $facts['namespace'];
        if ($id === T_VARIABLE) {
            if (csm_shield_is_request($text) && (!$i || $code[$i - 1][1] !== '::')) $facts['request'] = true;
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
            $decoder = isset($decoders[$name]) || ($i < $evalEnd && isset($unpackers[$name]));
            // A reference can be copied without ever being invoked. Keep the
            // callable's role until the expression parser sees an actual call.
            if (($decoder || isset($sinks[$name])) && $code[$i + 2][1] === '...' && $code[$i + 3][1] === ')') {
                $ref = array('v' => array($decoder ? '#D' : '#S' => 1));
                if ($decoder && isset($pass[$name])) $ref['c'] = array('text' => 1);
                $calls[$i] = $ref;
                continue;
            }
            if ($decoder) $facts['decode'] = true;
            if (!isset($sinks[$name]) && !isset($callers[$name])) continue;
            if (isset($sinks[$name])) {
                $facts['exec'] = true;
                continue;
            }
            $calls[$i] = $name === 'assert' ? 'assert' : $callers[$name];
        } elseif ($id === T_USE && $code[$i + 1][0] === T_FUNCTION) {
            $importing = true;
        } elseif ($importing && $id === T_AS && isset($sinks[strtolower(ltrim($code[$i - 1][1], '\\'))])) {
            $facts['alias'][strtolower($next)] = true;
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
    if ($i >= 2 && $code[$i - 1][1] === '&' && $code[$i - 2][0] === T_FUNCTION) return false;
    if (defined('T_NS_SEPARATOR') && $previous === T_NS_SEPARATOR) {
        return $i === 1 || ($code[$i - 2][0] !== T_STRING && ($code[$i - 2][0] !== T_NAMESPACE || !$namespace));
    }
    return $previous !== T_OBJECT_OPERATOR && $previous !== T_DOUBLE_COLON && $previous !== T_FUNCTION && $previous !== T_NEW &&
        (!defined('T_NULLSAFE_OBJECT_OPERATOR') || $previous !== constant('T_NULLSAFE_OBJECT_OPERATOR'));
}

/** Functions that run a command. */
function csm_shield_sinks() {
    return array('system' => 1, 'passthru' => 1, 'shell_exec' => 1, 'proc_open' => 1, 'popen' => 1, 'exec' => 1);
}

/** The argument at this position names, or on old PHP versions is, the code to run. */
function csm_shield_callers() {
    return array('call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'assert' => 0,
        'register_shutdown_function' => 0, 'forward_static_call' => 0, 'forward_static_call_array' => 0, 'ob_start' => 0,
        'array_filter' => 1, 'array_walk' => 1, 'array_walk_recursive' => 1, 'array_reduce' => 1,
        'usort' => 1, 'uasort' => 1, 'uksort' => 1, 'preg_replace_callback' => 1, 'iterator_apply' => 1);
}

/** Return what a known function does with its first argument: return it as text, or call it. */
function csm_shield_roles($key) {
    static $known = null;
    if ($known === null) {
        $known = array_merge(csm_shield_callers(), array('assert' => 'assert'));
        foreach (csm_shield_pass() as $name => $_) $known[$name] = 'text';
    }
    $name = strtolower(ltrim((string) substr($key, 1), '\\'));
    return isset($known[$name]) ? array($known[$name] => 1) : array();
}

/** Share a long namespace prefix across all the calls in it. */
function csm_shield_namespace(&$facts, $ns, $name) {
    foreach (explode('\\', strtolower($name)) as $part) {
        if ($part === '') continue;
        $key = $ns . '\\' . $part;
        if (!isset($facts['namespaces'][$key])) $facts['namespaces'][$key] = count($facts['namespaces']) + 1;
        $ns = $facts['namespaces'][$key];
    }
    return $ns;
}

/** Keep qualified functions distinct. Methods share a name across classes. */
function csm_shield_own($s, $name, $ns = 0) {
    $name = strtolower($name);
    $method = strrpos($name, '::');
    if ($method !== false) return '(' . substr($name, $method);
    if (isset($name[0]) && $name[0] === '\\') $ns = 0;
    elseif (strncmp($name, 'namespace\\', 10) === 0) $name = substr($name, 10);
    $last = strrpos($name, '\\');
    if ($last !== false) {
        $ns = csm_shield_namespace($s->facts, $ns, substr($name, 0, $last));
        $name = substr($name, $last + 1);
    }
    return '(' . ($ns ? $ns . '\\' : '') . $name;
}

/** Functions that return the text they are given. */
function csm_shield_pass() {
    return array_flip(array('trim', 'ltrim', 'rtrim', 'stripslashes', 'strtolower', 'strtoupper', 'strval', 'urldecode', 'rawurldecode',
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
 *      of a command function, #D a decoder reference, #L other text,
 *      #E empty text, #I a string built
 *      from variables, #P a request value after fixed text, #N made from bits,
 *      #U anything else, or a variable (its key as in t, with ! after fixed text
 *      and ? when joined to other text). A key 0@ and a number is a value passed
 *      to a callable, which counts if that callable returns or calls it
 *   t  the variable or element an assignment to it changes: the scope and the
 *      name, then each key after a NUL byte: [name, ->name, + for a new item,
 *      or * for a key only known at run time
 *   i  the items of an array, or the targets of a list, by key
 *   x  limits on each unknown key in a literal: position, numeric range, later writes
 *   y  what the keys of an array can be
 *   o  keys in insertion order, false for a key missing from some choices
 *   f  the prefix whose order is known before a dynamic key or spread
 *   g  smallest nonzero change in the length of an optional tail
 *   r  the unpacked order when choices have different numeric keys
 *   k  a literal, as an array key
 *   c  roles of callables, with ( before the name of the script's own function,
 *      and literal parts of the names of pipe targets
 *   j  every variable in v is already marked as joined
 */
function csm_shield_follow($code, $last, $scopes, $calls, &$facts) {
    $s = new stdClass();
    $s->code = $code;
    $s->last = $last;
    $s->scopes = $scopes;
    $s->calls = $calls;
    $s->pipe = false;
    $s->spreads = 0;
    $s->facts = &$facts;
    $s->i = 0;
    $s->arrow = null;
    $s->bindings = array();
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
            if (csm_shield_header($s) !== null) $depth++;
        } elseif ($id === T_FOREACH && $s->code[$at + 1][1] === '(') {
            $s->i += 2;
            $from = csm_shield_expression($s, 0);
            if ($s->code[$s->i][0] !== T_AS) continue;
            $s->i++;
            $to = csm_shield_expression($s, 0);
            if ($s->code[$s->i][1] === '=>') {
                $s->i++;
                csm_shield_assign($s, $to, array('v' => csm_shield_keys($from)));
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
        '<' => 50, '<=' => 50, '>' => 50, '>=' => 50, '|>' => 55, '<<' => 65, '>>' => 65, '+' => 70, '-' => 70,
        '*' => 80, '/' => 80, '%' => 80, 'instanceof' => 90, '**' => 95);
    // Before PHP 8, concatenation tied with addition and bound more tightly than shifts.
    if (!isset($levels['.'])) $levels['.'] = version_compare(PHP_VERSION, '8.0', '<') ? $levels['+'] : 60;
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
            csm_shield_either($node, csm_shield_expression($s, 21));
        } elseif ($operator === '??') {
            // All defaults contribute possible values, so a chain can fold from the left.
            csm_shield_either($node, csm_shield_expression($s, 26));
        } elseif ($operator === '.') {
            csm_shield_join($node, csm_shield_expression($s, $levels['.'] + 1));
        } elseif ($operator === '|>') {
            // Only the complete right operand names the callable. A lookup can
            // return a fixed callback even when its input comes from the request.
            $outer = $s->pipe;
            $s->pipe = true;
            $right = csm_shield_expression($s, $levels[$operator] + 1);
            $s->pipe = $outer;
            csm_shield_call($s, $right);
            $node = csm_shield_send($s, $right, $node);
        } elseif ($levels[$operator] === 40 || $operator === '+') {
            // Texts combine bit by bit, and arrays add up.
            csm_shield_bits($node, $operator, csm_shield_expression($s, $levels[$operator] + 1));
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
    static $unknown = array('v' => array('#U' => 1));
    $none = $unknown;
    $lost = $string = $bits = false;
    $start = $s->i;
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
    } elseif ($id === T_LNUMBER || $id === T_DNUMBER || $id === T_NUM_STRING) {
        $s->i++;
        $node['k'] = csm_shield_literal($s->code[$s->i - 1]);
    } elseif ($text === '(' || (isset($s->calls[$s->i]) && $s->calls[$s->i] === 'text')) {
        $node = csm_shield_group($s);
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
        if (csm_shield_function($s)) $node['c'] = array('text' => 1);
    } elseif (defined('T_FN') && $id === constant('T_FN')) {
        $outer = $s->arrow;
        $arrow = new stdClass();
        $arrow->base = $s->scopes[$s->i];
        $arrow->scope = ++$s->facts['functions'];
        $arrow->locals = array();
        $arrow->parameters = true;
        $s->arrow = $arrow;
        $s->i++;
        if ($s->code[$s->i][1] === '&') $s->i++;
        $param = '';
        if ($s->code[$s->i][1] === '(') {
            $param = csm_shield_parameter($s);
            csm_shield_arguments($s);
        }
        $arrow->parameters = false;
        while ($s->i < $s->last && $s->code[$s->i][1] !== '=>') $s->i++;
        csm_shield_end($s);
        if (csm_shield_returns(csm_shield_expression($s, 15), $param)) $node['c'] = array('text' => 1);
        foreach ($arrow->locals as $key => $previous) {
            if ($previous === null) unset($s->bindings[$key]);
            else $s->bindings[$key] = $previous;
        }
        $s->arrow = $outer;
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
    } elseif ($id === T_STRING || $id === T_STATIC || (defined('T_NAMESPACE') && ($id === T_NS_SEPARATOR || $id === T_NAMESPACE)) ||
        ($id !== 0 && $text !== '' && ($text[0] === '\\' || strpos($text, '\\') || strncmp($text, '__', 2) === 0))) {
        $node = csm_shield_name($s);
    } else {
        return $none;
    }
    $node = csm_shield_postfix($s, $node, true);
    if ($s->pipe && isset($node['k']) && $node['k'] !== '*') {
        $name = (string) substr($node['k'], 1);
        $node['c'] = csm_shield_pipe_text($name) + csm_shield_roles($node['k']) + array(csm_shield_own($s, $name) => 1);
    }
    $operator = $s->code[$s->i][1];
    // Only a variable can stand before an assignment, so it binds here
    // whatever operator came first.
    if ($operator === '=' || $operator === '??=') {
        $s->i++;
        $value = csm_shield_expression($s, 15);
        csm_shield_assign($s, $node, $value);
        if ($operator === '=') $node = $value;
        else csm_shield_either($node, $value);
    } elseif (strlen($operator) > 1 && substr($operator, -1) === '=' &&
        !in_array($operator, array('==', '===', '!=', '!==', '<=', '>='), true)) {
        $s->i++;
        $value = csm_shield_expression($s, 15);
        $target = $node;
        if ($operator === '.=') csm_shield_join($node, $value);
        elseif (in_array($operator, array('+=', '|=', '&=', '^='), true)) csm_shield_bits($node, $operator[0], $value);
        else $node = $none;
        csm_shield_assign($s, $target, $node);
    }
    if ($lost) {
        if ($s->i === $start + 2 && ($id === T_LNUMBER || $id === T_NUM_STRING || $id === T_DNUMBER) &&
            isset($node['k']) && $node['k'] !== '*' &&
            in_array($s->code[$start][1], array('-', '+'), true)) {
            // The unsigned magnitude of the minimum key already wraps to the minimum.
            $number = (int) substr($node['k'], 1);
            if ($s->code[$start][1] === '-' && $number !== -PHP_INT_MAX - 1) $number = -$number;
            $none['k'] = '[' . $number;
        }
        return $none;
    }
    if ($bits) csm_shield_bits($node, '~');
    if ($string && !($id === T_CONSTANT_ENCAPSED_STRING && $s->i === $start + 2)) return array('v' => $node['v']);
    return $node;
}

/** Peel redundant groups and text wrappers together. PHP 5 needs a large frame per call. */
function csm_shield_group($s) {
    $wrap = false;
    $open = $s->i + (int) ($s->code[$s->i][1] !== '(');
    $end = isset($s->code[$open][2]) ? $s->code[$open][2] : $s->last;
    $close = $end;
    while (true) {
        $next = $open + 1;
        $inner = $next + (int) (isset($s->calls[$next]) && $s->calls[$next] === 'text');
        if ($s->code[$inner][1] !== '(') break;
        // A mask, operator or call after the inner group belongs to the outer expression.
        if (isset($s->code[$inner][2])) {
            if ($close === $s->last || $s->code[$inner][2] !== $close - 1) break;
            $close--;
        } elseif ($close !== $s->last) break;
        if ($s->i !== $open) $wrap = true;
        $s->i = $next;
        $open = $inner;
    }
    if ($s->i === $open) {
        $s->i++;
        $node = csm_shield_expression($s, 0);
        csm_shield_close($s, ')');
    } else {
        $node = csm_shield_name($s);
    }
    $s->i += $end - $close;
    return $wrap ? array('v' => $node['v']) : $node;
}

/** Return the node of the variable $name, just before the current position. */
function csm_shield_variable($s, $name) {
    if (csm_shield_is_request($name)) return array('v' => array('#A' => 1));
    $at = $s->i - 1;
    $scope = $s->scopes[$at];
    $base = $scope . $name;
    $key = isset($s->bindings[$base]) ? $s->bindings[$base] : $base;
    if (isset($s->facts['captures'][$key])) $key = $s->facts['captures'][$key];
    // All methods share $this, and a global is the script's own variable.
    if ($name === '$this' || isset($s->facts['globals'][$key])) $key = '0' . $name;
    // Arrow functions capture by value. Give even a captured variable its
    // own destination so an assignment cannot change the enclosing function.
    $arrow = $s->arrow;
    if ($arrow !== null && $scope === $arrow->base && $name !== '$this' && !array_key_exists($base, $arrow->locals)) {
        $arrow->locals[$base] = isset($s->bindings[$base]) ? $s->bindings[$base] : null;
        $local = $arrow->scope . $name;
        $s->bindings[$base] = $local;
        if (!$arrow->parameters && $s->code[$s->i][1] !== '=') {
            csm_shield_assign($s, array('t' => $local), array('v' => array($key => 1)));
        }
        $key = $local;
    }
    if (isset($s->code[$at][2])) {
        $inner = $s->code[$at][2] . $name;
        if ($s->code[$at - 1][1] === '&') $s->facts['captures'][$inner] = $key;
        else csm_shield_assign($s, array('t' => $inner), array('v' => array($key => 1)));
    }
    return array('v' => array($key => 1), 't' => $key);
}

function csm_shield_static_property($key) {
    $path = "0::\0" . $key;
    return array('v' => array($path => 1), 't' => $path);
}

/** Read the keys, members and calls after an operand. Without $calling, stop at the arguments. */
function csm_shield_postfix($s, $node, $calling) {
    $member = false;
    $path = '';
    while ($s->i < $s->last) {
        list($id, $text) = $s->code[$s->i];
        $key = null;
        if ($text === '[') {
            $key = csm_shield_key($s, ']');
        } elseif ($text === '{' && $id === 0 && (isset($node['t']) || isset($node['v']['#R']) || isset($node['v']['#A']) || $member ||
            $s->code[$s->i - 1][0] === T_CONSTANT_ENCAPSED_STRING || in_array($s->code[$s->i - 1][1], array(')', ']', '}', '"'), true))) {
            // Braces are the old spelling of an array key. In a string they open the next variable.
            $at = $s->i;
            $key = csm_shield_key($s, '}');
            if ($key === null) {
                $s->i = $at;
                break;
            }
        } elseif (($text === '->' || $text === '?->') && $s->code[$s->i + 1][0] === T_STRING && $s->code[$s->i + 2][1] !== '(') {
            $member = true;
            $key = '->' . $s->code[$s->i + 1][1];
            $s->i += 2;
        }
        if ($key !== null) {
            // Only literals need a selection at every level. Hash a variable path once.
            if (isset($node['i']) || isset($node['k'])) $node = csm_shield_pick($node, $key);
            else $path .= "\0" . $key;
            continue;
        }
        if ($path !== '') {
            $node = csm_shield_pick($node, substr($path, 1));
            $path = '';
        }
        if ($text === '->' || $text === '?->' || $text === '::') {
            $member = true;
            $s->i++;
            list($id, $name) = $s->code[$s->i++];
            $request = false;
            if ($id === T_VARIABLE) {
                $node = $text === '::' ? csm_shield_static_property('[' . substr($name, 1)) : csm_shield_pick($node, '*');
                if (version_compare(PHP_VERSION, '7.0', '<') && ($text === '->' || csm_shield_is_request($name))) {
                    // PHP 5 reads $o->$name[0] as $o->{$name[0]}. After :: this
                    // applies to method calls, but a property keeps its offsets.
                    $offsets = '';
                    while ($s->code[$s->i][1] === '[' || ($s->code[$s->i][0] === 0 && $s->code[$s->i][1] === '{')) {
                        $at = $s->i;
                        $offset = csm_shield_key($s, $s->code[$at][1] === '[' ? ']' : '}');
                        if ($offset === null) {
                            $s->i = $at;
                            break;
                        }
                        $offsets .= "\0" . $offset;
                    }
                    $request = $offsets !== '' && csm_shield_is_request($name);
                    if ($text === '::' && $offsets !== '') $node = csm_shield_pick($node, substr($offsets, 1));
                }
            } elseif ($name === '{' || $name === '$') {
                $key = '*';
                if ($name === '{') $s->i--;
                if ($s->code[$s->i][1] === '{') {
                    $key = (string) csm_shield_key($s, '}');
                    if ($key === '') {
                        csm_shield_close($s, '}');
                        $key = '*';
                    } elseif ($text !== '::' && $key[0] === '[') $key = '->' . substr($key, 1);
                } else {
                    $s->i++;
                }
                $node = $text === '::' && $name === '$' ? csm_shield_static_property($key) : csm_shield_pick($node, $key);
            } else {
                $node = $text === '::' ? array('v' => array('#U' => 1)) : csm_shield_pick($node, '->' . $name);
            }
            // A method is not the property of that name.
            if ($calling && $s->code[$s->i][1] === '(') {
                if ($request) $s->facts['call'] = true;
                $node = csm_shield_own_call($s, $id === T_STRING ? '::' . $name : '');
            }
        } elseif ($text === '(' && $calling) {
            // A first-class callable keeps the value for a later invocation.
            if ($s->code[$s->i + 1][1] === '...' && $s->code[$s->i + 2][1] === ')') {
                $s->i += 3;
                unset($node['t']);
                continue;
            }
            $value = csm_shield_first(csm_shield_arguments($s));
            csm_shield_call($s, $node);
            $node = csm_shield_send($s, $node, $value);
        } elseif ($id === T_INC || $id === T_DEC) {
            $s->i++;
            $node = array('v' => array('#U' => 1));
        } else {
            break;
        }
    }
    return $path === '' ? $node : csm_shield_pick($node, substr($path, 1));
}

/** Read a constant, class or function name, and the call when arguments follow. */
function csm_shield_name($s) {
    $start = $s->i;
    while (defined('T_NAMESPACE') && ($s->code[$s->i][0] === T_NS_SEPARATOR || $s->code[$s->i][0] === T_NAMESPACE)) $s->i++;
    $at = $s->i++;
    while (defined('T_NS_SEPARATOR') && $s->code[$s->i][0] === T_NS_SEPARATOR) {
        $at = $s->i + 1;
        $s->i += 2;
    }
    $node = array('v' => array('#U' => 1));
    if ($s->code[$s->i][1] !== '(') {
        if ($s->code[$at][0] === T_STRING) $node['k'] = csm_shield_literal($s->code[$at]);
        return $node;
    }
    if (!isset($s->calls[$at])) {
        $name = '';
        for ($i = $start; $i <= $at; $i++) $name .= $s->code[$i][1];
        return csm_shield_own_call($s, $name, isset($s->code[$at][3]) ? $s->code[$at][3] : 0);
    }
    if ($s->code[$s->i + 1][1] === '...' && $s->code[$s->i + 2][1] === ')') {
        $s->i += 3;
        if (is_array($s->calls[$at])) return $s->calls[$at];
        $node['c'] = array($s->calls[$at] => 1);
        return $node;
    }
    $arguments = csm_shield_arguments($s);
    $call = $s->calls[$at];
    $wanted = $call === 'text' ? array('string', 'value') : array($call === 'assert' ? 'assertion' : 'callback');
    $values = array();
    foreach ($arguments as $argument) {
        list($label, $item, $n) = $argument;
        // A label decides before the position.
        if ($label === '...') {
            if ($n > (int) $call) continue;
        } elseif ($label !== '' ? !in_array($label, $wanted, true) : $n !== (int) $call) {
            continue;
        }
        if ($call === 'text') $values += $item['v'];
        elseif ($call !== 'assert') csm_shield_call($s, $item);
        elseif (csm_shield_assert_text($item['v'])) $s->facts['eval'] = true;
    }
    return $values ? array('v' => $values) : $node;
}

/** Read the arguments of a function or method the rules do not know, or a reference to it. */
function csm_shield_own_call($s, $name, $ns = 0) {
    $node = array('v' => array('#U' => 1));
    $reference = $s->code[$s->i + 1][1] === '...' && $s->code[$s->i + 2][1] === ')';
    if (!$reference) {
        $value = csm_shield_first(csm_shield_arguments($s));
        // Most calls pass a variable. Store names only for direct request values.
        if (!isset($value['v']['#R']) && !isset($value['v']['#A'])) return $node;
    }
    $own = array();
    if ($name !== '') {
        $role = csm_shield_own($s, $name, $ns);
        // Only a bare function call can fall back to the global function.
        if ($ns && strpos($name, '\\') === false) {
            $s->facts['fallback']['(?' . $role] = array($role, '(' . strtolower($name));
            $role = '(?' . $role;
        }
        $own[$role] = 1;
    }
    if ($reference) {
        $s->i += 3;
        if ($own) $node['c'] = $own;
        return $node;
    }
    return csm_shield_send($s, $node + array('c' => $own), $value);
}

/** Return the first argument, unless a label or an unpacked array decides which one it is. */
function csm_shield_first($arguments) {
    if ($arguments && $arguments[0][0] === '' && $arguments[0][2] === 0) return $arguments[0][1];
    return array('v' => array('#U' => 1));
}

/** Pass $value to a callable. Return what comes back if the callable returns its argument. */
function csm_shield_send($s, $target, $value) {
    static $fixed = array('#L' => 1, '#E' => 1, '#U' => 1, '#S' => 1, '#D' => 1, '#I' => 1, '#N' => 1);
    $none = array('v' => array('#U' => 1));
    $roles = isset($target['c']) ? $target['c'] : array();
    if (isset($target['k'])) $roles += csm_shield_roles($target['k']) + array(csm_shield_own($s, (string) substr($target['k'], 1)) => 1);
    if (isset($roles[0])) csm_shield_call($s, $value);
    if (isset($roles['text'])) return array('v' => $value['v']);
    if (empty($value['i']) && !array_diff_key($value['v'], $fixed)) return $none;
    // The second item of a callable array names the method.
    if (isset($target['i']['[1']['c'])) {
        foreach ($target['i']['[1']['c'] as $role => $_) {
            if (is_string($role) && $role[0] === '(') $roles['(::' . substr($role, 1)] = 1;
        }
    }
    $targets = array();
    foreach ($roles as $role => $_) {
        if (is_string($role) && $role[0] === '(') $targets[$role] = true;
    }
    foreach ($target['v'] as $path => $_) {
        if ($path[0] !== '#' && $path[0] !== '!') $targets[ltrim($path, '?')] = true;
    }
    if (!$targets) return $none;
    // A later line can define the function or fill the variable, so decide at the end.
    $key = '0@' . count($s->facts['sent']);
    $s->facts['sent'][$key] = $targets;
    csm_shield_assign($s, array('t' => $key), $value);
    return array('v' => array($key => 1));
}

/** A flag test on its own supplies no code to assert. */
function csm_shield_assert_text($values) {
    if (isset($values['#N'])) return false;
    foreach ($values as $value => $_) {
        // The result of a call is unknown.
        if (strpos($value, "\0->") === false && $value !== '#E' && $value !== '#U' &&
            strncmp(ltrim($value, '!?'), '0@', 2) !== 0) return true;
    }
    return false;
}

/** Read arguments, parameters or a condition. Keep each label, value and earliest position. */
function csm_shield_arguments($s) {
    $found = array();
    $label = '';
    $position = '';
    $n = 0;
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== ')';) {
        $at = $s->i;
        if ($s->code[$at + 1][1] === ':') {
            $label = $s->code[$at][1];
            $s->i += 2;
        }
        $spread = $s->code[$s->i][1] === '...';
        if ($spread) {
            $s->i++;
            $s->spreads++;
        }
        $node = csm_shield_expression($s, 0);
        if ($spread) $s->spreads--;
        $text = $s->code[$s->i][1];
        // A type before a parameter is no argument.
        if ($s->i > $at && ($text === ',' || $text === ')')) {
            $items = $spread ? csm_shield_ordered($node) : null;
            if ($spread && ($items !== null || isset($node['f']))) {
                // Numeric keys fill positions in insertion order. Strings are argument labels.
                if ($items === null) $items = $node;
                $order = isset($items['f']) ? $items['f'] : $items['o'];
                $start = $n;
                $min = $n;
                foreach ($order as $key => $present) {
                    $numeric = csm_shield_index($key);
                    if (isset($items['i'][$key])) $found[] = array($numeric ? $position : substr($key, 1), $items['i'][$key], $n);
                    if ($numeric) {
                        $n++;
                        if ($present) $min++;
                    }
                }
                if (isset($items['f'])) {
                    // A spread can append numbers, but only an explicit key can
                    // replace a numeric argument in the prefix.
                    foreach ($items['i'] as $key => $item) {
                        if (isset($order[$key])) continue;
                        if ($key[0] === '[' && !csm_shield_index($key)) {
                            $found[] = array(substr($key, 1), $item, $min);
                        } else {
                            $replace = $key[0] === '*' && $items['x'][$key][1] === null;
                            $found[] = array('...', $item, $replace ? $start : $min);
                        }
                    }
                    $position = '...';
                } elseif ($n !== $min && (!isset($items['g']) || $items['g'] === 1)) {
                    // The only callback slots are zero and one. A group that
                    // adds at least two cannot shift a later value by just one.
                    $position = '...';
                }
                $n = $min;
            } elseif ($spread) {
                // This array may be empty, or shift later positional arguments to the right.
                $position = '...';
                $found[] = array($position, csm_shield_pick($node, '*'), $n);
            } else {
                $found[] = array($label, $node, $n++);
            }
            $label = '';
        }
        if ($s->i === $at || $text === ',') $s->i++;
    }
    csm_shield_end($s);
    return $found;
}

function csm_shield_keys($node) {
    $keys = isset($node['y']) ? $node['y'] : array();
    if (isset($node['v']['#A']) || isset($node['v']['#R'])) $keys['#R'] = 1;
    return $keys;
}

/** Only canonical decimal strings become integer keys. */
function csm_shield_index($key) {
    $number = substr($key, 1);
    return $key[0] === '[' && (string) (int) $number === $number;
}

function csm_shield_next_index($n, $key) {
    $next = (int) substr($key, 1) + 1;
    // PHP 8.0 started counting from a negative first index in a literal.
    if ($n === null && $next < 0 && version_compare(PHP_VERSION, '8.0', '>=')) return $next;
    return max($n === null ? 0 : $n, $next);
}

/** A union can add items after an optional key, so their positions can vary. */
function csm_shield_ordered($node) {
    if (isset($node['r'])) return $node['r'];
    if (!isset($node['o']) || (isset($node['v']['#N']) && in_array(false, $node['o'], true))) return null;
    return $node;
}

/** An optional group can add two or more elements together, never just one. */
function csm_shield_range($node, $at, $min, $max) {
    $limit = array($at, (int) $min, $max);
    if (isset($node['g']) && $node['g'] > 1) $limit['gap'] = $node['g'];
    return $limit;
}

/** A following offset, call or operator belongs to the expression reader. */
function csm_shield_nested_list($s, $close) {
    $open = $s->i;
    list($id, $text) = $s->code[$open];
    if ($id === T_ARRAY || $id === T_LIST) {
        if ($s->code[++$open][1] !== '(') return null;
    } elseif ($text !== '[') return null;
    if (!isset($s->code[$open][2])) return null;
    $after = $s->code[$s->code[$open][2] + 1][1];
    if ($after !== ',' && $after !== $close) return null;
    $s->i = $open + 1;
    return $text === '[' ? ']' : ')';
}

/** Read the items of an array or a list. */
function csm_shield_items($s, $close) {
    // Fixed text is nothing to follow, and data files hold a lot of it.
    static $fixed = array('#L' => 1, '#E' => 1, '#U' => 1);
    // Share empty arrays until the first item returns, even for deeply nested lists.
    static $initial = array('v' => array('#U' => 1), 'i' => array(), 'y' => array());
    $parents = array();
    $node = $initial;
    $order = array();
    $n = $high = null;
    $known = $empty = true;
    // A following offset can select fixed text for a key or a suffix.
    $indexed = isset($s->code[$s->i][2]) && in_array($s->code[$s->code[$s->i][2] + 1][1], array('[', '{'), true);
    $s->i++;
    while (true) {
        if ($s->i >= $s->last || $s->code[$s->i][1] === $close) {
            if ($known) $node['o'] = $order;
            elseif (isset($node['x'])) {
                // Share the last write to each key across all the uncertain items.
                $list = ++$s->facts['lists'];
                foreach ($node['x'] as $key => $_) {
                    $node['x'][$key][] = $order;
                    $node['x'][$key][] = $list;
                }
            }
            csm_shield_end($s);
            if (!$parents) return $node;
            $item = $node;
            list($node, $order, $n, $high, $known, $close, $at, $spread, $key) = array_pop($parents);
        } else {
            $at = $s->i;
            if ($s->code[$at][1] === ',') {
                // A list can leave out a target.
                if ($empty) $n++;
                $empty = true;
                $s->i++;
                continue;
            }
            if ($s->code[$at][1] === '%') {
                // csm_shield_compact left out this many plain items. The next position stays exact.
                $left = (int) $s->code[$at + 1][1];
                if ($known) {
                    if ($s->spreads) $node['f'] = $order;
                    $known = false;
                    $order = array();
                    $high = (int) $n;
                }
                $n = (int) $n + $left;
                if ($high !== null) $high += $left;
                $empty = false;
                $s->i += 2;
                continue;
            }
            $spread = $s->code[$at][1] === '...';
            if ($spread) {
                $s->i++;
                $s->spreads++;
            }
            $key = null;
            for (;;) {
                // Each recursive expression takes a large native stack frame in PHP 5.2.
                $inner = csm_shield_nested_list($s, $close);
                if ($inner !== null) {
                    $parents[] = array($node, $order, $n, $high, $known, $close, $at, $spread, $key);
                    $close = $inner;
                    $node = $initial;
                    $order = array();
                    $n = $high = null;
                    $known = $empty = true;
                    continue 2;
                }
                $item = csm_shield_expression($s, 0);
                if ($spread || $key !== null || $s->code[$s->i][1] !== '=>') break;
                $node['y'] += array_diff_key($item['v'], $fixed);
                $key = isset($item['k']) ? $item['k'] : '*';
                if (csm_shield_index($key)) {
                    $previous = $n;
                    $n = csm_shield_next_index($n, $key);
                    if ($high !== null) {
                        // An explicit number can advance the shorter arm alone.
                        $high = csm_shield_next_index($high, $key);
                        if ($n === $high) unset($node['g']);
                        elseif (isset($node['g'])) $node['g'] = max(1, $node['g'] - ($n - (int) $previous));
                    }
                }
                $s->i++;
            }
        }
        $empty = false;
        if ($spread) {
            $s->spreads--;
            $node['y'] += csm_shield_keys($item);
            $items = csm_shield_ordered($item);
            if ($items !== null) {
                $min = $n;
                foreach ($items['o'] as $key => $present) {
                    $numeric = csm_shield_index($key);
                    if ($numeric && $present) $min++;
                    if ($numeric && !$known) {
                        if (isset($items['i'][$key])) {
                            $dest = '+' . $at . $key;
                            $node['x'][$dest] = csm_shield_range($node, $at, $n, $high);
                            $node['i'][$dest] = $items['i'][$key];
                        }
                        $n++;
                        if ($high !== null) $high++;
                        continue;
                    }
                    $dest = $numeric ? '[' . (int) $n++ : $key;
                    if ($known) $order[$dest] = $present || !empty($order[$dest]);
                    elseif ($present) $order[$dest] = $at;
                    if (!$present && isset($node['i'][$dest])) {
                        if (isset($items['i'][$key])) csm_shield_add($node['i'][$dest], $items['i'][$key]);
                        continue;
                    }
                    if (isset($items['i'][$key])) $node['i'][$dest] = $items['i'][$key];
                    else unset($node['i'][$dest]);
                }
                // An optional tail can shift the next item, but only by its length.
                if ($min !== $n && isset($items['g']) && ($known || $high !== null)) {
                    $node['g'] = isset($node['g']) ? min($node['g'], $items['g']) : $items['g'];
                }
                if ($known && $min !== $n && $s->code[$s->i][1] === ',' && $s->code[$s->i + 1][1] !== $close) {
                    if ($s->spreads) $node['f'] = $order;
                    $known = false;
                    $order = array();
                    $high = $n;
                }
                $n = $min;
                continue;
            }
            $item = csm_shield_pick($item, '*');
            $key = '*';
        } elseif ($key === null) {
            $key = $known ? '[' . (int) $n++ : '+' . $at;
        }
        if ($key === '*') {
            if ($known && $s->spreads) $node['f'] = $order;
            if ($known) $order = array();
            $known = false;
            $high = null;
            unset($node['g']);
            // Unpacking renumbers numeric keys. An explicit unknown key can
            // itself be negative and set the first number on PHP 8.
            if (!$spread && $n === null && version_compare(PHP_VERSION, '8.0', '>=')) $n = -PHP_INT_MAX;
            $key .= $at;
        } elseif ($known) $order[$key] = true;
        elseif ($key[0] === '[') $order[$key] = $at;
        // Only unpacking needs the length of a row containing nothing to follow.
        if (isset($item['t']) || isset($item['c']) || ($indexed && isset($item['k'])) ||
            ($s->spreads && (isset($item['o']) || isset($item['r']))) ||
            !empty($item['i']) || !empty($item['y']) || array_diff_key($item['v'], $fixed)) {
            $node['i'][$key] = $item;
            if ($key[0] === '+') $node['x'][$key] = csm_shield_range($node, $at, $n, $high);
            if ($key[0] === '*') $node['x'][$key] = array($at, $spread ? (int) $n : null, null);
        } else unset($node['i'][$key]);
        if ($key[0] === '+') {
            $n++;
            if ($high !== null) $high++;
        }
        if ($s->i === $at) $s->i++;
    }
}

/** Step over a closing token. Unfinished code has none. */
function csm_shield_end($s) {
    if ($s->i < $s->last) $s->i++;
}

/** Read a string with variables in it. One that holds a single value and no other text returns that value. */
function csm_shield_string($s) {
    $close = $s->code[$s->i][0] === T_START_HEREDOC ? '' : substr($s->code[$s->i][1], -1);
    $start = $s->i;
    $indent = '';
    $node = null;
    $text = false;
    for ($s->i++; $s->i < $s->last; ) {
        list($id, $token) = $s->code[$s->i];
        if ($close === '' ? $id === T_END_HEREDOC : $token === $close) break;
        $at = $s->i++;
        if ($id === T_ENCAPSED_AND_WHITESPACE) {
            // Only the closing marker's indent and the final line break disappear.
            $raw = $s->code[$at][2];
            if ($close === '' && $at === $start + 1 && trim($raw, " \t") === '') $indent = $raw;
            elseif ($close !== '' || $s->code[$s->i][0] !== T_END_HEREDOC ||
                !in_array($raw, array("\n", "\r", "\r\n"), true)) $text = true;
            continue;
        }
        if ($id === T_VARIABLE || $s->code[$s->i][0] === T_STRING_VARNAME) {
            if ($id !== T_VARIABLE) $token = '$' . $s->code[$s->i++][1];
            $part = csm_shield_variable($s, $token);
            // In "$a[name]" the bare word is a string, not a constant.
            if ($id === T_VARIABLE && $s->code[$s->i][1] === '[' && $s->code[$s->i + 1][0] === T_STRING &&
                $s->code[$s->i + 2][1] === ']') {
                $part = csm_shield_pick($part, '[' . $s->code[$s->i + 1][1]);
                $s->i += 3;
            } else {
                $part = csm_shield_postfix($s, $part, false);
            }
        } else {
            $part = csm_shield_expression($s, 0);
        }
        if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) csm_shield_close($s, '}');
        if ($node === null) $node = $part;
        else csm_shield_join($node, $part);
    }
    if ($close === '' && $s->code[$s->i][0] === T_END_HEREDOC) {
        $marker = $s->code[$s->i][1];
        $width = strspn($marker, " \t");
        if ($node === null && ($s->i === $start + 1 || ($s->i === $start + 2 && isset($raw)))) {
            $literal = isset($raw) ? (string) substr($raw, 0, substr($raw, -2) === "\r\n" ? -2 : -1) : '';
            // Indentation is stripped from physical lines before escape sequences expand.
            if ($width) $literal = preg_replace('/(^|[\r\n])[ \t]{1,' . $width . '}/', '$1', $literal);
            if (strpos($s->code[$start][1], "'") === false) $literal = csm_shield_unescape($literal, '');
            $s->i++;
            return array('v' => array($literal === '' ? '#E' : '#L' => 1), 'k' => csm_shield_string_key($literal));
        }
        if ($indent !== substr($marker, 0, $width)) $text = true;
    }
    csm_shield_end($s);
    if ($close === "\x60") return array('v' => array('#U' => 1));
    if ($text) return array('v' => array('#L' => 1));
    return array('v' => $node === null ? array('#E' => 1) : $node['v'] + array('#I' => 1));
}

/** Read a function or anonymous class. True if it only returns its first argument. */
function csm_shield_function($s) {
    $same = csm_shield_header($s);
    if ($same === null) return false;
    csm_shield_statements($s, true);
    csm_shield_end($s);
    return $same;
}

/**
 * Read up to the first statement of a body and tell if that returns the first
 * argument. Returns null for a declaration without a body.
 */
function csm_shield_header($s) {
    $method = !empty($s->code[$s->i][2]);
    $ns = isset($s->code[$s->i][3]) ? $s->code[$s->i][3] : 0;
    $param = null;
    $name = '';
    while ($s->i < $s->last && $s->code[$s->i][1] !== '{' && $s->code[$s->i][1] !== ';') {
        if ($s->code[$s->i][1] !== '(') {
            $s->i++;
            continue;
        }
        if ($param === null) {
            $param = csm_shield_parameter($s);
            if ($s->code[$s->i - 1][0] === T_STRING) $name = $s->code[$s->i - 1][1];
        }
        csm_shield_arguments($s);
    }
    if ($s->code[$s->i][1] !== '{') return null;
    $s->i++;
    $same = false;
    if ($s->code[$s->i][0] === T_RETURN) {
        $s->i++;
        $same = csm_shield_returns(csm_shield_expression($s, 0), (string) $param);
    }
    if ($name !== '') {
        // Methods of different classes can share a name. All of them have to return the argument.
        $own = csm_shield_own($s, $method ? '::' . $name : $name, $ns);
        $s->facts['own'][$own] = $same && (!isset($s->facts['own'][$own]) || $s->facts['own'][$own]);
    }
    return $same;
}

/** Return the name of the first parameter, or nothing if it collects the arguments in an array. */
function csm_shield_parameter($s) {
    for ($i = $s->i + 1; $i < $s->last; $i++) {
        list($id, $text) = $s->code[$i];
        if ($id === T_VARIABLE) return $s->code[$i - 1][1] === '...' ? '' : $text;
        if ($text === '(' || $text === ')' || $text === ',') break;
    }
    return '';
}

/** True if a returned value is the parameter and nothing else. A choice or lookup can pick a fixed name. */
function csm_shield_returns($node, $param) {
    $values = $node['v'];
    unset($values['#I']);
    if ($param === '' || count($values) !== 1) return false;
    reset($values);
    return ltrim(key($values), '0123456789') === $param;
}

function csm_shield_match($s) {
    $node = array('v' => array());
    $s->i++;
    if ($s->code[$s->i][1] === '(') csm_shield_arguments($s);
    if ($s->code[$s->i][1] !== '{') return array('v' => array('#U' => 1));
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== '}';) {
        $at = $s->i;
        if ($s->code[$at][1] === '=>') {
            $s->i++;
            csm_shield_either($node, csm_shield_expression($s, 0));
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
    while ($s->code[$s->i][1] === '#[') csm_shield_items($s, ']');
    if (defined('T_READONLY') && $s->code[$s->i][0] === constant('T_READONLY')) $s->i++;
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
        while (in_array($s->code[$s->i][0], array(T_STRING, T_STATIC), true) ||
            (defined('T_NAMESPACE') && $s->code[$s->i][0] === T_NAMESPACE) ||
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
        return '+';
    }
    if ($s->code[$s->i + 1][1] === $close) {
        $key = csm_shield_literal($s->code[$s->i]);
        if ($key !== '*') {
            $s->i += 2;
            return $key;
        }
    }
    $node = csm_shield_expression($s, 0);
    if ($s->code[$s->i][1] !== $close && $close === '}') return null;
    // A literal is the key only when nothing unread follows it.
    $whole = $s->code[$s->i][1] === $close;
    csm_shield_close($s, $close);
    return $whole && isset($node['k']) ? $node['k'] : '*';
}

/** A heredoc has double-quote escapes except that a quote needs no escaping. */
function csm_shield_unescape($value, $quote) {
    if (strpos($value, '\\') === false) return $value;
    if ($quote === "'") return strtr($value, array("\\\\" => "\\", "\\'" => "'"));
    return preg_replace_callback('/\\\\(?:([0-7]{1,3})|[xX]([0-9a-fA-F]{1,2})|u\{([0-9a-fA-F]+)\}|([\\\\$ntrvfe' . $quote . ']))/',
        'csm_shield_escape', $value);
}

/** Return the bytes PHP stores for one escape, without requiring a Unicode extension. */
function csm_shield_escape($match) {
    static $letters = array('\\' => '\\', '"' => '"', '$' => '$', 'n' => "\n", 't' => "\t", 'r' => "\r");
    if ($match[1] !== '') return chr(octdec($match[1]) & 255);
    if (isset($match[2]) && $match[2] !== '') return chr(hexdec($match[2]));
    if (isset($match[3]) && $match[3] !== '') {
        if (version_compare(PHP_VERSION, '7.0', '<')) return $match[0];
        $n = hexdec($match[3]);
        if ($n > 0x10ffff) return $match[0];
        if ($n < 0x80) return chr($n);
        $tail = chr(0x80 | ($n & 63));
        if ($n < 0x800) return chr(0xc0 | ($n >> 6)) . $tail;
        $tail = chr(0x80 | (($n >> 6) & 63)) . $tail;
        if ($n < 0x10000) return chr(0xe0 | ($n >> 12)) . $tail;
        return chr(0xf0 | ($n >> 18)) . chr(0x80 | (($n >> 12) & 63)) . $tail;
    }
    if (isset($letters[$match[4]])) return $letters[$match[4]];
    // Ask this PHP: \v, \f and \e came with later 5.x releases.
    if ($match[4] === 'v') return "\v";
    if ($match[4] === 'f') return "\f";
    return $match[4] === 'e' ? "\e" : $match[0];
}

/** Return the key a literal stands for, or * when only running the code tells. */
function csm_shield_literal($token) {
    if ($token[0] === T_NUM_STRING) return '[' . $token[1];
    if ($token[0] === T_DNUMBER) {
        $number = str_replace('_', '', $token[1]);
        if (!is_numeric($number)) return '*';
        $number = (float) $number;
        // PHP 8.5 warns on out-of-range casts. Keep the low bits used for the key.
        $limit = PHP_INT_MAX + 1.0;
        if ($number >= $limit && version_compare(PHP_VERSION, '8.5', '>=')) {
            $number = is_finite($number) ? fmod($number, 2 * $limit) : 0;
            if ($number >= $limit) $number -= 2 * $limit;
        }
        return '[' . (int) $number;
    }
    if ($token[0] === T_LNUMBER) {
        $number = str_replace('_', '', $token[1]);
        if (strncasecmp($number, '0b', 2) === 0) return '[' . bindec(substr($number, 2));
        if (strncasecmp($number, '0o', 2) === 0) return '[' . octdec(substr($number, 2));
        return '[' . intval($number, 0);
    }
    if ($token[0] === T_STRING) {
        $name = strtolower($token[1]);
        if ($name === 'false') return '[0';
        if ($name === 'true') return '[1';
        if ($name === 'null') return '[';
    }
    return $token[0] === T_CONSTANT_ENCAPSED_STRING ? csm_shield_string_key($token[2]) : '*';
}

/** Keep the separator between path components out of literal keys. */
function csm_shield_string_key($value) {
    return '[' . str_replace(array('%', "\0"), array('%25', '%00'), $value);
}

function csm_shield_close($s, $close) {
    while ($s->i < $s->last && $s->code[$s->i][1] !== $close) {
        $at = $s->i;
        csm_shield_expression($s, 0);
        if ($s->i === $at) $s->i++;
    }
    csm_shield_end($s);
}

/** A later explicit write replaces an earlier unknown key in this literal only. */
function csm_shield_possible($limit, $key) {
    list($at, $min, $max, $writes) = $limit;
    if (isset($writes[$key]) && $writes[$key] > $at) return false;
    if ($min === null || !csm_shield_index($key)) return true;
    $number = (int) substr($key, 1);
    if (isset($limit['gap']) && $number !== $min && $number - $min < $limit['gap']) return false;
    return $number >= $min && ($max === null || $number <= $max);
}

/** Return what the element or property $key of a node holds. */
function csm_shield_pick($node, $key) {
    // String offsets count bytes, before the path separator and percent are escaped.
    if (isset($node['k']) && (isset($node['v']['#L']) || isset($node['v']['#S']) || isset($node['v']['#E'])) &&
        $key[0] === '[' && preg_match('/^\s*[+-]?[0-9]+\s*$/D', substr($key, 1))) {
        $bytes = strtr(substr($node['k'], 1), array('%25' => '%', '%00' => "\0"));
        $offset = (int) substr($key, 1);
        if ($offset < 0 && version_compare(PHP_VERSION, '7.1', '>=')) $offset += strlen($bytes);
        if ($offset >= 0 && $offset < strlen($bytes)) {
            return array('v' => array('#L' => 1), 'k' => csm_shield_string_key($bytes[$offset]));
        }
        return array('v' => array('#E' => 1), 'k' => '[');
    }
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
            if (isset($node['x'])) {
                foreach ($node['x'] as $name => $limit) {
                    if ($name[0] === '+' && !csm_shield_index($key)) continue;
                    if (csm_shield_possible($limit, $key)) csm_shield_add($found, $node['i'][$name]);
                }
            }
            if (isset($node['i'][$key])) {
                $item = $node['i'][$key];
                if (!$found['v'] && isset($item['k'])) $found['k'] = $item['k'];
                csm_shield_add($found, $item);
            }
        }
    }
    if (!$found['v']) $found['v']['#U'] = 1;
    return $found;
}

/** A shorter choice can omit trailing arguments. Named arguments can occur in either order. */
function csm_shield_order($a, $b) {
    $left = array_values(array_filter(array_keys($a), 'csm_shield_index'));
    $right = array_values(array_filter(array_keys($b), 'csm_shield_index'));
    $n = min(count($left), count($right));
    if (array_slice($left, 0, $n) !== array_slice($right, 0, $n)) return null;
    $order = $a + $b;
    foreach ($order as $key => $_) $order[$key] = !empty($a[$key]) && !empty($b[$key]);
    return $order;
}

/** Unpacking ignores numeric keys but keeps their insertion order. */
function csm_shield_positions($node) {
    if (isset($node['r'])) return $node['r'];
    $result = array('v' => array('#U' => 1), 'o' => array(), 'i' => array());
    if (isset($node['g'])) $result['g'] = $node['g'];
    $n = 0;
    foreach ($node['o'] as $key => $present) {
        $dest = csm_shield_index($key) ? '[' . $n++ : $key;
        $result['o'][$dest] = $present;
        if (isset($node['i'][$key])) $result['i'][$dest] = $node['i'][$key];
    }
    return $result;
}

/** Preserve raw keys for lookups even when only the unpacked positions agree. */
function csm_shield_merge_order(&$a, $b, $union) {
    if (!$a['v']) {
        if (isset($b['o'])) $a['o'] = $b['o'];
        if (isset($b['r'])) $a['r'] = $b['r'];
        if (isset($b['f'])) $a['f'] = $b['f'];
        if (isset($b['g'])) $a['g'] = $b['g'];
        return;
    }
    unset($a['f']);
    if (isset($a['o'], $b['o'])) {
        if ($a['o'] === $b['o']) {
            if (isset($a['g'], $b['g'])) $a['g'] = min($a['g'], $b['g']);
            return;
        }
        if ($union) {
            $a['o'] += $b['o'];
            return;
        }
        $order = csm_shield_order($a['o'], $b['o']);
        if ($order !== null) {
            $left = $right = 0;
            foreach ($order as $key => $_) {
                if (!csm_shield_index($key)) continue;
                if (!empty($a['o'][$key])) $left++;
                if (!empty($b['o'][$key])) $right++;
            }
            // The next length is the longer arm or a longer choice in the shorter arm.
            $gap = $left === $right ? PHP_INT_MAX : abs($left - $right);
            if ($left <= $right && isset($a['g'])) $gap = min($gap, $a['g']);
            if ($right <= $left && isset($b['g'])) $gap = min($gap, $b['g']);
            if ($gap !== PHP_INT_MAX) $a['g'] = $gap;
            $a['o'] = $order;
            return;
        }
    }
    if (!$union && csm_shield_ordered($a) !== null && csm_shield_ordered($b) !== null) {
        $a['r'] = csm_shield_positions($a);
        csm_shield_add($a['r'], csm_shield_positions($b));
    } else unset($a['r']);
    unset($a['o'], $a['g']);
}

/** Add the values and items $b can hold to $a. */
function csm_shield_add(&$a, $b, $union = false) {
    unset($a['j']);
    if (isset($a['k']) && (!isset($b['k']) || $a['k'] !== $b['k'])) unset($a['k']);
    if (!$a['v'] || isset($a['o']) || isset($a['r']) || isset($a['f'])) csm_shield_merge_order($a, $b, $union);
    // A numeric alternative cannot rule out text from another arm.
    if ((isset($a['v']['#N']) && csm_shield_assert_text($b['v'])) ||
        (isset($b['v']['#N']) && csm_shield_assert_text($a['v']))) unset($a['v']['#N'], $b['v']['#N']);
    $a['v'] += $b['v'];
    if (isset($b['c'])) {
        if (isset($a['c'])) $a['c'] += $b['c'];
        else $a['c'] = $b['c'];
    }
    if (!empty($b['y'])) {
        if (!isset($a['y'])) $a['y'] = array();
        $a['y'] += $b['y'];
    }
    if (isset($b['x'])) {
        if (isset($a['x'])) $a['x'] += $b['x'];
        else $a['x'] = $b['x'];
    }
    if (empty($b['i'])) return;
    if (empty($a['i'])) {
        $a['i'] = $b['i'];
        return;
    }
    foreach ($b['i'] as $key => $item) {
        if (isset($a['i'][$key])) csm_shield_add($a['i'][$key], $item);
        else $a['i'][$key] = $item;
    }
}

/** Limit choices of joined names to substrings of the known text functions. */
function csm_shield_pipe_text($text) {
    static $pass = null;
    if ($pass === null) $pass = csm_shield_pass();
    $text = strtolower($text);
    if ($text === '') return array('[' => 1);
    if (isset($pass[ltrim($text, '\\')])) return array('text' => 1, '[' . $text => 1);
    foreach ($pass as $name => $_) {
        if (strpos('\\' . $name, $text) !== false) return array('[' . $text => 1);
    }
    return array();
}

/** A choice retains the values but no longer denotes a single target or literal. */
function csm_shield_either(&$a, $b, $union = false) {
    unset($a['t'], $a['k']);
    csm_shield_add($a, $b, $union);
}

/** Mark a value made from bits. It is new text, or most often just a number. */
function csm_shield_bits(&$node, $operator, $right = null) {
    $text = isset($node['v']['#R']);
    if ($right !== null) {
        $strings = array('#L' => 1, '#E' => 1, '#I' => 1, '#S' => 1, '#R' => 1);
        $text = $operator !== '+' && (($text && array_intersect_key($strings, $right['v'])) ||
            (isset($right['v']['#R']) && array_intersect_key($strings, $node['v'])));
        csm_shield_either($node, $right, $operator === '+');
    }
    unset($node['k'], $node['c'], $node['v']['#L'], $node['v']['#E']);
    if (!$text) $node['v']['#N'] = 1;
}

/** Mark variables joined to other text, which most often do not hold a whole name. */
function csm_shield_parts($values) {
    $parts = array();
    foreach ($values as $value => $_) $parts[strpos('#!?', $value[0]) === false ? '?' . $value : $value] = 1;
    return $parts;
}

/** Extend the value set in place so a long chain does not copy every prefix. */
function csm_shield_join(&$a, $b) {
    $fixed = array('#L' => 1, '#S' => 1);
    $before = count($a['v']) <= count($fixed) && !array_diff_key($a['v'], $fixed);
    // A group starting with fixed text ends the name on its left just as
    // the same concatenation without the parentheses would.
    $after = true;
    foreach ($b['v'] as $value => $_) {
        if (!isset($fixed[$value]) && $value !== '#P' && $value[0] !== '!') {
            $after = false;
            break;
        }
    }
    $empty = isset($a['v']['#E'], $b['v']['#E']);
    // A choice can contribute part of a name. Only a complete join decides its role.
    $parts = array();
    if (isset($a['c'], $b['c'])) {
        foreach ($a['c'] as $left => $_) {
            if (!is_string($left) || $left[0] !== '[') continue;
            foreach ($b['c'] as $right => $_) {
                if (!is_string($right) || $right[0] !== '[') continue;
                $parts += csm_shield_pipe_text(substr($left, 1) . substr($right, 1));
            }
        }
    }
    // Two literal strings can spell a single known function in a pipe.
    if (isset($a['k'], $b['k']) && $a['k'] !== '*' && $b['k'] !== '*' &&
        ($before || isset($a['v']['#E'])) && ($after || isset($b['v']['#E']))) {
        $key = $a['k'];
        unset($a['k']);
        $key .= substr($b['k'], 1);
    }
    // Next to text that can be empty, a variable can still be the whole name.
    $joined = isset($a['j']);
    if (!$after && !$joined && !isset($b['v']['#E'])) {
        $a['v'] = csm_shield_parts($a['v']);
        $joined = true;
    }
    if (isset($a['v']['#E'])) $joined = false;
    else $b['v'] = csm_shield_parts($b['v']);
    $a = array('v' => $after ? array() : $a['v']);
    if ($joined) $a['j'] = true;
    if (isset($key)) $a['k'] = $key;
    if ($parts) $a['c'] = $parts;
    if (!$before) {
        $a['v'] += $b['v'];
    } elseif (isset($b['v']['#A']) || isset($b['v']['#R']) || isset($b['v']['#P'])) {
        // Fixed text builds a different name, but a request value can still complete it.
        $a['v']['#P'] = 1;
    } elseif (!isset($b['v']['#N'])) {
        // A stored field can also supply the rest of a directly called name.
        foreach ($b['v'] as $value => $_) {
            if ($value[0] !== '#') $a['v']['!' . ltrim($value, '!?')] = 1;
        }
    }
    if ($before || $after || isset($b['v']['#L'])) $a['v']['#L'] = 1;
    if (!$empty) unset($a['v']['#E']);
    // Joined flags are text, so assert can run them.
    unset($a['v']['#N']);
}

/** Give the variable, or the targets of the list, in $to what $from holds. */
function csm_shield_assign($s, $to, $from) {
    // A nested literal can have a value at every depth. Keep one edge per
    // key rather than copying all its parents into every pending write.
    $pending = array(array(0, $to, $from));
    while ($pending) {
        list($parent, $to, $from) = array_pop($pending);
        if (!isset($to['t'])) {
            if (!empty($to['i'])) {
                foreach ($to['i'] as $key => $item) {
                    $pending[] = array(0, $item, csm_shield_pick($from, $key[0] === '*' ? '*' : $key));
                }
            }
            continue;
        }
        $named = isset($from['v']['#A']) || isset($from['v']['#R']) || isset($from['v']['#P']);
        $sunk = isset($from['v']['#S']);
        $decoded = isset($from['v']['#D']);
        $copies = array();
        foreach ($from['v'] as $value => $_) {
            if (strpos('#!?', $value[0]) === false && $value !== $to['t']) $copies[] = $value;
        }
        $roles = isset($from['c']) ? $from['c'] : (isset($from['k']) ? csm_shield_roles($from['k']) : array());
        if (!$named && !$sunk && !$decoded && !$copies && !$roles && empty($from['i'])) continue;
        foreach (csm_shield_path($to['t']) as $key) {
            if (!isset($s->facts['paths'][$parent][$key])) {
                // PHP 5 copies the entire array on count() through a local reference.
                $s->facts['paths'][$parent][$key] = count($s->facts['paths']);
                $s->facts['paths'][] = array();
            }
            $parent = $s->facts['paths'][$parent][$key];
        }
        if ($named) $s->facts['named'][$parent] = true;
        if ($sunk) $s->facts['sunk'][$parent] = true;
        if ($decoded) $s->facts['decoded'][$parent] = true;
        foreach ($copies as $value) $s->facts['copies'][$parent][$value] = true;
        foreach ($roles as $role => $_) $s->facts['roles'][$parent][$role] = true;
        if (empty($from['i'])) continue;
        foreach ($from['i'] as $key => $item) {
            // Token positions repeat in each piece. Give each constrained
            // write a unique key before storing it for the rest of the file.
            if (isset($from['x'][$key])) {
                $limit = $from['x'][$key];
                $key = $key[0];
                if ($limit[1] !== null || $limit[3]) {
                    $key .= count($s->facts['limits']);
                    $s->facts['limits'][$key] = $limit;
                }
            }
            $pending[] = array($parent, array('t' => $key), $item);
        }
    }
}

/** Note that the value of $node is called as a function. */
function csm_shield_call($s, $node) {
    foreach ($node['v'] as $value => $_) {
        if ($value === '#R' || $value === '#P') $s->facts['call'] = true;
        elseif ($value === '#S') $s->facts['exec'] = true;
        elseif ($value === '#D') $s->facts['decode'] = true;
        elseif ($value[0] === '!') {
            // A prefixed field can complete a name but cannot be the whole name.
            $s->facts['called'] += array(substr($value, 1) => false);
        } elseif ($value[0] !== '#') $s->facts['called'][ltrim($value, '?')] = true;
    }
}

/** An object cast from an array has the same names. */
function csm_shield_path($name) {
    return explode("\0", str_replace("\0->", "\0[", $name));
}

/** Index the reads at one depth once, even when many writes can match them. */
function csm_shield_column(&$column, $reads, $i, $limit) {
    if ($column === null) {
        $keys = $names = $numbers = array();
        foreach ($reads as $read) $keys[$read[$i]] = true;
        foreach ($keys as $key => $_) {
            if (csm_shield_index($key)) $numbers[] = (int) substr($key, 1);
            else $names[$key] = true;
        }
        sort($numbers);
        $column = array('all' => $keys, 'names' => $names, 'numbers' => $numbers);
    }
    list($at, $min, $max, $writes, $list) = $limit;
    // A dynamic key can take any name until a later write replaces it.
    $set = $min === null ? 'all' : 'names';
    if (count($column[$set]) > count($writes)) return true;
    if (!isset($column[$list][$set])) {
        $first = PHP_INT_MAX;
        foreach ($column[$set] as $key => $_) {
            if (!isset($writes[$key])) {
                $first = -1;
                break;
            }
            $first = min($first, $writes[$key]);
        }
        $column[$list][$set] = $first;
    }
    if ($column[$list][$set] < $at) return true;
    if ($min === null) return false;
    if (isset($limit['gap'])) {
        $first = '[' . $min;
        if (isset($column['all'][$first]) && !isset($writes[$first])) return true;
        $min += $limit['gap'];
    }

    // Find the last read at or below the largest possible number.
    $numbers = $column['numbers'];
    $end = count($numbers);
    if ($max !== null) {
        for ($low = 0; $low < $end;) {
            $mid = ($low + $end) >> 1;
            if ($numbers[$mid] > $max) $end = $mid;
            else $low = $mid + 1;
        }
    }
    // An earlier numeric write is always below the minimum. Cache the
    // preceding unmasked read for each run of later writes in this list.
    $pos = $end - 1;
    while ($pos >= 0 && isset($writes['[' . $numbers[$pos]])) {
        $pos = isset($column[$list]['prev'][$pos]) ? $column[$list]['prev'][$pos] : $pos - 1;
    }
    while (--$end > $pos && !isset($column[$list]['prev'][$end])) $column[$list]['prev'][$end] = $pos;
    return $pos >= 0 && $numbers[$pos] >= $min;
}

/** Check overwrites only on matching paths. Filtering earlier copies all reads for each write. */
function csm_shield_visible($head, $links, $reads, &$columns) {
    if (count($reads) > 1) {
        for ($p = $head; $p; $p = $links[$p][2]) {
            list($depth, $limit) = $links[$p];
            if (!csm_shield_column($columns[$depth], $reads, $depth, $limit)) return false;
        }
        if (!$links[$head][2]) return true;
    }
    // With nested overwrites the same read has to survive at every level.
    foreach ($reads as $read) {
        for ($p = $head; $p; $p = $links[$p][2]) {
            list($depth, $limit) = $links[$p];
            // Continuing the outer foreach from this for corrupts the iterator on PHP 5.2.
            if (!csm_shield_possible($limit, $read[$depth])) break;
        }
        if (!$p) return true;
    }
    return false;
}

function csm_shield_meets($facts) {
    if (!$facts['called']) return false;
    if ($facts['sent']) $facts = csm_shield_settle($facts);
    if (csm_shield_matches($facts, $facts['named'], $facts['called'])) return true;
    $called = array_filter($facts['called']);
    $marks = $facts['named'];
    if ($facts['request'] && $facts['sunk']) {
        if (csm_shield_matches($facts, $facts['sunk'], $called)) return true;
        $marks += $facts['sunk'];
    }
    if ($facts['eval'] && $facts['decoded']) {
        if (csm_shield_matches($facts, $facts['decoded'], $called)) return true;
        $marks += $facts['decoded'];
    }
    return $facts['copies'] && csm_shield_reach($facts, $marks, $called);
}

/** Keep the values passed to a callable that returns them, and call those passed to one that calls them. */
function csm_shield_settle($facts) {
    $own = array_filter($facts['own']);
    foreach ($facts['fallback'] as $name => $choices) {
        list($local, $global) = $choices;
        if (isset($own[$local]) || (!isset($facts['own'][$local]) && isset($own[$global]))) $own[$name] = true;
    }
    $same = $callers = $paths = array();
    foreach ($facts['roles'] as $node => $roles) {
        if (isset($roles[0])) $callers[$node] = true;
        if (isset($roles['text']) || array_intersect_key($roles, $own)) $same[$node] = true;
    }
    foreach ($facts['sent'] as $targets) {
        foreach ($targets as $target => $_) {
            if ($target[0] !== '(') $paths[$target] = true;
        }
    }
    $places = $facts['paths'][0];
    $facts['paths'][0] = array_diff_key($places, $facts['sent']);
    $same = csm_shield_reach($facts, $same, $paths) + $own;
    $callers = csm_shield_reach($facts, $callers, $paths);
    foreach ($facts['sent'] as $key => $targets) {
        if (array_intersect_key($targets, $callers)) $facts['called'][$key] = true;
        elseif (!array_intersect_key($targets, $same)) continue;
        if (isset($places[$key])) $facts['paths'][0][$key] = $places[$key];
    }
    return $facts;
}

/**
 * Return the paths in $starts that can hold one of $marks, or lie inside one,
 * directly or through copies from variable to variable.
 */
function csm_shield_reach($facts, $marks, $starts) {
    $found = array();
    if (!$marks || !$starts) return $found;
    // Each source is read once, however many copies wait for it. This also ends
    // for a variable copied from its own element.
    $ids = $keys = $work = $seen = $hits = $waits = $ends = $loose = $sources = array();
    $left = 20000;
    if (count($starts) > $left) return csm_shield_reach_fixed($facts, $marks, $starts);
    foreach ($starts as $path => $_) {
        $ids[$path] = count($keys);
        $work[] = '0:' . count($keys) . ':0';
        $keys[] = csm_shield_path($path);
    }
    while ($work) {
        // Charge each expansion before building it. One step can otherwise
        // queue every combination of two large groups of copies.
        if (--$left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
        $item = array_pop($work);
        if (isset($seen[$item])) continue;
        $seen[$item] = true;
        // The place reached in the write tree, the path being read and the keys read so far.
        list($node, $id, $at) = explode(':', $item);
        if (isset($hits[$id])) continue;
        $hit = isset($marks[$node]);
        if (!$hit && isset($facts['copies'][$node])) {
            // A variable with no writes cannot supply a value. Filter once,
            // even if many different reads reach the same variable.
            if (!isset($sources[$node])) {
                $sources[$node] = array();
                foreach ($facts['copies'][$node] as $path => $_) {
                    $root = substr($path, 0, strcspn($path, "\0"));
                    if (isset($facts['paths'][0][$root])) $sources[$node][] = $path;
                }
            }
            $left -= count($sources[$node]);
            if ($left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
            foreach ($sources[$node] as $path) {
                if (!isset($ids[$path])) {
                    $ids[$path] = count($keys);
                    $work[] = '0:' . count($keys) . ':0';
                    $keys[] = csm_shield_path($path);
                }
                $from = $ids[$path];
                if (isset($hits[$from])) {
                    $hit = true;
                    break;
                }
                $waits[$from][$id . ':' . $at] = true;
                if (!isset($ends[$from])) continue;
                $left -= count($ends[$from]);
                if ($left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
                foreach ($ends[$from] as $end => $_) $work[] = $end . ':' . $id . ':' . $at;
            }
        }
        if ($hit) {
            for ($reached = array($id); $reached;) {
                $id = (int) array_pop($reached);
                if (isset($hits[$id])) continue;
                $hits[$id] = true;
                if (!isset($waits[$id])) continue;
                $left -= count($waits[$id]);
                if ($left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
                foreach ($waits[$id] as $wait => $_) $reached[] = $wait;
            }
            continue;
        }
        if (!isset($keys[$id][$at])) {
            $ends[$id][$node] = true;
            if (isset($waits[$id])) {
                $left -= count($waits[$id]);
                if ($left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
                foreach ($waits[$id] as $wait => $_) $work[] = $node . ':' . $wait;
            }
            continue;
        }
        $key = $keys[$id][$at];
        $rest = ':' . $id . ':' . ($at + 1);
        $children = $facts['paths'][$node];
        if ($key === '*') {
            $left -= count($children);
            if ($left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
            foreach ($children as $child) $work[] = $child . $rest;
            continue;
        }
        $index = csm_shield_index($key);
        foreach (array($key, '*', $index ? '+' : '*') as $name) {
            if (isset($children[$name])) $work[] = $children[$name] . $rest;
        }
        if (!$facts['limits']) continue;
        if (!isset($loose[$node])) $loose[$node] = array_intersect_key($children, $facts['limits']);
        $left -= count($loose[$node]);
        if ($left < 0) return csm_shield_reach_fixed($facts, $marks, $starts);
        foreach ($loose[$node] as $name => $child) {
            if (($index || $name[0] === '*') && csm_shield_possible($facts['limits'][$name], $key)) $work[] = $child . $rest;
        }
    }
    foreach ($ids as $path => $id) {
        if (isset($hits[$id]) && isset($starts[$path])) $found[$path] = true;
    }
    return $found;
}

/** A whole record copied into an otherwise empty variable keeps its fields.
 * Collapse each chain once, stopping on a cycle or at competing sources.
 */
function csm_shield_records($facts) {
    $records = array();
    foreach ($facts['copies'] as $to => $copies) {
        if ($facts['paths'][$to]) continue;
        foreach ($copies as $path => $_) {
            if (!isset($facts['paths'][0][$path])) continue;
            if (isset($records[$to])) {
                unset($records[$to]);
                break;
            }
            $records[$to] = $facts['paths'][0][$path];
        }
    }
    foreach (array_keys($records) as $node) {
        $chain = array();
        while (isset($records[$node]) && $records[$node] !== $node) {
            $chain[] = $node;
            $next = $records[$node];
            $records[$node] = $node;
            $node = $next;
        }
        foreach ($chain as $member) $records[$member] = $node;
    }
    return $records;
}

/**
 * For a large graph follow fixed paths once. A request array supplies its
 * elements, but one request field does not supply the other fields.
 */
function csm_shield_reach_fixed($facts, $held, $starts) {
    $found = $flows = array();
    $records = csm_shield_records($facts);
    foreach ($facts['copies'] as $to => $copies) {
        foreach ($copies as $path => $_) {
            $node = 0;
            foreach (csm_shield_path($path) as $key) {
                if ($key === '*' || !isset($facts['paths'][$node][$key])) break;
                $node = $facts['paths'][$node][$key];
                $flows[$node][$to] = true;
                if (isset($records[$node])) $node = $records[$node];
            }
        }
    }
    for ($work = array_keys($held); $work;) {
        $node = array_pop($work);
        if (!isset($flows[$node])) continue;
        foreach ($flows[$node] as $to => $_) {
            if (isset($held[$to])) continue;
            $held[$to] = true;
            $work[] = $to;
        }
    }
    foreach ($starts as $path => $_) {
        $node = 0;
        foreach (csm_shield_path($path) as $key) {
            if ($key === '*' || !isset($facts['paths'][$node][$key])) break;
            $node = $facts['paths'][$node][$key];
            if (isset($held[$node])) {
                $found[$path] = true;
                break;
            }
            if (isset($records[$node])) $node = $records[$node];
        }
    }
    return $found;
}

/** True if a called variable or element can be one of $named, or lies inside one. */
function csm_shield_matches($facts, $named, $called) {
    if (!$named || !$called) return false;
    $reads = array();
    foreach ($called as $name => $_) $reads[] = csm_shield_path($name);
    // Each candidate is a node in the write tree with the overwrites on its path.
    $links = array(null);
    $pairs = array(array(array(0 => 0), $reads, 0));
    while ($pairs) {
        list($writes, $reads, $depth) = array_pop($pairs);
        $byKey = $exact = $dynamic = $fixed = $numbered = $columns = array();
        foreach ($writes as $parent => $head) {
            if (isset($named[$parent]) && (!$head || csm_shield_visible($head, $links, $reads, $columns))) return true;
            foreach ($facts['paths'][$parent] as $key => $child) {
                $next = $head;
                if (isset($facts['limits'][$key])) {
                    // Share the parent constraints without nesting PHP arrays.
                    $next = count($links);
                    $links[] = array($depth, $facts['limits'][$key], $head);
                    $key = $key[0];
                }
                $byKey[$key][$child] = $next;
            }
        }
        if (!$byKey) continue;
        // Keep all the candidates for a dynamic key together. Splitting them
        // here compares every row with every column for $a[0][$i] vs $a[$j][1].
        foreach ($reads as $path) {
            if (!isset($path[$depth])) continue;
            $key = $path[$depth];
            if ($key === '*') {
                $dynamic[] = $path;
            } else {
                if (isset($byKey[$key])) $exact[$key][] = $path;
                if (isset($byKey['*'])) $fixed[] = $path;
                if (isset($byKey['+']) && csm_shield_index($key)) $numbered[] = $path;
            }
        }
        $depth++;
        if ($dynamic) {
            $all = array();
            foreach ($byKey as $children) $all += $children;
            $pairs[] = array($all, $dynamic, $depth);
        }
        if ($fixed) $pairs[] = array($byKey['*'], $fixed, $depth);
        if ($numbered) $pairs[] = array($byKey['+'], $numbered, $depth);
        foreach ($exact as $key => $paths) $pairs[] = array($byKey[$key], $paths, $depth);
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
        $facts['call'] || csm_shield_meets($facts);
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
    // Even function_exists can be disabled. PHP before 5.4 lacks
    // http_response_code, and early PHP 5.2 lacks PHP_VERSION_ID.
    $status = false;
    try {
        if (@PHP_VERSION_ID >= 50400) $status = @http_response_code(403);
    } catch (Throwable $e) {
    } catch (Exception $e) {
    }
    if (!$status) {
        try {
            @header('HTTP/1.1 403 Forbidden', true, 403);
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }
    }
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
    foreach (array('lstat', 'file', 'realpath', 'preg_match') as $fn) {
        if (!function_exists($fn)) return false;
    }
    if ($script === '' || $script[0] !== '/' || preg_match('#/(?:\.{1,2}(?:/|$)|/|$)|[\x00\r\n]#', $script) !== 0) return false;
    if (!csm_shield_trusted_list(CSMShieldPaths::EXEMPT)) return false;
    $homes = @file(CSMShieldPaths::EXEMPT);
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
    if (PHP_SAPI === 'phpdbg' || PHP_SAPI === 'cli-server' || !csm_shield_trusted_list(CSMShieldPaths::PRELUDES)) return null;
    if (!function_exists('json_decode')) return null;
    $list = json_decode(@file_get_contents(CSMShieldPaths::PRELUDES), true);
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
    // Only a verified exemption can reverse the decision.
    $exempt = false;
    try {
        $exempt = @csm_shield_exempt($script);
    } catch (Throwable $e) {
    } catch (Exception $e) {
    }
    if ($exempt) {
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

    if (@file_exists(CSMShieldPaths::CONF)) {
        $custom = @include CSMShieldPaths::CONF;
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

function csm_shield_log_field($value) {
    return str_replace(array("\r", "\n"), ' ', $value);
}

/**
 * Send one bounded datagram to the root daemon. The shared CageFS directory is
 * not tenant-writable; only the socket accepts writes, and the archive remains
 * root-only.
 */
function csm_shield_log($event_type, $script, $details) {
    // PHP 8 throws for disabled functions. Older versions can print a
    // warning that sends the headers before the Shield can set a 403.
    try {
        @csm_shield_send_event($event_type, $script, $details);
    } catch (Throwable $e) {
    } catch (Exception $e) {
    }
}

function csm_shield_send_event($event_type, $script, $details) {
    // Disabled formatters return null on older PHP. Do not send a partial event.
    foreach (array('date', 'sprintf', 'str_replace', 'substr') as $fn) {
        if (!function_exists($fn)) return;
    }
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
    $line = sprintf("[%s] %s sha256=%s ip=%s script=%s uri=%s ua=%s details=%s\n",
        date('Y-m-d H:i:s'),
        csm_shield_log_field($event_type),
        $digest,
        csm_shield_log_field($ip),
        csm_shield_log_field($script),
        csm_shield_log_field($uri),
        csm_shield_log_field($ua),
        csm_shield_log_field($details)
    );

    $socket = false;
    if (function_exists('stream_socket_client')) $socket = @stream_socket_client('udg://' . CSMShieldPaths::SOCKET, $errno, $errstr, 0.05);
    if ($socket === false) {
        if (!defined('CSM_SHIELD_LOG_WARNED')) {
            define('CSM_SHIELD_LOG_WARNED', true);
            error_log('CSM PHP Shield: event socket unavailable');
        }
        return;
    }
    // A full daemon receive queue must never stall another tenant's request.
    $sent = @stream_set_blocking($socket, false) ? @fwrite($socket, $line) : false;
    @fclose($socket);
    if ($sent !== strlen($line) && !defined('CSM_SHIELD_LOG_WARNED')) {
        define('CSM_SHIELD_LOG_WARNED', true);
        error_log('CSM PHP Shield: event socket write failed');
    }
}
