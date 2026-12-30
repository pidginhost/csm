package checks

import (
	"errors"
	"regexp"
	"strings"
)

var errHidesCreatedAdmin = errors.New("the plugin creates an administrator and hides it - quarantine it whole instead")

// A file included by a plugin can be required on every request. Only removing
// the entry point itself lets WordPress skip loading the plugin.
func installedPluginEntry(path string) bool {
	_, rel, ok := strings.Cut(path, "/wp-content/plugins/")
	return ok && strings.Count(rel, "/") <= 1 && strings.HasSuffix(rel, ".php")
}

var adminHeader = regexp.MustCompile(`(?im)^(?:[ \t]*<\?php)?[ \t/*#@]*Plugin Name:[ \t]*[^ \t\r\n*/]`)

// WordPress looks in the first 8 KiB for the header. Hook names and PHP
// property names are case sensitive. Check them before allocating PHP views.
func hiddenAdminCandidate(source string) bool {
	return strings.Contains(source, "pre_user_query") && strings.Contains(source, "all_plugins") &&
		strings.Contains(source, "query_where") && strings.Contains(source, "administrator") &&
		(strings.Contains(source, "user_registered") || strings.Contains(source, "adminUserList")) &&
		adminHeader.MatchString(source[:min(len(source), 8192)])
}

func hidesCreatedAdmin(source string) bool {
	if !hiddenAdminCandidate(source) {
		return false
	}
	return hiddenAdminInCode(yaraExecutableCode(source))
}

var (
	adminCreate     = regexp.MustCompile(`(?i)(\$\w+)\s*=\s*\\?(wp_(?:insert|create)_user)\s*\(`)
	adminInput      = regexp.MustCompile(`^(\$\w+)\s*=`)
	adminObjectRole = regexp.MustCompile(`(?i)(\$\w+)\s*=\s*new\s+\\?WP_User\s*\(\s*(\$\w+)\s*\)\s*;\s*(\$\w+)\s*->\s*set_role\s*\(\s*['"]administrator['"]\s*\)`)
	adminRole       = regexp.MustCompile(`(?i)\(\s*new\s+\\?WP_User\s*\(\s*(\$\w+)\s*\)\s*\)\s*->\s*set_role\s*\(\s*['"]administrator['"]\s*\)`)
	adminUpdate     = regexp.MustCompile(`\$wpdb\s*->\s*(?i:update)\s*\(\s*\$wpdb\s*->\s*users\s*,`)
	adminEpoch      = regexp.MustCompile(`^(?:['"]1970-01-01 00:00:0[01]['"]|\\?(?i:(?:gm)?date)\s*\(\s*['"]Y-m-d H:i:s['"]\s*,\s*[01]\s*\))$`)
	adminDate       = regexp.MustCompile(`(?s)^\\?(?i:(?:gm)?date)\s*\(\s*['"]Y-m-d H:i:s['"]\s*,\s*(.+)\)$`)
	adminClearList  = regexp.MustCompile(`(?i:\bwfConfig\s*::\s*set)\s*\(\s*['"]adminUserList['"]\s*,\s*(?:''|""|\[\s*\]|array\s*\(\s*\))\s*\)`)
	adminHook       = regexp.MustCompile(`(?i:\badd_(?:action|filter))\s*\(\s*['"](pre_user_query|all_plugins)['"]\s*,`)
	adminCallback   = regexp.MustCompile(`(?i)^(?:static\s+)?function\s*&?\s*(\w*)\s*\(\s*(?:[\\\w]+\s+)?&?\s*(\$\w+)\b`)
	adminClassDecl  = regexp.MustCompile(`(?i)\bclass\s+(\w+)\b[^;{}]*\{`)
	adminFunction   = regexp.MustCompile(`(?i)\bfunction\s*&?\s*(\w+)\s*\(`)
	adminWhere      = regexp.MustCompile(`(\$\w+)\s*->\s*query_where\s*\.?=\s*`)
	adminPrepare    = regexp.MustCompile(`^\$wpdb\s*->\s*(?i:prepare)\s*\(`)
	adminExclude    = regexp.MustCompile("(?i)^\\s*AND\\s+(?:(?:\\{?\\$wpdb->users\\}?|`?\\w+`?)\\s*\\.\\s*)?`?user_login`?\\s*(?:(?:!=|<>)\\s*%s|NOT\\s+IN\\s*\\(\\s*%s\\s*\\))\\s*$")
	adminUnset      = regexp.MustCompile(`(?i)\bunset\s*\(\s*(\$\w+)\s*\[\s*(\w+|\\?plugin_basename\s*\(\s*__FILE__\s*\))\s*\]\s*\)`)
	adminDefine     = regexp.MustCompile(`(?i)\bdefine\s*\(\s*['"](\w+)['"]\s*,\s*\\?plugin_basename\s*\(\s*__FILE__\s*\)\s*\)`)
	adminReturn     = regexp.MustCompile(`(?i)(?:^|[^$\w])return\b\s*([^;]*);`)
	adminBinding    = regexp.MustCompile(`(?i:\bas)\s+(?:\$\w+\s*=>\s*)?&?\s*$`)

	adminCondition = regexp.MustCompile(`^(?i:if)\s*\($`)
	adminNegative  = regexp.MustCompile(`^(?i:if)\s*\(\s*(\$\w+)\s*<\s*0\s*\)$`)
	adminBefore    = regexp.MustCompile(`(?s)^\\?(?i:strtotime)\s*\((.+)\)\s*-\s*(?:[1-9]\d*|(?:MINUTE|HOUR|DAY|WEEK|MONTH|YEAR)_IN_SECONDS|` +
		`\\?(?i:random_int|mt_rand|rand|wp_rand)\s*\(\s*[1-9]\d*\s*,\s*[1-9]\d*\s*\))$`)
	// A pre-2000 floor filters out placeholder dates from before WordPress.
	// A recent cutoff can select just one batch of imported accounts.
	adminOldest = regexp.MustCompile(`^\$wpdb\s*->\s*(?i:get_var)\s*\(\s*"\s*(?i:SELECT\s+MIN\s*\(\s*` + "`?user_registered`?" +
		`\s*\)\s+FROM)\s+(?:\{\$wpdb->users\}|\$wpdb->users)(?:\s+(?i:WHERE\s+user_registered)\s*>\s*'[01]\d{3}-\d\d-\d\d')?\s*"\s*\)$`)
)

// Match only calls whose opening token survived PHP string masking. Keep
// bounded work per candidate even on malformed or deeply nested input.
const adminCallLimit = 64

// adminTailLimit is how far after an account's creation the rest of the proof
// may lie, and how long a callback may be. A function is far shorter, and
// every creation and every hook reads its own part.
const adminTailLimit = 64 << 10

// phpCallArguments allocates a slice entry per argument. A corrupt file
// can fill the entire scan window with commas.
func adminArgs(code string, start, end int) []string {
	if strings.Count(code[start:end], ",") >= adminCallLimit {
		return nil
	}
	return phpCallArguments(code, start, end)
}

func hiddenAdminInCode(code, structure string) bool {
	updates := adminCallLimit // for the whole file, each reads back to its function
	for _, at := range adminCreate.FindAllStringSubmatchIndex(structure, adminCallLimit) {
		if !yaraFunctionCall(structure, at[4]) {
			continue
		}
		end := matchingParen(structure, at[1]-1)
		if end == len(structure) {
			continue
		}
		args := adminArgs(code, at[1], end)
		if len(args) == 0 {
			continue
		}
		uid := code[at[2]:at[3]]
		tail := structure[end+1 : min(len(structure), end+1+adminTailLimit)]
		tail = adminBeforeAssignment(tail[:phpScopeEnd(tail)], uid)
		after := code[end+1 : end+1+len(tail)]
		login := args[0]
		var role string
		if strings.EqualFold(code[at[4]:at[5]], "wp_insert_user") {
			input := args[0]
			if strings.HasPrefix(input, "$") {
				input = adminPreviousInput(code[:at[0]], structure[:at[0]], input)
			}
			if adminField(input, "ID") != "" {
				continue // wp_insert_user also updates existing accounts.
			}
			login = adminField(input, "user_login")
			role, _, _ = phpStringLiteralExpression(adminField(input, "role"))
		} else if len(args) < 2 || args[1] == "" {
			continue
		}
		if !adminHasLogin(login) || role != "administrator" && !adminSetsRole(after, tail, uid) {
			continue
		}
		if adminConcealsCreation(code, structure, end+1, end+1+len(tail), uid, &updates) {
			return adminHooksHide(code, structure)
		}
	}
	return false
}

func adminHasLogin(expr string) bool {
	value, _, literal := phpStringLiteralExpression(expr)
	return expr != "" && (!literal || strings.TrimSpace(value) != "")
}

// A reassignment breaks the link to the new account or the hook argument.
func adminBeforeAssignment(mask, variable string) string {
	last := 0
	for pos := 0; pos < len(mask); {
		offset := strings.Index(mask[pos:], variable)
		if offset < 0 {
			break
		}
		start := pos + offset
		pos = start + len(variable)
		if pos < len(mask) && isPHPNameByte(mask[pos]) {
			continue
		}
		// A foreach key can start with the same name as the value. Only
		// an exact occurrence ends the search for the preceding "as".
		_, _, _, assigned := phpAssignmentOperator(mask, skipPHPWhitespace(mask, pos))
		if assigned || adminBinding.MatchString(mask[last:start]) {
			return mask[:start]
		}
		last = pos
	}
	return mask
}

// Only follow a value assigned immediately before the call.
func adminPreviousInput(code, mask, name string) string {
	end, _ := phpTokenBefore(mask, len(mask))
	if end < 0 || mask[end] != ';' {
		return ""
	}
	start := strings.LastIndexAny(mask[:end], ";{}") + 1
	start = skipPHPWhitespace(mask, start)
	m := adminInput.FindStringSubmatchIndex(mask[start:end])
	if m == nil || code[start+m[2]:start+m[3]] != name {
		return ""
	}
	return strings.TrimSpace(code[start+m[1] : end])
}

// A field nested under another key, or in the WHERE argument of update,
// says nothing about the values written to the account.
func adminArray(expr string) []string {
	switch {
	case strings.HasPrefix(expr, "[") && strings.HasSuffix(expr, "]"):
		return adminArgs(expr, 1, len(expr)-1)
	case len(expr) > 5 && strings.EqualFold(expr[:5], "array"):
		if rest := strings.TrimSpace(expr[5:]); strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
			return adminArgs(rest, 1, len(rest)-1)
		}
	}
	return nil
}

func adminField(expr, key string) string {
	value, _ := adminFieldAt(expr, key)
	return value
}

// Keep the offset of the winning field. The same expression can occur in
// several fields, with a different value each time.
func adminFieldAt(expr, key string) (value string, offset int) {
	pos := 0
	for _, item := range adminArray(expr) {
		pos += strings.Index(expr[pos:], item) + len(item)
		left, right, ok := strings.Cut(item, "=>")
		if name, _, literal := phpStringLiteralExpression(left); ok && literal && name == key {
			value = strings.TrimSpace(right)
			offset = pos - len(value)
		}
	}
	return value, offset
}

func adminSetsRole(code, mask, uid string) bool {
	for _, at := range adminObjectRole.FindAllStringSubmatchIndex(code, adminCallLimit) {
		if mask[at[0]] == '$' && code[at[4]:at[5]] == uid && code[at[2]:at[3]] == code[at[6]:at[7]] {
			return true
		}
	}
	for _, at := range adminRole.FindAllStringSubmatchIndex(code, adminCallLimit) {
		if mask[at[0]] == '(' && code[at[2]:at[3]] == uid {
			return true
		}
	}
	return false
}

// Importers preserve dates and security plugins refresh the administrator
// list. Neither is evidence of forging a date or clearing the list.
func adminConcealsCreation(file, structure string, start, stop int, uid string, updates *int) bool {
	code, mask := file[start:stop], structure[start:stop]
	for _, at := range adminClearList.FindAllStringIndex(code, adminCallLimit) {
		if mask[at[0]] != ' ' && yaraFunctionCall(mask, at[0]) {
			return true
		}
	}
	for _, at := range adminUpdate.FindAllStringIndex(mask, adminCallLimit) {
		open := at[0] + strings.IndexByte(mask[at[0]:at[1]], '(')
		end := matchingParen(mask, open)
		if end == len(mask) {
			continue
		}
		args := adminArgs(code, at[1], end)
		if len(args) < 2 || adminField(args[1], "ID") != uid {
			continue
		}
		date, offset := adminFieldAt(args[0], "user_registered")
		use := start + at[1] + strings.Index(code[at[1]:end], args[0]) + offset
		if adminBackdates(date, file[:use], structure[:use], updates) {
			return true
		}
	}
	return false
}

// Resolve each input at the point it was read. A later query cannot
// supply the date used to compute an earlier timestamp.
func adminBackdates(date, code, mask string, updates *int) bool {
	if adminEpoch.MatchString(date) {
		return true
	}
	m := adminDate.FindStringSubmatch(date)
	if m == nil || *updates == 0 {
		return false
	}
	*updates--
	stamp, at := adminDateValue(m[1], code, mask)
	before := adminBefore.FindStringSubmatch(stamp)
	if before == nil {
		return false
	}
	oldest, _ := adminDateValue(before[1], code[:at], mask[:at])
	return adminOldest.MatchString(oldest)
}

// Follow a direct assignment through the date guards only. Other uses
// can replace the value without an assignment operator, as in foreach.
func adminDateValue(expr, code, mask string) (string, int) {
	expr = strings.TrimSpace(expr)
	if _, variable := singlePHPVariableExpr(expr); !variable {
		return expr, len(code)
	}
	finished := 0
	for pos := len(mask) - 1; pos >= 0; pos-- {
		switch mask[pos] {
		case '}':
			finished++
		case '{':
			if finished > 0 {
				finished--
			} else if phpClosureRe.MatchString(adminStatementStart(mask, pos)) {
				return "", 0
			}
		case '$':
			if !strings.HasPrefix(mask[pos:], expr) {
				continue
			}
			next := pos + len(expr)
			if next < len(mask) && isPHPNameByte(mask[next]) {
				continue
			}
			at := skipPHPWhitespace(mask, next)
			statement := adminStatementStart(mask, pos)
			prefix := strings.TrimSpace(statement)
			if at < len(mask) && mask[at] == ')' && adminCondition.MatchString(prefix) {
				continue
			}
			_, direct, _, _ := phpAssignmentOperator(mask, at)
			if finished > 0 || !direct {
				return "", 0
			}
			// The fallback for a negative timestamp leaves valid dates alone.
			if guard := adminNegative.FindStringSubmatch(prefix); guard != nil && guard[1] == expr {
				pos -= len(statement)
				continue
			}
			end := strings.IndexByte(mask[at:], ';')
			if prefix != "" || end < 0 {
				return "", 0
			}
			return strings.TrimSpace(code[at+1 : at+end]), pos
		}
	}
	return "", 0
}

// adminStatementStart returns the text between the previous statement or
// block and pos.
func adminStatementStart(mask string, pos int) string {
	return mask[strings.LastIndexAny(mask[:pos], ";{}")+1 : pos]
}

func adminHooksHide(code, mask string) bool {
	var classes adminClasses
	for _, at := range adminClassDecl.FindAllStringSubmatchIndex(mask, adminCallLimit) {
		end, ok := phpDeclarationEnd(mask, at[1]-1)
		if !ok {
			return false
		}
		classes = append(classes, adminClass{at[1], end, mask[at[2]:at[3]]})
	}
	functions := classes.functions(code, mask)
	slugs := make(map[string]bool)
	for _, def := range adminDefine.FindAllStringSubmatchIndex(code, adminCallLimit) {
		if mask[def[0]] != ' ' && yaraFunctionCall(mask, def[0]) {
			slugs[code[def[2]:def[3]]] = true
		}
	}
	var users, plugins bool
	for _, at := range adminHook.FindAllStringSubmatchIndex(code, adminCallLimit) {
		if mask[at[0]] == ' ' || !yaraFunctionCall(mask, at[0]) {
			continue
		}
		open := at[0] + strings.IndexByte(mask[at[0]:at[1]], '(')
		end := matchingParen(mask, open)
		if end == len(mask) {
			continue
		}
		args := adminArgs(code, at[1], end)
		if len(args) == 0 {
			continue
		}
		param, body := adminCallbackBody(functions, classes.owner(at[0]), args[0])
		if body == "" {
			continue
		}
		if code[at[2]:at[3]] == "all_plugins" {
			plugins = plugins || adminHidesPlugin(slugs, param, body)
		} else {
			users = users || adminHidesLogin(param, body)
		}
		if users && plugins {
			return true
		}
	}
	return false
}

type adminClass struct {
	start, end int
	name       string
}

type adminClasses []adminClass

func (classes adminClasses) owner(pos int) string {
	for _, class := range classes {
		if class.start <= pos && pos < class.end {
			return class.name
		}
	}
	return ""
}

// Keep class methods separate from global functions of the same name.
func (classes adminClasses) functions(code, mask string) map[string]string {
	functions := make(map[string]string)
	for _, fn := range adminFunction.FindAllStringSubmatchIndex(mask, adminCallLimit) {
		name := mask[fn[2]:fn[3]]
		if class := classes.owner(fn[0]); class != "" {
			name = class + "::" + name
		}
		name = strings.ToLower(name)
		if _, duplicate := functions[name]; duplicate {
			functions[name] = ""
		} else {
			functions[name] = code[fn[0]:]
		}
	}
	return functions
}

// Resolve inline closures, function names, static callables and method arrays.
func adminCallbackBody(functions map[string]string, owner, callback string) (param, body string) {
	if !adminCallback.MatchString(callback) {
		name, _, _ := phpStringLiteralExpression(callback)
		if parts := adminArray(callback); len(parts) == 2 {
			class, _, quoted := phpStringLiteralExpression(parts[0])
			if !quoted {
				class = strings.TrimSuffix(strings.Join(strings.Fields(parts[0]), ""), "::class")
				switch strings.ToLower(class) {
				case "$this", "self", "__class__", "static":
					class = owner
				}
			}
			method, _, _ := phpStringLiteralExpression(parts[1])
			name = class + "::" + method
		}
		callback = functions[strings.ToLower(name)]
	}
	callback = callback[:min(len(callback), adminTailLimit)]
	m := adminCallback.FindStringSubmatch(callback)
	if m == nil {
		return "", ""
	}
	end, ok := phpDeclarationEnd(callback, 0)
	if !ok {
		return "", ""
	}
	body = callback[len(m[0]):end]
	mask := stripPHPStringsFromCode(body)
	if phpClosureRe.MatchString(mask) || len(adminBeforeAssignment(mask, m[2])) != len(mask) {
		return "", ""
	}
	return m[2], body
}

func adminHidesPlugin(slugs map[string]bool, param, body string) bool {
	rest := stripPHPStringsFromCode(body)
	for range adminCallLimit {
		at := adminUnset.FindStringSubmatchIndex(rest)
		if at == nil {
			return false
		}
		key := rest[at[4]:at[5]]
		removesSelf := rest[at[2]:at[3]] == param && yaraFunctionCall(rest, at[0]) &&
			(strings.Contains(key, "(") || slugs[key])
		rest = rest[at[1]:]
		if !removesSelf {
			continue
		}
		// All removals before the next return share its result.
		ret := adminReturn.FindStringSubmatchIndex(rest)
		if ret == nil {
			return false
		}
		if strings.TrimSpace(rest[ret[2]:ret[3]]) == param {
			return true
		}
		rest = rest[ret[1]:]
	}
	return false
}

// The kit reads the login back from an option, so the excluded value cannot be
// tied to the call that created it. The false date carries the verdict.
func adminHidesLogin(param, body string) bool {
	structure := stripPHPStringsFromCode(body)
	for _, at := range adminWhere.FindAllStringSubmatchIndex(structure, adminCallLimit) {
		if structure[at[2]:at[3]] != param {
			continue
		}
		expr, _, _ := strings.Cut(body[at[1]:], ";")
		prepare := adminPrepare.FindStringIndex(expr)
		if prepare == nil {
			continue
		}
		open := prepare[1] - 1
		end := matchingParen(expr, open)
		if end == len(expr) {
			continue
		}
		args := adminArgs(expr, open+1, end)
		if len(args) != 2 || !adminHasLogin(args[1]) {
			continue
		}
		sql, quote, literal := phpStringLiteralExpression(args[0])
		// In single quotes the table expression would be sent verbatim.
		if literal && (quote == '"' || !strings.Contains(sql, "$")) && adminExclude.MatchString(sql) {
			return true
		}
	}
	return false
}
