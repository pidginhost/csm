package checks

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// dbObjectToken is one token of a trigger, an event or a routine.
type dbObjectToken struct {
	kind byte   // 'w' word, '`' quoted name, '\'' or '"' string, else the character
	text string // without quotes and escapes, a quoted name in small letters, a word with only A to Z made small
}

// dbObjectTokens matches what is not quoted. Comments have no group. NOW() is the
// server's own function only without a space. A number with a fraction or an
// exponent has a group of its own for a letter right behind it.
const dbObjectTokens = `|((?i:now|curdate|sysdate|current_timestamp|unix_timestamp|utc_timestamp)\(\)|@[\w$@.\x{80}-\x{10ffff}]*)` +
	`|((?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+)([\w$\x{80}-\x{10ffff}])?|([\w$\x{80}-\x{10ffff}]+(?:\.[\w$\x{80}-\x{10ffff}]+)*)` +
	`|/\*(?:\*/|[^!].*?\*/)|#[^\n]*|--(?:\n|[\x00-\x20][^\n]*)|\S`

var (
	dbEscapeRe        = regexp.MustCompile(`(?s)\\(.)`)
	dbReadStatementRe = regexp.MustCompile(`(?i)^\s*(?:select|create\s+table)\s`)
)

// dbObjectCode is a stored object in tokens.
type dbObjectCode struct {
	tokens     []dbObjectToken
	functions  []string // of the account
	role       bool     // names the administrator role
	row        bool     // names the columns of a usermeta row of its own
	ansi       bool     // double quotes can hold a name
	declares   bool     // a column name can be a variable
	rowAlias   bool     // new or old can be a table
	foreignRow bool     // the trigger belongs to a table other than usermeta
	unclear    bool     // a number runs into a word, which the servers split in their own ways
}

// lexDBObject reads the statement that creates an object, or only its body, in
// the SQL mode of the object.
func lexDBObject(sql, mode string) dbObjectCode {
	var c dbObjectCode
	quoted, escapes := "`(?:[^`]|``)*`", ""
	for _, quote := range []string{"'", `"`} {
		if strings.Contains(mode, "NO_BACKSLASH_ESCAPES") || quote == `"` && strings.Contains(mode, "ANSI_QUOTES") {
			quoted += strings.ReplaceAll(`|'(?:[^']|'')*'`, "'", quote)
		} else {
			quoted += strings.ReplaceAll(`|'(?:[^'\\]|\\.|'')*'`, "'", quote)
			escapes += quote
		}
	}
	if strings.Contains(mode, "MSSQL") { // a MariaDB mode with names in brackets
		quoted += `|\[(?:[^\]]|\]\])*\]`
	}
	for _, m := range regexp.MustCompile("(?s)("+quoted+")"+dbObjectTokens).FindAllStringSubmatch(sql, -1) {
		switch {
		case m[1] != "":
			kind, quote := m[1][0], m[1][len(m[1])-1:]
			text := m[1][1 : len(m[1])-1]
			if kind == '[' {
				kind = '`'
			}
			if kind == '`' {
				text = strings.ToLower(text)
			} else if strings.Contains(escapes, quote) {
				text = dbEscapeRe.ReplaceAllString(text, "$1")
			}
			c.tokens = append(c.tokens, dbObjectToken{kind, strings.ReplaceAll(text, quote+quote, quote)})
		case m[2] != "":
			c.tokens = append(c.tokens, dbObjectToken{'w', lowerASCII(m[2])})
		case m[3] != "":
			c.tokens = append(c.tokens, dbObjectToken{'w', "0"})
			c.unclear = c.unclear || m[4] != ""
		case m[5] != "":
			for i, name := range strings.Split(lowerASCII(m[5]), ".") {
				if i > 0 {
					c.tokens = append(c.tokens, dbObjectToken{kind: '.'})
				}
				c.tokens = append(c.tokens, dbObjectToken{'w', name})
			}
		case len(m[0]) == 1 && m[0] != "#":
			c.tokens = append(c.tokens, dbObjectToken{kind: m[0][0]})
		}
	}
	// The event and the table of a trigger are no code.
	for i := range c.tokens {
		if c.keyword(i, "each") && c.keyword(i+1, "row") {
			// A user_id column alone does not establish that the text
			// being copied comes from another site's user metadata.
			if i >= 2 && c.keyword(i-1, "for") {
				c.foreignRow = !c.usermetaTable(i-2, i-1)
			}
			c.tokens = c.tokens[i+2:]
			break
		}
	}
	var text, single strings.Builder
	for i, t := range c.tokens {
		if c.is(i, `'"`) {
			text.WriteString(t.text)
		}
		if t.kind == '\'' {
			single.WriteString(t.text)
		}
		c.role = c.role || c.named(i, "administrator") // the catalog's copy can lose a quote
		c.row = c.row || c.named(i, "new") && c.is(i+1, ".") && c.named(i+2, "meta_value", "meta_key")
		c.declares = c.declares || c.keyword(i, "declare")
		c.rowAlias = c.rowAlias || c.named(i, "new", "old") && !c.is(i+1, ".")
	}
	c.role = c.role || holdsAdministrator(text.String())
	// Under ANSI_QUOTES only single quotes can hold the role.
	c.ansi = holdsAdministrator(single.String())
	return c
}

func holdsAdministrator(text string) bool {
	return strings.Contains(strings.ToLower(text), "administrator")
}

// grantsAdministrator reports whether an object can write the WordPress
// administrator role into a usermeta table: it holds the name of the role and
// writes a value there that is not plainly something else. What stays unclear
// counts as a grant. A hit can drop the object, which leaves a backup, so code
// that only looks for the role or takes it away must not match.
func grantsAdministrator(sql dbObjectSQL) bool {
	c := lexDBObject(sql.create, sql.mode)
	c.functions = sql.functions
	if !c.role {
		return false
	}
	if c.unclear {
		return true
	}
	writes := 0
	for i := range c.tokens {
		table := c.keyword(i, "insert", "replace", "update")
		prepared := c.keyword(i, "prepare") && c.keyword(i+2, "from") || c.keyword(i, "execute") && c.keyword(i+1, "immediate")
		if !table && !prepared && !c.keyword(i, "set") && !c.is(i, "(") && !c.named(i, "new") {
			continue
		}
		// Each step can read all tokens. No real object comes near the limit.
		if writes++; writes*len(c.tokens) > 50_000_000 {
			return true
		}
		if prepared {
			if !c.preparesRead(i) {
				return true
			}
			continue
		}
		start, end := c.writtenValues(i)
		if start < end && (table || c.row) && !c.plainValues(i, start, end) {
			return true
		}
	}
	return false
}

func (c dbObjectCode) is(i int, kinds string) bool {
	return i >= 0 && i < len(c.tokens) && strings.IndexByte(kinds, c.tokens[i].kind) >= 0
}

// keyword leaves out the parts of a qualified name. MariaDB also takes a name
// with a dot in front, so of the words here only VALUE can be a name before one.
func (c dbObjectCode) keyword(i int, words ...string) bool {
	return c.is(i, "w") && !c.is(i-1, ".") && slices.Contains(words, c.tokens[i].text) &&
		(c.tokens[i].text != "value" || !c.is(i+1, "."))
}

func (c dbObjectCode) named(i int, names ...string) bool {
	return c.is(i, "w`\"") && slices.Contains(names, strings.ToLower(c.tokens[i].text))
}

func (c dbObjectCode) usermetaTable(i, end int) bool {
	return c.find(i, end, func(i int) bool {
		return c.is(i, "w`\"") && strings.HasSuffix(strings.ToLower(c.tokens[i].text), "usermeta")
	}) < end
}

func (c dbObjectCode) find(i, end int, match func(int) bool) int {
	for i < end && !match(i) {
		i++
	}
	return i
}

// preparesRead reports whether the PREPARE or EXECUTE IMMEDIATE at i plainly
// runs a statement that only reads: the text, or the variable that SET fills
// just before, starts so.
func (c dbObjectCode) preparesRead(i int) bool {
	value := i + 2
	if c.keyword(i, "prepare") {
		value = i + 3
	}
	if c.is(value, "w") && c.is(i-1, ";") && strings.HasPrefix(c.tokens[value].text, "@") {
		end, set := i-1, i-1
		for set > 0 && !c.keyword(set, "set") {
			set--
		}
		if !c.is(set+1, "w") || c.tokens[set+1].text != c.tokens[value].text {
			return false
		}
		value = c.find(set+2, end, func(i int) bool { return !c.is(i, ":=") })
		if c.find(value, end, func(i int) bool { return c.is(i, "=;") }) < end {
			return false
		}
	}
	if c.keyword(value, "concat") && c.is(value+1, "(") {
		value += 2
	}
	return c.is(value, `'"`) && dbReadStatementRe.MatchString(c.tokens[value].text)
}

// statementCall reports whether the list at i follows a procedure's name. That
// can be the name of a function, which only counts as one where a value goes.
func (c dbObjectCode) statementCall(i int) bool {
	name := i - 1
	for c.is(name-1, ".") && c.is(name-2, "w`\"") {
		name -= 2
	}
	return !c.keyword(name, "if", "elseif", "while", "case") &&
		(name == 0 || c.is(name-1, ";") || c.keyword(name-1, "call", "begin", "then", "else", "loop", "repeat", "do"))
}

func foreignName(name string) bool {
	return strings.ContainsFunc(name, func(r rune) bool { return r > unicode.MaxASCII })
}

// accountFunction reports whether the list at i can be the arguments of a
// function of the account. The server ignores accents in its name.
func (c dbObjectCode) accountFunction(i int) bool {
	name := c.tokens[i-1].text
	return c.is(i-2, ".") || foreignName(name) ||
		slices.ContainsFunc(c.functions, func(f string) bool { return foreignName(f) || strings.EqualFold(f, name) })
}

// writtenValues returns the tokens that hold the values when the statement at i
// writes to a usermeta table or to the row of the trigger.
func (c dbObjectCode) writtenValues(i int) (start, end int) {
	end = c.find(i, len(c.tokens), func(i int) bool { return c.is(i, ";") })
	follows := "=:"
	switch {
	case c.keyword(i, "insert", "replace"):
		start = c.find(i+1, end, func(i int) bool {
			return c.is(i, "(") || c.keyword(i, "values", "value", "set", "select")
		})
		if !c.usermetaTable(i+1, start) {
			return end, end
		}
		if c.is(start, "(") {
			start = c.find(start, end, func(i int) bool { return c.is(i, ")") }) + 1
		}
		if !c.keyword(start, "values", "value", "set") {
			return i + 1, end // the names there are no plain values
		}
		return start + 1, end
	case c.keyword(i, "update"):
		if c.keyword(i-1, "key", "for", "on") { // no statement of its own
			return end, end
		}
		set := func(i int) bool { return c.keyword(i, "set") && !c.keyword(i-1, "character", "char") }
		start = c.find(i, end, set)
		tables := start
		if start == end || c.find(start+1, end, set) < end {
			start, tables = i-1, end // unclear, and UPDATE is no plain value
		}
		if !c.usermetaTable(i, tables) {
			return end, end
		}
		return start + 1, end
	case c.named(i, "new"):
		if c.is(i+3, ":") { // an assignment without SET
			return i, end
		}
		return end, end
	case c.is(i, "("):
		if !c.is(i-1, "w`\"") || !c.statementCall(i) && !c.accountFunction(i) {
			return end, end
		}
		follows = ",)"
	}
	row := false
	for j, depth := i+1, 0; j < end; j++ {
		switch {
		case c.is(j, "("):
			depth++
		case c.is(j, ")") && depth == 0:
			end = j
		case c.is(j, ")"):
			depth--
		case depth == 0 && (j == i+1 || c.is(j-1, ",:")) && c.named(j, "new") && c.is(j+3, follows):
			row = true
		}
	}
	if !row {
		return end, end
	}
	return i + 1, end
}

// plainValues reports whether the values are only text without the role,
// numbers, the time and columns of the trigger's row. It accepts taking the
// role out of a value, but not moving a row to another user or name.
func (c dbObjectCode) plainValues(statement, i, end int) bool {
	moves := !c.keyword(statement, "insert", "replace")
	columns := []string{"id", "user_id", "umeta_id"}
	// A metadata mirror also copies the user ID.
	if !c.foreignRow && c.find(statement, end, func(i int) bool { return c.named(i, "new", "old") && c.is(i+1, ".") && c.named(i+2, "user_id") }) < end {
		columns = append(columns, "meta_key", "meta_value")
	}
	table := c.keyword(statement, "insert", "replace", "update")
	for ; i < end; i++ {
		last := i // of a qualified name
		for c.is(last+1, ".") && c.is(last+2, "w`\"") {
			last += 2
		}
		row := last == i+2 && c.named(i, "new", "old") && !c.rowAlias && (!table || c.named(last, columns...))
		switch {
		case c.keyword(i, "where", "order", "limit"):
			return true
		case c.keyword(i, "on") && c.keyword(i+1, "duplicate") && c.keyword(i+2, "key") && c.keyword(i+3, "update"):
			moves = true
			i += 3
		case c.is(i, "(),=:+-"), c.keyword(i, "null", "default", "true", "false", "current_timestamp"):
		case c.is(i, "w") && !c.is(i-1, ".") && last == i && (isAllDigits(c.tokens[i].text) || strings.HasSuffix(c.tokens[i].text, "()") && !foreignName(c.tokens[i].text)):
		case c.is(i, "w`\"") && c.is(last+1, "=:"):
			if moves && c.named(last, "user_id", "meta_key") {
				return false
			}
			i = last
		case c.is(i, "w`") && row:
			i = last
		case c.is(i, "w") && c.is(i+1, `'"`) && (c.tokens[i].text == "n" || c.tokens[i].text[0] == '_'): // a character set
		case c.is(i, "'") || c.is(i, `"`) && !c.ansi:
			if c.is(i-1, `'"`) || holdsAdministrator(c.tokens[i].text) {
				return false
			}
		case c.keyword(i, "replace") && c.is(i+1, "("):
			column := i + 2
			if c.is(column+1, ".") && c.named(column, "new", "old") && !c.rowAlias {
				column += 2
			} else if c.declares {
				return false
			}
			const role = `s:13:"administrator"`
			if !c.named(column, "meta_value") || !c.is(column+1, ",") || !c.is(column+2, "'\"") || !c.is(column+3, ",") ||
				!holdsAdministrator(c.tokens[column+2].text) || !strings.Contains(role, c.tokens[column+2].text) {
				return false
			}
			i = column + 3
		default:
			return false
		}
	}
	return true
}
