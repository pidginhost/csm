package checks

import (
	"regexp"
	"slices"
	"strings"
)

// dbObjectToken is one token of the text a server returns for a trigger, an
// event or a routine. That text has no comments and a backslash in it escapes
// nothing: MariaDB doubles a quote inside a string, MySQL leaves it bare.
type dbObjectToken struct {
	kind byte   // 'w' word, '`' quoted name, '\'' or '"' string, else the character
	text string // without quotes, a word or quoted name in small letters
}

var (
	// MySQL returns a role in double quotes as "s:13:"administrator";", which is
	// one string here. NOW() is the server's own function only without a space.
	dbObjectTokenRe = regexp.MustCompile(`('(?:[^']|'')*'|"(?:[^"]|""|"\w+")*"|` + "`(?:[^`]|``)*`)" +
		`|((?i:now|curdate|sysdate|current_timestamp|unix_timestamp|utc_timestamp)\(\)|[\w$@\x{80}-\x{10ffff}]+)|\S`)
	// A write inside a string is a statement to prepare, or code after a quote
	// that lost its backslash.
	dbHiddenWriteRe = regexp.MustCompile("(?is)(?:insert|replace|update)\\s.*usermeta.*(?:\\bset\\s[\\w\\s.`\"@]*=|\\bvalues?\\s*\\(|\\bselect\\b)" +
		"|\\bnew[\\s`\"]*\\.[\\s`\"]*meta_|(?:set|call)\\s.*\\bnew[\\s`\"]*\\.[\\s`\"]*\\w")
	// The same, cut off by the quote in a name such as `it's`.
	dbHiddenNameRe = regexp.MustCompile("(?is)(?:insert|replace|update|set|call)\\s[^`]*(?:`[^`]*`[^`]*)*`[^`]*$")
)

// dbObjectReaders come before a list of values and write to none of them. The
// server's own function wins over one of the account with the same name.
var dbObjectReaders = []string{
	"if", "in", "values", "value", "row", "and", "or", "not", "concat", "concat_ws", "coalesce", "ifnull", "nullif",
	"instr", "locate", "find_in_set", "field", "strcmp", "replace", "regexp_like", "regexp_instr", "regexp_replace", "regexp_substr",
	"json_object", "json_array",
}

// dbObjectCode is a stored object in tokens.
type dbObjectCode struct {
	tokens   []dbObjectToken
	ansi     bool // double quotes can hold a name
	declares bool // a column name can be a variable
	rowAlias bool // new or old can be a table
}

func lexDBObject(body string) dbObjectCode {
	var c dbObjectCode
	for _, m := range dbObjectTokenRe.FindAllStringSubmatch(body, -1) {
		switch {
		case m[1] != "":
			quote := m[1][:1]
			text := strings.ReplaceAll(m[1][1:len(m[1])-1], quote+quote, quote)
			if quote == "`" {
				text = strings.ToLower(text)
			}
			c.tokens = append(c.tokens, dbObjectToken{quote[0], text})
		case m[2] != "":
			c.tokens = append(c.tokens, dbObjectToken{'w', strings.ToLower(m[2])})
		default:
			c.tokens = append(c.tokens, dbObjectToken{kind: m[0][0]})
		}
	}
	return c
}

func holdsAdministrator(text string) bool {
	return strings.Contains(strings.ToLower(text), "administrator")
}

// grantsAdministrator reports whether body can write the WordPress
// administrator role into a usermeta table: it holds the name of the role and
// writes a value there that is not plainly something else. What stays unclear
// counts as a grant. A hit can drop the object, which leaves a backup, so code
// that only looks for the role or takes it away must not match.
func grantsAdministrator(body string) bool {
	c := lexDBObject(body)
	var text, single strings.Builder
	role, usermetaRow, hidden, separator := false, false, false, false
	for i, t := range c.tokens {
		if c.is(i, `'"`) {
			text.WriteString(t.text)
			hidden = hidden || dbHiddenNameRe.MatchString(t.text)
			separator = separator || strings.Contains(t.text, ",") || strings.Contains(t.text, "||")
		}
		if t.kind == '\'' {
			single.WriteString(t.text)
		}
		role = role || c.named(i, "administrator") // left outside by a lost quote
		usermetaRow = usermetaRow || c.named(i, "new") && c.named(i+2, "meta_value", "meta_key")
		c.declares = c.declares || c.keyword(i, "declare")
		c.rowAlias = c.rowAlias || c.named(i, "new", "old") && !c.is(i+1, ".")
	}
	if !role && !holdsAdministrator(text.String()) {
		return false
	}
	if hidden || dbHiddenWriteRe.MatchString(text.String()) {
		return true
	}
	// Under ANSI_QUOTES only single quotes can hold the role.
	c.ansi = holdsAdministrator(single.String())
	writes, unclearRow := 0, false
	for i := range c.tokens {
		table := c.keyword(i, "insert", "replace", "update")
		if !table && !c.keyword(i, "set") && !c.is(i, "(") && !c.named(i, "new") {
			continue
		}
		// Each step can read all tokens. No real object comes near the limit.
		if writes++; writes*len(c.tokens) > 50_000_000 {
			return true
		}
		start, end := c.writtenValues(i)
		if start >= end {
			continue
		}
		// A write to the table can copy any column of the trigger's row.
		usermetaRow = usermetaRow || table
		// A separator in a string can be code after a quote without its backslash.
		if separator || !c.plainValues(i, start, end) {
			if table {
				return true
			}
			unclearRow = true
		}
	}
	return unclearRow && usermetaRow
}

func (c dbObjectCode) is(i int, kinds string) bool {
	return i >= 0 && i < len(c.tokens) && strings.IndexByte(kinds, c.tokens[i].kind) >= 0
}

// keyword leaves out the parts of a qualified name.
func (c dbObjectCode) keyword(i int, words ...string) bool {
	return c.is(i, "w") && !c.is(i-1, ".") && !c.is(i+1, ".") && slices.Contains(words, c.tokens[i].text)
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

// writtenValues returns the tokens that hold the values when the statement at i
// writes to a usermeta table or to the row of the trigger.
func (c dbObjectCode) writtenValues(i int) (start, end int) {
	end = c.find(i, len(c.tokens), func(i int) bool { return c.is(i, ";") })
	follows := "=:"
	switch {
	case c.keyword(i, "insert", "replace"):
		start = c.find(i+1, end, func(i int) bool { return c.is(i, "(") || c.keyword(i, "values", "value", "set", "select") })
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
		start = c.find(i, end, func(i int) bool { return c.keyword(i, "set") })
		if !c.usermetaTable(i, start) {
			return end, end
		}
		return start + 1, end
	case c.named(i, "new"):
		if c.is(i+3, ":") { // an assignment without SET
			return i, end
		}
		return end, end
	case c.is(i, "("):
		// A routine of the account can write to a column that it receives.
		// A procedure can have the name of a function, but not where a value goes.
		statement := i == 1 || c.is(i-2, ";") || c.keyword(i-2, "call", "begin", "then", "else", "loop", "repeat")
		if !c.is(i-1, "w`\"") || !statement && c.keyword(i-1, dbObjectReaders...) {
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
	for ; i < end; i++ {
		last := i // of a qualified name
		for c.is(last+1, ".") && c.is(last+2, "w`\"") {
			last += 2
		}
		row := last == i+2 && c.named(i, "new", "old") && !c.rowAlias
		switch {
		case c.keyword(i, "where", "order", "limit"):
			return true
		case c.keyword(i, "update"):
			moves = true
		case c.is(i, "(),=:+-"), c.keyword(i, "on", "duplicate", "key", "null", "default", "true", "false", "current_timestamp"):
		case c.is(i, "w") && !c.is(i-1, ".") && last == i && (isAllDigits(c.tokens[i].text) || strings.HasSuffix(c.tokens[i].text, "()")):
		case c.is(i, "w`\"") && c.is(last+1, "=:"):
			if moves && c.named(last, "user_id", "meta_key") {
				return false
			}
			i = last
		case c.is(i, "w`") && row:
			i = last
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
