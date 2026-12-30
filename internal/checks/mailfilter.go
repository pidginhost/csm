package checks

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// Mail-filter exfiltration detector.
//
// cPanel stores per-mailbox Exim filters at
// /home/<user>/etc/<domain>/<localpart>/filter and domain-wide defaults at
// /etc/vfilters/<domain>. A compromised webmail account is commonly weaponised
// by writing a filter that copies every inbound message to an external dropbox
// while keeping a local copy, so the victim never notices the interception
// (business email compromise). This check parses those Exim filters and scores
// the deliver/save actions for that stealth pattern.
//
// Unlike CheckForwarders (valiases redirects), interception-shaped rules are
// reported even when the filter predates CSM. Newness gating only applies to
// plain external forwards that are frequently legitimate customer
// configuration; severity for copy-forwards is assigned after corroboration.

// filterAction is a single Exim filter action (deliver/save/pipe/finish/...).
type filterAction struct {
	verb              string
	arg               string
	unseen            bool
	knownSuppressible bool
	matchesAll        bool
	// unresolved marks a destination, path or command the mail system works out
	// at delivery.
	unresolved bool
	// variableLocal marks a Sieve redirect with a fixed domain but a computed recipient.
	variableLocal bool
	// expands marks text in which Exim is certain to fill in variables.
	expands bool
	// doubtful marks an item of a forward list that Exim may not read as one.
	doubtful bool
	// folder marks a save into a folder of the mailbox and not to a path.
	folder bool
	// messageFile names the file whose text decides whether a new message holds
	// the mail. captured says that "$1" and the like can hold it too.
	messageFile string
	captured    bool
	// pos orders the actions of one file. inherited marks one that belongs to
	// an enclosing branch.
	pos       int
	inherited bool
}

// filterBranch is one enclosing branch of a rule: its if chain, its place in
// that chain, and the tests that can keep it from running for a message. A
// condition that may always hold has none.
type filterBranch struct {
	chain, arm int
	tests      []string
	// cond is the condition as written, after what decides how it is read, or ""
	// for an else. steady says that nothing else decides, and that it holds again
	// for the same message.
	cond   string
	steady bool
}

// filterRule is one branch of an Exim filter: the condition that guards it and
// the actions it performs. The unconditional top level is represented as a rule
// with an empty condition.
type filterRule struct {
	condition  string
	matchesAll bool
	actions    []filterAction
	when       []filterBranch
}

// filterMailbox identifies the mailbox a filter file belongs to. localPart is
// "*" for a domain-wide /etc/vfilters file.
type filterMailbox struct {
	localPart string
	domain    string
	// home is the account's home directory, or "" when the path names none.
	home string
}

func (m filterMailbox) String() string {
	return m.localPart + "@" + m.domain
}

// filterFinding is the scorer's intermediate result before it is turned into an
// alert.Finding (which needs file path and newness context).
type filterFinding struct {
	severity  alert.Severity
	check     string
	kind      string // "exfil" | "forwarder" | "pipe" | "blackhole"
	dest      string // external destination, when applicable, for correlation
	reason    string
	onlyIfNew bool
	// retainsLocalCopy marks an external delivery the mailbox still receives a
	// copy of. Alone that is indistinguishable from a user-created forward.
	retainsLocalCopy bool
	// partialCopy marks a kept copy next to a rule that discards mail.
	partialCopy bool
	// recipient is the address we can compare across accounts, if known.
	recipient string
}

// safePipeCommands are cPanel built-in pipe targets that are not attacker code.
// cPanel writes Mailman list aliases as pipes to the 3rdparty mail binaries.
var safePipeCommands = []string{
	"/usr/local/cpanel/bin/autorespond",
	"/usr/local/cpanel/bin/boxtrapper",
	"/usr/local/cpanel/bin/mailman",
	"/usr/local/cpanel/3rdparty/mailman/mail/mailman",
	"/usr/local/cpanel/3rdparty/mailman/mail/wrapper",
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

type eximToken struct {
	text string
	str  bool
}

// eximScanner reads Exim filter source with the rules of Exim's own reader.
// What ends a word and what a word means depend on where it stands, so the
// parser asks for each item in turn.
type eximScanner struct {
	src string
	pos int
	// runs holds the texts whose expansion may run a command.
	runs []filterAction
	// captured is set once a text reads the message, so a match can keep a part.
	captured bool
}

// Brackets end a word only inside a condition.
const eximConditionStops = eximSpace + "()"

// more skips white space and comments and reports whether text is left. A "#"
// inside a word is not a comment.
func (s *eximScanner) more() bool {
	for s.pos < len(s.src) {
		c := s.src[s.pos]
		switch {
		case c == '#':
			end := strings.IndexByte(s.src[s.pos:], '\n')
			if end < 0 {
				s.pos = len(s.src)
				return false
			}
			s.pos += end
		case strings.IndexByte(eximSpace, c) < 0:
			return true
		default:
			s.pos++
		}
	}
	return false
}

// eximHarmless matches one expansion that only works on text: a variable, a
// header, or an operator or condition from a short list. Its arguments hold no
// other expansion.
var eximHarmless = func() *regexp.Regexp {
	const (
		space = `[ \t\r\n\v\f]*`
		arg   = space + `\{[^{}]*\}`
		test  = space + `!?` + space + `(?:def:[\w-]+:?|(?:eqi?|match|[<>=]=?)` + arg + arg + `)`
		tests = space + `(?:and|or)` + space + `\{(?:` + space + `\{` + test + space + `\})+` + space + `\}`
	)
	return regexp.MustCompile(`\$\{(?:[\w-]+:?` +
		`|(?:address|domain|lc|local_part|length_\d+|quote|quote_local_part|substr_\d+(?:_\d+)?|uc):[^{}]*` +
		`|(?:extract|length|substr|tr)(?:` + arg + `)+` + space +
		`|if(?:` + test + `|` + tests + `)(?:` + arg + `){0,2}` + space + `)\}`)
}()

// eximMayRunCommand reports whether the expansion of a text can do more than
// work on text. Every other operator, condition or lookup can run a command, or
// read a file that holds one.
func eximMayRunCommand(text string) bool {
	const maxNesting = 8
	for range maxNesting {
		if !strings.Contains(text, "${") {
			return false
		}
		inner := eximHarmless.ReplaceAllLiteralString(text, "x")
		if inner == text {
			return true
		}
		text = inner
	}
	return true
}

// item reads the next text and records it when its expansion can run a command.
func (s *eximScanner) item(stops string) eximToken {
	t := s.read(stops)
	if eximMayRunCommand(t.text) {
		s.runs = append(s.runs, filterAction{verb: "run", arg: t.text})
	}
	s.captured = s.captured || eximMessageContent.MatchString(t.text)
	return t
}

// read returns a quoted string with its escapes decoded, or a word.
func (s *eximScanner) read(stops string) eximToken {
	if !s.more() {
		return eximToken{}
	}
	rest := s.src[s.pos:]
	if rest[0] == '"' {
		text, after := readEximQuoted(rest)
		s.pos = len(s.src) - len(after)
		// Exim holds the text as a C string.
		text, _, _ = strings.Cut(text, "\x00")
		return eximToken{text: strings.ToValidUTF8(text, "\uFFFD"), str: true}
	}
	if end := strings.IndexAny(rest, stops); end >= 0 {
		rest = rest[:end]
	}
	s.pos += len(rest)
	return eximToken{text: strings.ToValidUTF8(rest, "\uFFFD")}
}

func (s *eximScanner) peek(stops string) eximToken {
	ahead := *s
	return ahead.read(stops)
}

// eximComparisons are the comparison words Exim accepts, in these spellings.
var eximComparisons = map[string]bool{
	"BEGIN": true, "BEGINS": true, "CONTAIN": true, "CONTAINS": true, "END": true, "ENDS": true,
	"IS": true, "MATCH": true, "MATCHES": true, "above": true, "begin": true, "begins": true,
	"below": true, "contain": true, "contains": true, "end": true, "ends": true, "is": true,
	"match": true, "matches": true,
}

// readCondition reads up to and past the "then" that ends a condition. In the
// place of an operand "then" is text, so the reader tracks what comes next.
// It returns false when the work budget is spent.
func (s *eximScanner) readCondition(budget *filterBudget) ([]eximToken, bool) {
	const (
		left = iota
		operator
		right
		joint
	)
	var toks []eximToken
	next, depth := left, 0
	for s.more() {
		// Each enclosing expression scans its operands again.
		if !budget.take(1+depth, 0) {
			return nil, false
		}
		if c := s.src[s.pos]; c == '(' || c == ')' {
			s.pos++
			toks = append(toks, eximToken{text: string(c)})
			if c == '(' {
				depth++
				next = left
			} else {
				depth = max(depth-1, 0)
				next = joint
			}
			continue
		}
		t := s.item(eximConditionStops)
		// Exim refuses "THEN" after a condition, but takes it as text before one.
		if next == joint && tokenIs(t, "then") || next != right && !t.str && t.text == "then" {
			return toks, true
		}
		toks = append(toks, t)
		switch next {
		case left:
			switch t.text {
			case "not":
			case "delivered", "error_message", "first_delivery", "manually_thawed", "personal":
				next = joint
			case "foranyaddress":
				toks = append(toks, s.item(eximConditionStops))
			default:
				next = operator
			}
		case operator:
			next = right
			if tokenIs(t, "is") || tokenIs(t, "does") {
				if tokenIs(s.peek(eximConditionStops), "not") {
					toks = append(toks, s.item(eximConditionStops))
				}
				if ahead := s.peek(eximConditionStops); !ahead.str && eximComparisons[ahead.text] {
					toks = append(toks, s.item(eximConditionStops))
				}
			}
		case right:
			next = joint
		case joint:
			if tokenIs(t, "and") || tokenIs(t, "or") {
				next = left
			} else if tokenIs(t, "alias") {
				toks = append(toks, s.item(eximConditionStops))
			}
		}
	}
	return toks, true
}

// eximMailOptions are the options of mail and vacation that take a value.
var eximMailOptions = map[string]bool{
	"to": true, "cc": true, "bcc": true, "from": true, "reply_to": true, "subject": true,
	"extra_headers": true, "text": true, "file": true, "log": true, "once": true, "once_repeat": true,
}

type filterRuleNode struct {
	rule   filterRule
	parent *filterRuleNode
}

// Bounds the script text that either parser reads.
const maxFilterScriptBytes = 2 << 20

// Parent actions and conditions are processed again in each child. Count
// both visits and repeated text before allocating or scoring the flat rules.
const maxFilterSteps = 1 << 20

type filterBudget struct {
	steps int
	text  int
}

func newFilterBudget() filterBudget {
	return filterBudget{steps: maxFilterSteps, text: accountFileMaxBytes}
}

func (b *filterBudget) take(steps, text int) bool {
	b.steps -= steps
	b.text -= text
	return b.steps >= 0 && b.text >= 0
}

// eximFilterTag is the first line that makes a file a filter for Exim. A long
// s also folds to "s" in Go, but not in Exim.
var eximFilterTag = regexp.MustCompile(`^[ \t\r\n\v\f]*#[ \t]*(?:((?i:exim))|[sS](?i:ieve))[ \t]*(?i:filter)`)

// parseEximFilterFile reads a file in the language Exim takes it for. Without a
// filter tag that is a plain forward list.
func parseEximFilterFile(content string) ([]filterRule, error) {
	if len(content) > maxFilterScriptBytes {
		return nil, errAccountFileTooLarge
	}
	// Exim holds the file as a C string.
	content, _, _ = strings.Cut(content, "\x00")
	tag := eximFilterTag.FindStringSubmatch(content)
	switch {
	case tag == nil:
		return parseEximForwardList(content)
	case tag[1] != "":
		return parseEximFilter(content)
	}
	return parseSieveScript(content, true)
}

// parseEximForwardList lowers a forward list to one rule for all mail.
func parseEximForwardList(content string) ([]filterRule, error) {
	if len(content) > maxFilterScriptBytes {
		return nil, errAccountFileTooLarge
	}
	rule := filterRule{matchesAll: true}
	directive, ended := false, false
	for line := range strings.SplitSeq(content, "\n") {
		before, first := len(rule.actions), true
		closed := walkMailList(line, func(item string, certain bool) bool {
			dest := unquoteValiasDest(item)
			if dest == "" {
				return true
			}
			action := filterAction{verb: "deliver", arg: dest, doubtful: directive || !certain}
			isDirective := isMailDirective(bareMailItem(item))
			directive, ended, first = directive || isDirective, isDirective && first, false
			switch {
			case isPipeDest(dest):
				action.verb, action.unresolved = "pipe", IsPipeForwarder(dest)
			case strings.HasPrefix(dest, ":include:"):
				action.unresolved = true
			case isDirective && strings.HasPrefix(dest, ":blackhole:"):
				action.verb, action.arg = "save", "/dev/null"
			case isDirective:
				return true
			case strings.HasPrefix(dest, "/") && !strings.Contains(dest, "@"):
				action.verb = "save"
			}
			rule.actions = append(rule.actions, action)
			return true
		})
		if !closed {
			// Exim can join an open quote, comment or backslash with the next
			// lines, so from here on no part of the list is certain.
			rule.actions = append(rule.actions[:before], filterAction{verb: "deliver", arg: strings.TrimLeft(line, eximSpace), unresolved: true})
			break
		}
		if ended {
			break
		}
	}
	return []filterRule{rule}, nil
}

// parseEximFilter parses Exim filter source into a flat list of rules, one per
// if/elif/else branch plus one for any unconditional top-level actions. Nested
// branches include ancestor actions so split deliver/save patterns still score
// as one executed branch.
func parseEximFilter(content string) ([]filterRule, error) {
	if len(content) > maxFilterScriptBytes {
		return nil, errAccountFileTooLarge
	}
	// Exim holds the file as a C string.
	content, _, _ = strings.Cut(content, "\x00")
	s := &eximScanner{src: content}
	budget := newFilterBudget()

	top := &filterRuleNode{rule: filterRule{matchesAll: true}}
	stack := []*filterRuleNode{top}
	rules := []*filterRuleNode{top}

	addAction := func(action filterAction) {
		action.pos = s.pos
		cur := stack[len(stack)-1]
		cur.rule.actions = append(cur.rule.actions, action)
	}
	// openBranch starts a chain, or continues the one of the branch it closes.
	openBranch := func(rule filterRule, next bool, branch filterBranch) {
		branch.chain = len(rules)
		if next && len(stack) > 1 {
			closed := stack[len(stack)-1].rule.when[0]
			branch.chain, branch.arm = closed.chain, closed.arm+1
			stack = stack[:len(stack)-1]
		}
		rule.when = []filterBranch{branch}
		r := &filterRuleNode{rule: rule, parent: stack[len(stack)-1]}
		rules = append(rules, r)
		stack = append(stack, r)
	}

	// charsets counts the commands that change how later conditions read a header.
	pendingUnseen, charsets := false, 0
	for s.more() {
		if s.src[s.pos] == '"' {
			// A command is never quoted.
			s.item(eximSpace)
			continue
		}
		// Exim lets a bracket follow these two words directly.
		stops := eximSpace
		if start := strings.ToLower(s.src[s.pos:min(s.pos+len("elif("), len(s.src))]); start == "elif(" || strings.HasPrefix(start, "if(") {
			stops = eximConditionStops
		}
		verb := strings.ToLower(s.item(stops).text)
		switch verb {
		case "if", "elif":
			start := s.pos
			cond, ok := s.readCondition(&budget)
			if !ok {
				return nil, errAccountFileTooLarge
			}
			written := s.src[start:s.pos]
			branch := conditionBranch(cond, fmt.Sprint(charsets, written))
			branch.steady = branch.steady && verb == "if"
			openBranch(filterRule{condition: written, matchesAll: conditionMatchesAll(cond)}, verb == "elif", branch)
		case "else":
			openBranch(filterRule{condition: "else"}, true, filterBranch{})
		case "endif":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case "unseen":
			pendingUnseen = true
			continue
		case "seen":
			// Any command can end the implicit delivery this way.
			addAction(filterAction{verb: verb})
		case "deliver", "save", "pipe", "finish", "mail", "vacation":
			action := filterAction{verb: verb, unseen: pendingUnseen, expands: true}
			switch verb {
			case "deliver":
				address := s.item(eximSpace).text
				action.arg = expandEximEscapes(address)
				// A backslash can keep Exim from filling in a variable.
				action.expands = !strings.Contains(address, `\`)
				action.unresolved = strings.Contains(eximOwnAddress.ReplaceAllLiteralString(action.arg, ""), "$")
			case "save":
				path := s.item(eximSpace).text
				action.arg = expandEximEscapes(path)
				action.unresolved = strings.Contains(path, `\`)
			case "pipe":
				action.arg = s.item(eximSpace).text
				// Exim expands the arguments of a filter pipe after it has
				// unquoted them, so an escape there can hide the "$".
				action.unresolved = strings.ContainsAny(eximOwnAddress.ReplaceAllLiteralString(action.arg, ""), `$\`)
			case "mail", "vacation":
				forwards, ok := s.readMailOptions(verb, &budget)
				if !ok {
					return nil, errAccountFileTooLarge
				}
				for _, forward := range forwards {
					addAction(forward)
				}
			}
			addAction(action)
		case "logfile", "logwrite", "testprint", "errors_to":
			s.item(eximSpace)
		case "headers":
			charsets++
			s.item(eximSpace)
			s.item(eximSpace)
		case "add":
			s.item(eximSpace)
			s.item(eximSpace)
			s.item(eximSpace)
		case "defer", "fail", "freeze":
			addAction(filterAction{verb: "fail"})
			if tokenIs(s.peek(eximSpace), "text") {
				s.item(eximSpace)
				s.item(eximSpace)
			}
		default:
			continue
		}
		pendingUnseen = false
	}

	out := make([]filterRule, 0, len(rules))
	for _, r := range rules {
		if len(r.rule.actions) > 0 {
			rule, ok := flattenRuleNode(r, &budget)
			if !ok {
				return nil, errAccountFileTooLarge
			}
			out = append(out, rule)
		}
	}
	if len(s.runs) > 0 {
		out = append(out, filterRule{actions: s.runs})
	}
	return out, nil
}

func tokenIs(t eximToken, word string) bool {
	return !t.str && strings.EqualFold(t.text, word)
}

// underHome returns a filter path relative to the account's home directory. It
// refuses a path that can lead anywhere else.
func (m filterMailbox) underHome(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "$home/")
	if !ok {
		rest, ok = strings.CutPrefix(path, "${home}/")
	}
	if !ok && m.home != "" {
		rest, ok = strings.CutPrefix(path, m.home+"/")
	}
	return rest, ok && !strings.ContainsAny(rest, `$\`) && !strings.Contains(rest, "..")
}

// withOwnAddress fills in the given variables with the mailbox's own address.
func (m filterMailbox) withOwnAddress(variables *regexp.Regexp, text string) string {
	if !strings.Contains(text, "$") {
		return text // the patterns copy much memory for nothing
	}
	return variables.ReplaceAllStringFunc(text, func(name string) string {
		if strings.Contains(name, "domain") {
			return m.domain
		}
		return m.localPart
	})
}

// keepsCopy reports whether an action is certain to leave the mail where the
// owner of the mailbox reads it.
func (m filterMailbox) keepsCopy(a filterAction) bool {
	arg := a.arg
	if a.expands {
		// An operator can change any other name.
		if strings.Contains(arg, ":$") && !eximPlainName.MatchString(m.localPart+"."+m.domain) {
			return false
		}
		arg = m.withOwnAddress(eximExactAddress, arg)
	}
	switch {
	case a.unresolved, a.doubtful, m.localPart == "*" && strings.Contains(a.arg, "*"):
		// The "*" of a domain-wide filter stands for the mailbox and names none.
		return false
	case a.verb == "deliver":
		local, domain, ok := SplitMailAddress(arg)
		own := len(local) >= len(m.localPart) && strings.EqualFold(local[:len(m.localPart)], m.localPart)
		// cPanel files mail for "bob+Folder" in that folder of bob.
		return ok && own && (len(local) == len(m.localPart) || local[len(m.localPart)] == '+') && strings.EqualFold(domain, m.domain)
	case a.verb != "save":
		return false
	case a.folder:
		return true
	}
	rest, ok := m.underHome(arg)
	folder, own := strings.CutPrefix(rest, "mail/"+m.domain+"/"+m.localPart+"/")
	// A Maildir folder starts with a dot, and nothing else in there is shown.
	return ok && own && (folder == "" || folder[0] == '.' && strings.Index(folder, "/") == len(folder)-1)
}

// mailPlace is where an action of a filter leaves the mail.
type mailPlace int

const (
	placeNone mailPlace = iota
	placeOutside
	placeMailbox
	// A local address can lead back to the mailbox, whoever it names.
	placeElsewhere
	placeUnproven
	placeDiscard
	placeCount
)

func (m filterMailbox) placeOf(a filterAction, localDomains map[string]bool) mailPlace {
	switch {
	case a.verb == "mail" && a.arg != "" && (a.unresolved || destIsExternal(a, m, localDomains)):
		return placeOutside
	case a.verb != "deliver" && a.verb != "save":
		return placeNone
	case m.keepsCopy(a):
		return placeMailbox
	case a.verb == "save" && strings.TrimSpace(a.arg) == "/dev/null":
		return placeDiscard
	case a.verb == "save":
		return placeUnproven
	case a.unresolved || destIsExternal(a, m, localDomains):
		return placeOutside
	}
	return placeElsewhere
}

// eximMessageContent matches the variables that hold the text of the message.
var eximMessageContent = regexp.MustCompile(`\$\{?message_(?:body|body_end|headers|headers_raw)\b`)

// eximCapture matches what an earlier match kept.
var eximCapture = regexp.MustCompile(`\$\{?[0-9]`)

// eximReplyAddress matches an address that only leads back to the sender.
var eximReplyAddress = func() *regexp.Regexp {
	const (
		name  = `(?:reply_address|sender_address|return_path|h(?:eader)?_(?:from|reply-to|sender):)`
		value = `\$(?:\{` + name + `\}|` + name + `)`
	)
	return regexp.MustCompile(`(?i)^(?:` + value + `|\$\{address:` + value + `\})$`)
}()

var (
	eximHeaderFold      = regexp.MustCompile(`\n[ \t]+`)
	eximHeaderName      = regexp.MustCompile(`^[\w-]+[ \t]*$`)
	eximRecipientHeader = regexp.MustCompile(`(?i)^(?:resent-)?(?:to|b?cc)[ \t]*$`)
)

// readMailOptions reads past the options of mail and vacation, whose values can
// be any word, and records the message files that Exim expands. It returns one
// action for each address that gets, or may get, the text of the mail.
func (s *eximScanner) readMailOptions(verb string, budget *filterBudget) ([]filterAction, bool) {
	var files []string
	// Exim keeps the last value of a repeated option.
	values := map[string]string{}
	expand, copies := false, false
options:
	for {
		option := s.peek(eximSpace)
		if option.str {
			break
		}
		switch {
		case option.text == "expand":
			expand = true
		case option.text == "file":
			s.item(eximSpace)
			files = append(files, s.peek(eximSpace).text)
		case option.text == "return":
			s.item(eximSpace)
			copies = true
		case eximMailOptions[option.text]:
			s.item(eximSpace)
			values[option.text] = s.peek(eximSpace).text
		default:
			break options
		}
		s.item(eximSpace)
	}
	if verb == "vacation" && files == nil {
		files, expand = []string{"$home/.vacation.msg"}, true
	}
	if expand {
		for _, file := range files {
			s.runs = append(s.runs, filterAction{verb: "message file", arg: file})
		}
	}

	for _, name := range []string{"from", "reply_to", "subject", "extra_headers", "text"} {
		copies = copies || eximMessageContent.MatchString(values[name]) || s.captured && eximCapture.MatchString(values[name])
	}
	messageFile := ""
	if !copies {
		if !expand || len(files) == 0 {
			return nil, true
		}
		messageFile = files[len(files)-1]
	}
	var out []filterAction
	for _, list := range mailRecipientLists(values) {
		expands := !strings.Contains(list, `\`)
		within := true
		// Only a forward list ends at a "#" or a directive in its first item.
		walkMailList("x,"+expandEximEscapes(list), func(item string, _ bool) bool {
			dest := unquoteValiasDest(item)
			if !strings.ContainsAny(dest, "@$") || eximReplyAddress.MatchString(dest) {
				return true
			}
			// Charge the delivery before allocating it, including short
			// recipients in a long list. Flattening charges the repeated text.
			within = budget.take(1, valiasDestOverhead)
			if !within {
				return false
			}
			out = append(out, filterAction{
				verb: "mail", arg: dest, unseen: true,
				expands:     expands,
				unresolved:  strings.Contains(eximOwnAddress.ReplaceAllLiteralString(dest, ""), "$"),
				messageFile: messageFile, captured: s.captured,
			})
			return true
		})
		if !within {
			return nil, false
		}
	}
	return out, true
}

// mailRecipientLists returns the address lists of a mail command. Exim takes
// recipients from extra headers too. A header line that an expansion can change
// counts as a list.
func mailRecipientLists(values map[string]string) []string {
	lists := []string{values["to"], values["cc"], values["bcc"]}
	headers := eximHeaderFold.ReplaceAllLiteralString(expandEximEscapes(values["extra_headers"]), " ")
	for line := range strings.SplitSeq(headers, "\n") {
		name, list, _ := strings.Cut(line, ":")
		switch {
		case !eximHeaderName.MatchString(name) || strings.Contains(list, "${"):
			lists = append(lists, line)
		case eximRecipientHeader.MatchString(name):
			lists = append(lists, list)
		}
	}
	return lists
}

// readFilterMessage accepts links within the home, including absolute ones.
// The resolved name is only a hint. Reach the same inode again without
// following links beneath a pinned home, and refuse links to other names.
func readFilterMessage(home, path string, limit int) ([]byte, error) {
	if _, production := osFS.(realOS); !production {
		return osFS.ReadFile(path)
	}
	root, err := safepath.OpenDirNoFollow(home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	base, err := root.Info()
	if err != nil {
		return nil, err
	}
	var checked os.FileInfo
	var target *safepath.Target
	f, err := openMailFile(path, func(resolved string, info os.FileInfo) error {
		rel, inside := strings.CutPrefix(resolved, home+"/")
		if !inside || !mailFileOwnedByHome(base, info) {
			return os.ErrPermission
		}
		pinned, openErr := safepath.OpenTargetIn(root, rel, false)
		if openErr != nil {
			return errFileChanged
		}
		target = pinned
		checked = info
		return checkMailTarget(target, info)
	})
	if target != nil {
		defer target.Close()
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !SameFileVersion(checked, before) || !mailFileOwnedByHome(base, before) {
		return nil, errFileChanged
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return data, err
	}
	return data, checkMailRead(home, path, base, before, target)
}

func mailFileOwnedByHome(base, file os.FileInfo) bool {
	st := file.Sys().(*syscall.Stat_t)
	return st.Nlink == 1 && st.Uid == base.Sys().(*syscall.Stat_t).Uid
}

func checkMailTarget(target *safepath.Target, info os.FileInfo) error {
	held, err := target.Parent.Stat(target.Name)
	if err != nil || !SameFileVersion(held, info) || target.Check() != nil {
		return errFileChanged
	}
	return nil
}

// A renamed directory can leave the file and its timestamps unchanged. Check
// the original name and the no-follow walk from the home after the read.
func checkMailRead(home, path string, base, before os.FileInfo, target *safepath.Target) error {
	after, err := os.Stat(path)
	if err != nil || !SameFileVersion(before, after) || !mailFileOwnedByHome(base, after) {
		return errFileChanged
	}
	root, err := safepath.OpenDirNoFollow(home)
	if err != nil {
		return errFileChanged
	}
	defer func() { _ = root.Close() }()
	current, err := root.Info()
	if err != nil || !os.SameFile(base, current) || !mailFileOwnedByHome(current, after) {
		return errFileChanged
	}
	return checkMailTarget(target, after)
}

// messageFileVerdict is what the text of a message file can do.
type messageFileVerdict struct {
	harmless, copies, captures bool
}

// dropHarmlessMessageFiles removes files whose text cannot run a command or
// that do not exist, and new messages whose file does not hold the mail. A file
// that cannot be checked stays as such. Repeated references share one verdict
// and all the files of one filter share its text budget.
func dropHarmlessMessageFiles(rules []filterRule, mb filterMailbox) {
	verdicts := make(map[string]messageFileVerdict)
	budget := newFilterBudget()
	judge := func(arg string) messageFileVerdict {
		rest, ok := mb.underHome(arg)
		if mb.home == "" || !ok {
			return messageFileVerdict{}
		}
		path := filepath.Join(mb.home, rest)
		if v, checked := verdicts[path]; checked {
			return v
		}
		if budget.text <= 0 || budget.steps <= 0 {
			return messageFileVerdict{}
		}
		data, err := readFilterMessage(mb.home, path, budget.text)
		withinBudget := budget.take(1, len(data))
		v := messageFileVerdict{harmless: errors.Is(err, os.ErrNotExist)}
		if err == nil && withinBudget {
			text := string(data)
			v.harmless = !eximMayRunCommand(text)
			v.copies = eximMessageContent.MatchString(text)
			v.captures = eximCapture.MatchString(text)
		}
		verdicts[path] = v
		return v
	}
	for i := range rules {
		rules[i].actions = slices.DeleteFunc(rules[i].actions, func(a filterAction) bool {
			switch {
			case a.verb == "message file":
				return judge(a.arg).harmless
			case a.messageFile != "":
				v := judge(a.messageFile)
				return !v.copies && (!a.captured || !v.captures)
			}
			return false
		})
	}
}

// eximExactAddress matches the variables that hold the mailbox's address letter
// for letter. The others can be empty, in upper case, or name an alias.
var eximExactAddress = regexp.MustCompile(`\$(?:\{(?:(?:lc|quote_local_part):\$)?(?:local_part|domain)\}|(?:local_part|domain)\b)`)

// eximPlainName matches a name that lc and quote_local_part leave as it is.
var eximPlainName = regexp.MustCompile(`^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$`)

// eximOwnAddress matches the variables that hold the address a filter runs for.
var eximOwnAddress = regexp.MustCompile(`\$(?:\{(?:(?:lc|uc|quote_local_part):\$)?(?:original_)?(?:local_part|domain)(?:_data)?\}|(?:original_)?(?:local_part|domain)(?:_data)?\b)`)

// expandEximEscapes decodes the escapes that string expansion interprets once
// the filter itself has been read. Text between two \N marks is literal.
func expandEximEscapes(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		if s[i+1] == 'N' {
			literal, _, closed := strings.Cut(s[i+2:], `\N`)
			b.WriteString(literal)
			i += 1 + len(literal)
			if closed {
				i += len(`\N`)
			}
			continue
		}
		c, consumed := pipeCommandEscape(s[i+1:])
		b.WriteByte(c)
		i += consumed
	}
	text, _, _ := strings.Cut(b.String(), "\x00")
	return strings.ToValidUTF8(text, "\uFFFD")
}

func flattenRuleNode(node *filterRuleNode, budget *filterBudget) (filterRule, bool) {
	var chain []*filterRuleNode
	for n := node; n != nil; n = n.parent {
		if !budget.take(1, len(n.rule.condition)) {
			return filterRule{}, false
		}
		for _, action := range n.rule.actions {
			if !budget.take(1, len(action.arg)+len(action.messageFile)) {
				return filterRule{}, false
			}
		}
		chain = append(chain, n)
	}

	out := filterRule{matchesAll: true}
	var conditions []string
	for i := len(chain) - 1; i >= 0; i-- {
		r := chain[i].rule
		if r.condition != "" {
			conditions = append(conditions, r.condition)
		}
		if !r.matchesAll {
			out.matchesAll = false
		}
		out.when = append(out.when, r.when...)
		for _, action := range r.actions {
			action.inherited = i > 0
			out.actions = append(out.actions, action)
		}
	}
	// A branch runs before the actions that follow it in its parent.
	slices.SortStableFunc(out.actions, func(a, b filterAction) int { return a.pos - b.pos })
	out.condition = strings.Join(conditions, " && ")
	return out, true
}

// conditionMatchesAll reports whether a filter condition fires on effectively
// all mail: an unconditional rule, or one that only tests that an address or
// header comparison is true for every normal email address.
func conditionMatchesAll(cond []eximToken) bool {
	return len(cond) == 0 || tokenExpressionMatchesAll(cond)
}

// eximMessageText matches the variables whose value comes from the message.
var eximMessageText = regexp.MustCompile(`(?i)\$\{?(?:[blr]?h(?:eader)?_|message_|reply_address|return_path|sender|thisaddress)`)

// conditionBranch picks the tests of a condition that select mail by its text. A
// part that is negated or looks at nothing in the message may always hold. The
// condition is steady when it reads nothing that the commands of a filter can
// change.
func conditionBranch(cond []eximToken, written string) filterBranch {
	branch := filterBranch{cond: written, steady: true}
	for _, t := range cond {
		branch.steady = branch.steady && !strings.EqualFold(t.text, "delivered") &&
			strings.Count(t.text, "$") == len(eximMessageText.FindAllStringIndex(t.text, -1))
	}
	cond = trimOuterParens(cond)
	parts := [][]eximToken{cond}
	// "and" binds before "or".
	if len(splitTopLevel(cond, "or")) == 1 {
		parts = splitTopLevel(cond, "and")
	}
	for _, part := range parts {
		if tokenExpressionMatchesAll(part) {
			continue
		}
		texts := make([]string, len(part))
		negated := false
		for i, t := range part {
			texts[i] = strings.ToLower(t.text)
			negated = negated || tokenIs(t, "not")
		}
		text := strings.Join(texts, " ")
		// A bounce is recognized by its empty sender.
		if !negated && (eximMessageText.MatchString(text) || len(part) == 1 && text == "error_message") {
			branch.tests = append(branch.tests, text)
		}
	}
	return branch
}

func tokenExpressionMatchesAll(toks []eximToken) bool {
	toks = trimOuterParens(toks)
	if len(toks) == 0 {
		return false
	}
	for _, term := range splitTopLevel(toks, "or") {
		if tokenConjunctionMatchesAll(term) {
			return true
		}
	}
	return false
}

func tokenConjunctionMatchesAll(toks []eximToken) bool {
	toks = trimOuterParens(toks)
	if len(toks) == 0 {
		return false
	}
	parts := splitTopLevel(toks, "and")
	for _, part := range parts {
		if !tokenTermMatchesAll(part) {
			return false
		}
	}
	return len(parts) > 0
}

func tokenTermMatchesAll(toks []eximToken) bool {
	toks = trimOuterParens(toks)
	if len(toks) == 0 {
		return false
	}
	if parts := splitTopLevel(toks, "or"); len(parts) > 1 {
		return tokenExpressionMatchesAll(toks)
	}
	if parts := splitTopLevel(toks, "and"); len(parts) > 1 {
		return tokenConjunctionMatchesAll(toks)
	}

	// Remember the operand so repeated comparisons never rescan the prefix.
	hasAddressOperand, hasMatchAllComparison := false, false
	for i, tok := range toks {
		if tok.str {
			continue
		}
		word := strings.ToLower(tok.text)
		switch word {
		case "not":
			return false
		case "and", "or", "then", "else", "(", ")":
			hasAddressOperand = false
		case "contains", "matches", "is":
			if !hasAddressOperand || i+1 == len(toks) || !comparisonMatchesAllAddress(word, toks[i+1].text) {
				return false
			}
			hasMatchAllComparison = true
		default:
			hasAddressOperand = hasAddressOperand || tokenLooksAddressOperand(word)
		}
	}
	return hasMatchAllComparison
}

func splitTopLevel(toks []eximToken, word string) [][]eximToken {
	var parts [][]eximToken
	start := 0
	depth := 0
	for i, t := range toks {
		if t.str {
			continue
		}
		switch t.text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && strings.EqualFold(t.text, word) {
				if start < i {
					parts = append(parts, toks[start:i])
				}
				start = i + 1
			}
		}
	}
	if start < len(toks) {
		parts = append(parts, toks[start:])
	}
	return parts
}

func trimOuterParens(toks []eximToken) []eximToken {
	for len(toks) >= 2 && tokenIs(toks[0], "(") && tokenIs(toks[len(toks)-1], ")") && outerParensEncloseAll(toks) {
		toks = toks[1 : len(toks)-1]
	}
	return toks
}

func outerParensEncloseAll(toks []eximToken) bool {
	depth := 0
	for i, t := range toks {
		if t.str {
			continue
		}
		switch t.text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 && i != len(toks)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func comparisonMatchesAllAddress(op, value string) bool {
	v := strings.ToLower(strings.TrimSpace(expandEximEscapes(value)))
	switch op {
	case "contains":
		return v == "@"
	case "matches":
		switch v {
		case "@", ".*@.*", ".+@.+", "^.*@.*$", "^.+@.+$":
			return true
		}
	case "is":
		return v == "*@*"
	}
	return false
}

func tokenLooksAddressOperand(token string) bool {
	addressOperands := []string{
		"$thisaddress",
		"foranyaddress",
		"$sender_address",
		"$return_path",
		"$header_from",
		"$h_from",
		"$header_to",
		"$h_to",
		"$header_cc",
		"$h_cc",
		"$header_bcc",
		"$h_bcc",
		"$header_reply-to",
		"$h_reply-to",
		"$header_sender",
		"$h_sender",
		"$header_return-path",
		"$h_return-path",
	}
	for _, operand := range addressOperands {
		if strings.Contains(token, operand) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Scorer
// ---------------------------------------------------------------------------

// Only Exim filter actions expand mailbox variables. A plain list or
// Sieve redirect may use the same text literally.
func destIsExternal(a filterAction, mb filterMailbox, localDomains map[string]bool) bool {
	dest := a.arg
	if a.expands {
		dest = mb.withOwnAddress(eximOwnAddress, dest)
	}
	_, domain, ok := SplitMailAddress(dest)
	if !ok {
		return IsExternalDest(dest, localDomains)
	}
	return mayBeAddress(dest) && !localDomains[domain] && !strings.EqualFold(domain, mb.domain)
}

// recipient returns a comparable address and whether it is computed at
// delivery. Keep the original text separately for the finding.
func (m filterMailbox) recipient(a filterAction) (string, bool) {
	if a.unresolved || a.variableLocal {
		return "", true
	}
	dest := a.arg
	if a.expands && strings.Contains(dest, "$") {
		if m.localPart == "*" && strings.Contains(dest, "local_part") ||
			strings.Contains(dest, ":$") && !eximPlainName.MatchString(m.localPart+"."+m.domain) {
			return "", true
		}
		dest = m.withOwnAddress(eximExactAddress, dest)
		if strings.Contains(dest, "$") {
			return "", true
		}
	}
	if _, _, ok := SplitMailAddress(dest); !ok {
		return "", false
	}
	return dest, false
}

func isSafePipe(cmd string) bool {
	first := firstPipeCommandWord(cmd)
	for _, s := range safePipeCommands {
		if first == s {
			return true
		}
	}
	return false
}

func firstPipeCommandWord(cmd string) string {
	// Exim's transport_set_up_command uses byte whitespace and only treats
	// a quote at the start of an argument specially. Shell-style quote
	// concatenation or Unicode trimming can turn a different path into a
	// trusted executable here.
	const whitespace = " \t\r\n\v\f"
	s := strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(cmd, whitespace), "|"), whitespace)
	if s == "" || strings.IndexByte(s, 0) >= 0 {
		return ""
	}
	quote := s[0]
	if quote != '\'' && quote != '"' {
		if end := strings.IndexAny(s, whitespace); end >= 0 {
			return s[:end]
		}
		return s
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == quote {
			return b.String()
		}
		if quote == '"' && c == '\\' {
			if i+1 == len(s) {
				return ""
			}
			var consumed int
			c, consumed = pipeCommandEscape(s[i+1:])
			i += consumed
			if c == 0 {
				return ""
			}
		}
		b.WriteByte(c)
	}
	// Incomplete quoting is not evidence of a trusted command.
	return ""
}

// pipeCommandEscape follows Exim's string_interpret_escape: up to three
// octal digits, up to two hex digits, C control escapes, or a literal byte.
// s begins immediately after the backslash and is nonempty.
func pipeCommandEscape(s string) (byte, int) {
	switch s[0] {
	case 'b':
		return '\b', 1
	case 'f':
		return '\f', 1
	case 'n':
		return '\n', 1
	case 'r':
		return '\r', 1
	case 't':
		return '\t', 1
	case 'v':
		return '\v', 1
	}
	base := byte(8)
	start := 0
	if s[0] == 'x' {
		base, start = 16, 1
	} else if s[0] < '0' || s[0] > '7' {
		return s[0], 1
	}
	var value byte
	i := start
	for ; i < len(s) && i < 3; i++ {
		c := s[i] | 0x20
		var digit byte
		switch {
		case c >= '0' && c <= '9':
			digit = c - '0'
		case c >= 'a' && c <= 'f':
			digit = c - 'a' + 10
		default:
			return value, i
		}
		if digit >= base {
			break
		}
		value = value*base + digit
	}
	return value, i
}

// readEximQuoted decodes the quoted string at the start of s and returns it with
// the text after its closing quote.
func readEximQuoted(s string) (text, rest string) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			return b.String(), s[i+1:]
		}
		if c == '\\' && i+1 < len(s) {
			// A backslash at the end of a line joins the next one.
			after := strings.TrimLeft(s[i+1:], " \t\r\v\f")
			if after != "" && after[0] == '\n' {
				i = len(s) - len(strings.TrimLeft(after[1:], " \t\r\v\f")) - 1
				continue
			}
			var consumed int
			c, consumed = pipeCommandEscape(s[i+1:])
			i += consumed
		}
		b.WriteByte(c)
	}
	return b.String(), ""
}

// printableMailText keeps escapes a mail user wrote from adding lines to a
// finding.
func printableMailText(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) < 0 && utf8.ValidString(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// mailCopy is where a rule first files a copy for the owner, cancels the normal
// delivery and stops the filter, or -1.
type mailCopy struct {
	saved, canceled, stopped int
}

func (c mailCopy) kept() bool { return c.saved >= 0 || c.canceled < 0 }

func (m filterMailbox) copyOf(r filterRule) mailCopy {
	c := mailCopy{saved: -1, canceled: -1, stopped: -1}
	for _, a := range r.actions {
		if c.saved < 0 && m.keepsCopy(a) {
			c.saved = a.pos
		}
		switch a.verb {
		case "deliver", "save", "pipe", "seen", "fail":
			if c.canceled < 0 && !a.unseen {
				c.canceled = a.pos
			}
		}
		if a.verb == "finish" || a.verb == "fail" {
			c.stopped = a.pos
			break
		}
	}
	return c
}

type copyFate int

const (
	copyFateLost copyFate = iota
	copyFatePartial
	copyFateKept
)

// copyJudge tells whether the owner keeps a copy of forwarded mail, also when
// other rules of the same file discard mail.
type copyJudge struct {
	rules  []filterRule
	copies []mailCopy
	// others are the rules that discard mail or stop the filter.
	others []int
	budget filterBudget
	// places holds the result of localPlaces for each rule that needed one.
	places map[int][]localPlace
	pairs  filterBudget
}

func newCopyJudge(rules []filterRule, mb filterMailbox) *copyJudge {
	j := &copyJudge{rules: rules, budget: newFilterBudget(), places: map[int][]localPlace{}, pairs: newFilterBudget()}
	for i, r := range rules {
		c := mb.copyOf(r)
		j.copies = append(j.copies, c)
		if !c.kept() || c.stopped >= 0 {
			j.others = append(j.others, i)
		}
	}
	return j
}

// localPlace is where a rule first leaves mail in one kind of place.
type localPlace struct {
	place mailPlace
	pos   int
}

func (j *copyJudge) localPlaces(rule int, mb filterMailbox, localDomains map[string]bool) []localPlace {
	places, done := j.places[rule]
	if done {
		return places
	}
	for _, a := range j.rules[rule].actions {
		place := mb.placeOf(a, localDomains)
		if place != placeNone && place != placeOutside && !slices.ContainsFunc(places, func(p localPlace) bool { return p.place == place }) {
			places = append(places, localPlace{place, a.pos})
		}
		if a.verb == "finish" || a.verb == "fail" {
			break
		}
	}
	j.places[rule] = places
	return places
}

// All commands in a rule share its branches and the tests that can keep it
// from running. Collect them once, even for long sequences of deliveries.
type filterReach struct {
	arms  map[int]int
	tests map[string]bool
}

func (r filterRule) reach() filterReach {
	reach := filterReach{arms: map[int]int{}, tests: map[string]bool{}}
	for _, b := range r.when {
		reach.arms[b.chain] = b.arm
		for _, t := range b.tests {
			reach.tests[t] = true
		}
	}
	return reach
}

// sameMail returns where the other rules leave the mail that a rule forwards,
// and the copy the owner is certain to get: one from a rule without a condition,
// or with one that the forward has too, letter by letter. A copy from any other
// rule counts for nothing. What another rule leaves elsewhere counts against the
// owner when nothing in its condition can keep it from running for that mail. To
// count what it discards, which many filters do for other mail, the conditions
// must also have a test in common or be the same.
func (j *copyJudge) sameMail(rule int, reach filterReach, mb filterMailbox, localDomains map[string]bool) (own mailCopy, left [placeCount]bool) {
	own = j.copies[rule]
	conds := map[string]bool{}
	for _, b := range j.rules[rule].when {
		conds[b.cond] = b.cond != ""
	}
	for i := range j.rules {
		if i == rule {
			continue
		}
		runs, common, same, steady := true, false, true, true
		for _, b := range j.rules[i].when {
			if !j.pairs.take(1+len(b.tests), 0) {
				// The work is spent, so what the other rules do is not known.
				left[placeUnproven] = true
				return own, left
			}
			if arm, shared := reach.arms[b.chain]; shared {
				runs = runs && arm == b.arm
				continue
			}
			same, steady = same && conds[b.cond], steady && b.steady
			for _, t := range b.tests {
				runs = runs && reach.tests[t]
				common = common || reach.tests[t]
			}
		}
		if !runs {
			continue
		}
		for _, p := range j.localPlaces(i, mb, localDomains) {
			switch {
			case own.stopped >= 0 && own.stopped < p.pos:
			case p.place == placeMailbox && same && steady:
				left[p.place] = true
				if own.saved < 0 || p.pos < own.saved {
					own.saved = p.pos
				}
			case p.place == placeElsewhere, p.place == placeUnproven, p.place == placeDiscard && (same || common):
				left[p.place] = true
			}
		}
	}
	return own, left
}

// fate judges the forward at pos in the branch it belongs to, with the copy
// that the owner gets.
func (j *copyJudge) fate(rule, pos int, reach filterReach, own mailCopy) copyFate {
	if !own.kept() {
		return copyFateLost
	}
	fate := copyFateKept
	for _, i := range j.others {
		if !j.budget.take(1, 0) {
			return copyFateLost
		}
		other := j.copies[i]
		discards := i != rule && !other.kept()
		if discards {
			fate = copyFatePartial
		}
		applies := discards && (other.stopped < 0 || other.stopped >= pos) &&
			(own.stopped < 0 || own.stopped >= other.canceled)
		if own.saved >= 0 {
			// The copy is filed later on, unless this rule stops the filter first
			// without a copy of its own.
			applies = other.stopped > pos && other.stopped < own.saved && other.saved < 0 &&
				(discards || own.canceled >= 0 && own.canceled < own.saved)
		}
		if !applies {
			continue
		}
		loses := true
		for _, b := range j.rules[i].when {
			if !j.budget.take(1+len(b.tests), 0) {
				return copyFateLost
			}
			if arm, shared := reach.arms[b.chain]; shared {
				if arm != b.arm {
					loses = false
					break
				}
				continue
			}
			for _, t := range b.tests {
				// Filing the copy after a rule that may stop is never certain.
				loses = loses && (reach.tests[t] || own.saved >= 0)
			}
		}
		if loses {
			return copyFateLost
		}
	}
	return fate
}

// scoreFilterRules evaluates one mailbox's parsed filter rules and returns the
// dangerous patterns found. Suppression entries in known (format
// "local@domain: dest") drop matching expected plain destinations and Sieve
// :copy redirects. Other stealth patterns remain non-suppressible.
func scoreFilterRules(rules []filterRule, mb filterMailbox, localDomains map[string]bool, known []string) []filterFinding {
	var out []filterFinding
	seen := map[string]int{}
	add := func(f filterFinding) {
		key := f.kind + "|" + f.dest
		if i, ok := seen[key]; ok {
			// A destructive delivery outranks an earlier copy to the same address.
			if f.kind == "exfil" && (!f.retainsLocalCopy || f.partialCopy && out[i].retainsLocalCopy) {
				out[i] = f
			}
			return
		}
		if f.kind == "forwarder" {
			if _, ok := seen["exfil|"+f.dest]; ok {
				return
			}
		}
		if f.kind == "exfil" {
			if i, ok := seen["forwarder|"+f.dest]; ok {
				// Compact once at the end so other indices stay valid and
				// findings retain the order of the surviving actions.
				out[i] = filterFinding{}
				delete(seen, "forwarder|"+f.dest)
			}
		}
		seen[key] = len(out)
		out = append(out, f)
	}

	type externalDelivery struct {
		dest              string
		unseen            bool
		knownSuppressible bool
		matchesAll        bool
		unresolved        bool
		recipient         string
		inherited         bool
		pos               int
	}

	judge := newCopyJudge(rules, mb)
	// An enclosing branch comes before the branches that inherit its forwards.
	fates := map[int]copyFate{}
	for i, r := range rules {
		var external []externalDelivery
		var left [placeCount]bool
		hasMatchAllDevNull := false

		for _, a := range r.actions {
			place := mb.placeOf(a, localDomains)
			left[place] = true
			switch a.verb {
			case "deliver", "mail":
				if place == placeOutside {
					recipient, unresolved := mb.recipient(a)
					external = append(external, externalDelivery{
						recipient:         recipient,
						dest:              printableMailText(a.arg),
						unseen:            a.unseen,
						knownSuppressible: a.knownSuppressible,
						matchesAll:        a.matchesAll,
						unresolved:        unresolved,
						inherited:         a.inherited,
						pos:               a.pos,
					})
				}
			case "save":
				hasMatchAllDevNull = hasMatchAllDevNull || place == placeDiscard && a.matchesAll
			case "pipe":
				// An expansion can run any command, whatever the program is.
				if a.unresolved || !isSafePipe(a.arg) {
					add(filterFinding{
						severity: alert.Critical,
						check:    "email_filter_pipe",
						kind:     "pipe",
						dest:     printableMailText(a.arg),
						reason:   fmt.Sprintf("filter pipes mail to a command: %s", printableMailText(a.arg)),
					})
				}
			case "message file":
				add(filterFinding{
					severity: alert.Critical,
					check:    "email_filter_pipe",
					kind:     "pipe",
					dest:     printableMailText(a.arg),
					reason:   fmt.Sprintf("filter sends a message file that runs a command or could not be checked: %s", printableMailText(a.arg)),
				})
			case "run":
				add(filterFinding{
					severity: alert.Critical,
					check:    "email_filter_pipe",
					kind:     "pipe",
					dest:     printableMailText(a.arg),
					reason:   fmt.Sprintf("filter text runs a command or can hide one: %s", printableMailText(a.arg)),
				})
			}
		}

		if len(external) > 0 {
			reach := r.reach()
			own, others := judge.sameMail(i, reach, mb, localDomains)
			for place := range left {
				left[place] = left[place] || others[place]
			}
			otherLocal, uncertainSave, hasDevNull := left[placeElsewhere], left[placeUnproven], left[placeDiscard]
			for n, delivery := range external {
				matchesAll := r.matchesAll || delivery.matchesAll
				// All recipients of one command share a position and a local
				// delivery. Comparing branches for each one can be quadratic.
				if !delivery.inherited && (n == 0 || external[n-1].pos != delivery.pos) {
					fates[delivery.pos] = judge.fate(i, delivery.pos, reach, own)
				}
				fate := fates[delivery.pos]
				stealth := left[placeMailbox] || otherLocal || hasDevNull || uncertainSave || matchesAll || delivery.unseen
				retainsLocalCopy := fate != copyFateLost
				// A known forward names its address. The same expression can
				// lead elsewhere tomorrow.
				knownAllowed := !delivery.unresolved && (!stealth || (delivery.knownSuppressible && retainsLocalCopy && !hasDevNull && !uncertainSave))
				if knownAllowed && IsKnownForwarder(mb.localPart, mb.domain, delivery.dest, known) {
					continue
				}
				note := ""
				if delivery.unresolved {
					note = "; the address is only known at delivery"
				} else if delivery.recipient == "" {
					note = "; CSM cannot tell for certain where the address leads"
				}
				if otherLocal && !retainsLocalCopy {
					note += "; it also delivers to another address on this server"
				}
				if uncertainSave && !retainsLocalCopy {
					note += "; the copy it saves may not reach the mailbox"
				}
				if fate == copyFatePartial {
					note += "; another rule can keep some mail out of the mailbox"
				}
				if stealth {
					add(filterFinding{
						severity:         alert.Critical,
						check:            "email_filter_exfil",
						kind:             "exfil",
						dest:             delivery.dest,
						reason:           stealthReason(retainsLocalCopy, hasDevNull, matchesAll) + note,
						retainsLocalCopy: retainsLocalCopy,
						partialCopy:      fate == copyFatePartial,
						recipient:        delivery.recipient,
					})
				} else {
					add(filterFinding{
						severity:  alert.High,
						check:     "email_filter_forwarder",
						kind:      "forwarder",
						dest:      delivery.dest,
						reason:    "filter forwards mail to an external address" + note,
						onlyIfNew: true,
						recipient: delivery.recipient,
					})
				}
			}
			continue
		}

		if left[placeDiscard] && (r.matchesAll || hasMatchAllDevNull) {
			add(filterFinding{
				severity: alert.High,
				check:    "email_filter_blackhole",
				kind:     "blackhole",
				reason:   "filter discards all mail to /dev/null",
			})
		}
	}

	return slices.DeleteFunc(out, func(f filterFinding) bool { return f.kind == "" })
}

func stealthReason(retainsLocalCopy, devNull, matchAll bool) string {
	switch {
	case retainsLocalCopy:
		if !matchAll {
			return "filter sends matching mail to an external address while keeping a local copy"
		}
		return "filter copies every message to an external address while keeping a local copy"
	case devNull:
		if matchAll {
			return "filter forwards all mail externally and discards the local copy to hide it"
		}
		return "filter forwards mail externally and discards the local copy to hide it"
	case matchAll:
		return "filter forwards all mail to an external address"
	}
	return "filter forwards mail to an external address"
}

// ---------------------------------------------------------------------------
// Check
// ---------------------------------------------------------------------------

// mailboxFromFilterPath derives the mailbox from a filter file path. Per-mailbox
// filters live at /home/<user>/etc/<domain>/<localpart>/filter; domain-wide
// filters at /etc/vfilters/<domain>.
func mailboxFromFilterPath(path string) filterMailbox {
	if dir := filepath.Dir(path); dir == "/etc/vfilters" {
		return filterMailbox{localPart: "*", domain: filepath.Base(path)}
	}
	var home string
	if root, account, ok := accountRootOf(path); ok {
		home = filepath.Join(root, account)
	}
	parts := strings.Split(path, "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == "etc" && parts[i+1] != "" && parts[i+2] != "" {
			return filterMailbox{localPart: parts[i+2], domain: parts[i+1], home: home}
		}
	}
	return filterMailbox{localPart: "*", domain: filepath.Base(filepath.Dir(path))}
}

// CheckMailFilters scans per-mailbox and domain-wide Exim filters for BEC-style
// exfiltration rules. Throttled to PasswordCheckIntervalMin, like the forwarder
// audit it complements.
func CheckMailFilters(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	db := store.Global()
	if db == nil {
		markCheckIncomplete(ctx, "email_mail_filters")
		if !previewScan(ctx, st) && !shouldReportMailFilterStoreUnavailable(st, cfg) {
			return nil
		}
		// Without the store the whole check is inoperative (hashes and the
		// throttle live there). Say so instead of looking like a clean host.
		return []alert.Finding{{
			Severity:  alert.Warning,
			Check:     "email_mail_filters",
			Message:   "Mail filter audit skipped: state store unavailable",
			Timestamp: time.Now(),
		}}
	}

	// A host upgraded from an Exim-only release already has the shared
	// mail-filter throttle marker but no Sieve baseline. Run once immediately
	// so the new source is inventoried instead of waiting a full audit interval.
	// Explicit account scans also bypass the host-wide throttle; they write only
	// their per-file hashes and never establish either shared baseline below.
	ctx = withBaselineBatch(ctx, st)
	sieveRefresh := db.GetMetaString("email:mailsieve_last_refresh")
	if !st.Baselining() && !ForceAll && AccountFromContext(ctx) == "" && sieveRefresh != "" {
		if last := db.GetMetaString("email:mailfilter_last_refresh"); last != "" {
			if ts, err := time.Parse(time.RFC3339, last); err == nil {
				interval := time.Duration(cfg.EmailProtection.PasswordCheckIntervalMin) * time.Minute
				if time.Since(ts) < interval && !sieveChangedSince(ctx, sieveRefresh) {
					markCheckSkipped(ctx, "email_mail_filters")
					return nil
				}
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}

	// Edits made after a script is read must be visible on the next tick.
	retireMissing := st.BaselineBatch().FilterInventory()
	scanStarted := time.Now()
	localDomains := loadLocalDomains()

	var files []string
	baselineComplete := true
	perMailbox, listed := inventoryHomeGlob(ctx, st.Baselining(), "etc", "*", "*", "filter")
	files = append(files, perMailbox...)
	baselineComplete = baselineComplete && listed
	if AccountFromContext(ctx) == "" {
		vfilters, listed := inventoryGlob(st.Baselining(), "/etc/vfilters/*")
		files = append(files, vfilters...)
		baselineComplete = baselineComplete && listed
	}
	if !baselineComplete {
		markCheckIncomplete(ctx, "email_mail_filters")
	}

	maxFiles := accountScanMaxFiles(ctx, cfg)
	baselineComplete = baselineComplete && scanCoversAllFiles(files, maxFiles)
	ranked := rankPathsByMtimeDesc(ctx, files, maxFiles)
	if ctx.Err() != nil {
		return nil
	}

	var collected []mailFilterPending

	for _, path := range ranked {
		if ctx.Err() != nil {
			applyMailFilterCorroboration(collected)
			return findingsFromPending(collected)
		}
		data, err := readLinkedTenantFile(path)
		var rules []filterRule
		if err == nil {
			rules, err = parseEximFilterFile(string(data))
		}
		if pending, oversized := oversizedMailFilter(ctx, path, mailboxFromFilterPath(path), mailFilterMechanismExim, err); oversized {
			collected = append(collected, pending)
			if st.Baselining() {
				baselineComplete = false
			}
			continue
		}
		if err != nil {
			markTenantReadError(ctx, "email_mail_filters", err)
			baselineComplete = false
			continue
		}

		currentHash := sha256Hex(data)
		isNew := baselineBatch(ctx) != nil || forwarderFileIsNew(db, "email:mailfilter_last_refresh", "mailfilter:"+path, currentHash)
		if err := recordMailRuleHash(ctx, db, "mailfilter:"+path, currentHash, isNew); err != nil {
			baselineComplete = false
		}

		mb := mailboxFromFilterPath(path)
		dropHarmlessMessageFiles(rules, mb)
		collected = append(collected, mailFilterPendings(path, mb, rules, localDomains, cfg.EmailProtection.KnownForwarders, isNew, mailFilterMechanismExim)...)
	}

	sievePending, sieveComplete := scanSieveMailFilters(ctx, db, cfg, localDomains, maxFiles)
	collected = append(collected, sievePending...)
	baselineComplete = baselineComplete && sieveComplete

	applyMailFilterCorroboration(collected)
	if ctx.Err() != nil {
		return nil
	}
	// Only a full scan establishes the baseline / refreshes the throttle:
	// an account-scoped scan hashes one account's files, and marking it
	// complete would make the next full scan treat every other account's
	// existing filters as newly created.
	if baselineComplete && AccountFromContext(ctx) == "" {
		retireMissing()
	}
	baselineExists := db.GetMetaString("email:mailfilter_last_refresh") != ""
	if AccountFromContext(ctx) == "" && sieveComplete {
		if previewScan(ctx, st) {
			_ = finishMailAudit(ctx, st, db, "email:mailsieve_last_refresh")
		} else {
			_ = st.BaselineBatch().SetMetaString(db, "email:mailsieve_last_refresh", scanStarted.Format(time.RFC3339Nano))
		}
	}
	if AccountFromContext(ctx) == "" && (baselineComplete || baselineExists) {
		_ = finishMailAudit(ctx, st, db, "email:mailfilter_last_refresh")
	}
	return findingsFromPending(collected)
}

// sieveChangedSince reports whether a Sieve script or active-script link
// changed after the last Sieve audit. Webmail writes a planted redirect
// there, so it must not wait for the next full audit. Only file times are
// read.
func sieveChangedSince(ctx context.Context, last string) bool {
	since, err := time.Parse(time.RFC3339, last)
	if err != nil {
		return true
	}
	var paths []string
	for _, pattern := range [][]string{{"mail", "*", "*", "sieve", "*.sieve"}, {"mail", "*", "*", ".dovecot.sieve"}} {
		matches, err := homeGlob(ctx, pattern...)
		if err != nil {
			return true
		}
		paths = append(paths, matches...)
	}
	for _, path := range paths {
		if ctx.Err() != nil {
			return false
		}
		info, err := osFS.Lstat(path)
		if err != nil || info.ModTime().After(since) {
			return true
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := osFS.Stat(path)
			if err == nil && target.ModTime().After(since) {
				return true
			}
		}
	}
	return false
}

// MailFilterDestination is the outside address a mail filter finding sends
// mail to, or "" when it names none.
func MailFilterDestination(f alert.Finding) string {
	for _, line := range strings.Split(f.Details, "\n") {
		if dest, ok := strings.CutPrefix(line, "Destination: "); ok {
			return dest
		}
	}
	return ""
}

// mailFilterPendings scores one parsed filter/sieve file and turns each
// dangerous pattern into a pending finding. Shared by the Exim filter and Sieve
// scan loops so both mechanisms report identically.
func mailFilterPendings(path string, mb filterMailbox, rules []filterRule, localDomains map[string]bool, known []string, isNew bool, mechanism mailFilterMechanism) []mailFilterPending {
	var out []mailFilterPending
	for _, ff := range scoreFilterRules(rules, mb, localDomains, known) {
		if ff.onlyIfNew && !isNew {
			continue
		}
		out = append(out, mailFilterPending{
			finding: alert.Finding{
				Severity: ff.severity,
				Check:    ff.check,
				Message:  fmt.Sprintf("%s: %s", mb.String(), ff.reason),
				Details:  mailFilterDetails(mb, path, ff),
				FilePath: path,
				Domain:   mb.domain,
				Mailbox:  mailboxField(mb),
			},
			dest:      ff.recipient,
			mailbox:   mb.String(),
			mechanism: mechanism,
			// Without a certain address nothing can corroborate the forward later.
			retainsLocalCopy: ff.retainsLocalCopy && ff.recipient != "",
		})
	}
	return out
}

func oversizedMailFilter(ctx context.Context, path string, mb filterMailbox, mechanism mailFilterMechanism, err error) (mailFilterPending, bool) {
	finding, oversized := OversizedFileFinding("email_filter_forwarder", path, err)
	if !oversized {
		return mailFilterPending{}, false
	}
	recordCoverageGapPaths(ctx, "email_mail_filters", coveragePathAliases(path))
	finding.Domain, finding.Mailbox = mb.domain, mailboxField(mb)
	return mailFilterPending{finding: finding, mailbox: mb.String(), mechanism: mechanism}, true
}

// scanSieveMailFilters scans per-mailbox Sieve scripts (the rules webmail
// actually executes) for the same BEC exfil patterns the Exim filter audit
// covers. Returns the pending findings plus whether the scan saw every file it
// meant to (a partial scan must not establish the baseline).
func scanSieveMailFilters(ctx context.Context, db *store.DB, cfg *config.Config, localDomains map[string]bool, maxFiles int) ([]mailFilterPending, bool) {
	type activePointer struct {
		path string
		hash string
	}

	var files []string
	seen := make(map[string]bool)
	activePaths := make(map[string]bool)
	activePointers := make(map[string][]activePointer)
	addFile := func(path string) {
		if !seen[path] {
			seen[path] = true
			files = append(files, path)
		}
	}
	scripts, scriptsListed := inventoryHomeGlob(ctx, baselineBatch(ctx) != nil, "mail", "*", "*", "sieve", "*.sieve")
	for _, path := range scripts {
		addFile(path)
	}
	active, activeListed := inventoryHomeGlob(ctx, baselineBatch(ctx) != nil, "mail", "*", "*", ".dovecot.sieve")
	for _, path := range active {
		// The active file normally links to a source already included by the
		// sieve/*.sieve glob. Remove that alias before quota accounting so it
		// cannot crowd the real source out of every capped scan. A link to an
		// unusual target must itself be scanned; on any metadata error, retain
		// the path and let ReadFile make the final decision.
		if info, statErr := osFS.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			if target, linkErr := osFS.Readlink(path); linkErr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(path), target)
				}
				target = filepath.Clean(target)
				if seen[target] && mailboxFromSievePath(path) == mailboxFromSievePath(target) {
					activePaths[target] = true
					activePointers[target] = append(activePointers[target], activePointer{
						path: path,
						hash: sha256Hex([]byte(target)),
					})
					continue
				}
			}
		}
		addFile(path)
		activePaths[path] = true
	}
	if !scriptsListed || !activeListed {
		markCheckIncomplete(ctx, "email_mail_filters")
	}
	complete := scriptsListed && activeListed && scanCoversAllFiles(files, maxFiles)
	rankedByMtime := rankPathsByMtimeDesc(ctx, files, 0)
	ranked := make([]string, 0, len(rankedByMtime))
	for _, path := range rankedByMtime {
		if activePaths[path] {
			ranked = append(ranked, path)
		}
	}
	for _, path := range rankedByMtime {
		if !activePaths[path] {
			ranked = append(ranked, path)
		}
	}
	if maxFiles > 0 && len(ranked) > maxFiles {
		recordAccountScanTruncatedPaths(ctx, ranked[maxFiles:], maxFiles)
		ranked = ranked[:maxFiles]
	}

	var out []mailFilterPending
	reportedContent := make(map[string]bool)
	for _, path := range ranked {
		if ctx.Err() != nil {
			return out, false
		}
		data, err := readLinkedTenantFile(path)
		var rules []filterRule
		if err == nil {
			rules, err = parseSieveFilter(string(data))
		}
		if pending, oversized := oversizedMailFilter(ctx, path, mailboxFromSievePath(path), mailFilterMechanismSieve, err); oversized {
			// A deduplicated active link may change before the store merge.
			for _, pointer := range activePointers[path] {
				recordCoverageGapPaths(ctx, "email_mail_filters", []string{pointer.path})
			}
			out = append(out, pending)
			if baselineBatch(ctx) != nil {
				complete = false
			}
			continue
		}
		if err != nil {
			markTenantReadError(ctx, "email_mail_filters", err)
			complete = false
			continue
		}
		currentHash := sha256Hex(data)
		isNew := baselineBatch(ctx) != nil || forwarderFileIsNew(db, "email:mailsieve_last_refresh", "mailsieve:"+path, currentHash)
		for _, pointer := range activePointers[path] {
			activated := forwarderFileIsNew(db, "email:mailsieve_last_refresh", "mailsieve-active:"+pointer.path, pointer.hash)
			isNew = isNew || activated
			if err := recordMailRuleHash(ctx, db, "mailsieve-active:"+pointer.path, pointer.hash, activated); err != nil {
				complete = false
			}
		}
		if err := recordMailRuleHash(ctx, db, "mailsieve:"+path, currentHash, isNew); err != nil {
			complete = false
		}
		mb := mailboxFromSievePath(path)
		contentKey := mb.String() + "\x00" + currentHash
		pending := mailFilterPendings(path, mb, rules, localDomains, cfg.EmailProtection.KnownForwarders, isNew, mailFilterMechanismSieve)
		if len(pending) > 0 && !reportedContent[contentKey] {
			reportedContent[contentKey] = true
			out = append(out, pending...)
		}
	}
	return out, complete
}

func shouldReportMailFilterStoreUnavailable(st *state.Store, cfg *config.Config) bool {
	if st == nil {
		return true
	}
	return st.ShouldRunThrottled("email_mail_filters_store_unavailable", mailFilterAuditIntervalMin(cfg))
}

func mailFilterAuditIntervalMin(cfg *config.Config) int {
	if cfg == nil || cfg.EmailProtection.PasswordCheckIntervalMin <= 0 {
		return 1440
	}
	return cfg.EmailProtection.PasswordCheckIntervalMin
}

func mailFilterDetails(mb filterMailbox, path string, ff filterFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Mailbox: %s\nDomain: %s\nFile: %s\n", mb.String(), mb.domain, path)
	if ff.dest != "" {
		fmt.Fprintf(&b, "Destination: %s\n", ff.dest)
	}
	b.WriteString(ff.reason)
	return b.String()
}

func mailboxField(mb filterMailbox) string {
	if mb.localPart == "*" {
		return ""
	}
	return mb.String()
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h[:])
}

type mailFilterMechanism string

const (
	mailFilterMechanismExim  mailFilterMechanism = "exim"
	mailFilterMechanismSieve mailFilterMechanism = "sieve"
)

// mailFilterPending is an in-flight finding plus the fields needed for the
// corroboration passes before findings are emitted.
type mailFilterPending struct {
	finding   alert.Finding
	dest      string
	mailbox   string
	mechanism mailFilterMechanism
	// retainsLocalCopy marks an external delivery the mailbox still receives a
	// copy of, which is indistinguishable from a user-created forward.
	retainsLocalCopy          bool
	uncorroboratedCopyForward bool
}

// downgradeUncorroboratedCopyExfil lowers an exfil finding to Warning when its
// only stealth evidence is that the forward keeps a local copy. That is exactly
// what a webmail "forward and keep a copy" rule produces, so by itself it cannot
// tell an interception apart from the owner forwarding their own mail. A second
// forwarding mechanism on the same mailbox keeps it Critical, as does mail the
// mailbox never receives; cross-account reuse re-escalates separately.
func downgradeUncorroboratedCopyExfil(collected []mailFilterPending) {
	// Count only interception-shaped rules: a plain selective forwarder is
	// ordinary mail routing and cannot corroborate anything. Destinations are
	// deliberately not part of the key, because planting redundant persistence
	// is the signature even when each mechanism aims at a different drop.
	mechanisms := map[string]map[mailFilterMechanism]bool{}
	for _, p := range collected {
		if p.finding.Check != "email_filter_exfil" {
			continue
		}
		if mechanisms[p.mailbox] == nil {
			mechanisms[p.mailbox] = map[mailFilterMechanism]bool{}
		}
		mechanisms[p.mailbox][p.mechanism] = true
	}

	for i := range collected {
		p := &collected[i]
		if !p.retainsLocalCopy {
			continue
		}
		if len(mechanisms[p.mailbox]) > 1 {
			continue
		}
		p.finding.Severity = alert.Warning
		p.uncorroboratedCopyForward = true
	}
}

func applyMailFilterCorroboration(collected []mailFilterPending) {
	downgradeUncorroboratedCopyExfil(collected)
	// Campaign evidence must run last so it can re-escalate copy-forwards.
	annotateCrossAccount(collected)
	for i := range collected {
		p := &collected[i]
		if !p.uncorroboratedCopyForward || p.finding.Severity != alert.Warning {
			continue
		}
		p.finding.Details += "\nThe mailbox still receives this mail and nothing else corroborates the forward, so it is reported for review rather than as a confirmed interception. Confirm with the account owner that the forward is theirs."
	}
}

// annotateCrossAccount marks exfil findings whose external destination appears
// across two or more distinct mailboxes -- a strong campaign signal.
func annotateCrossAccount(collected []mailFilterPending) {
	byDest := map[string]map[string]bool{}
	for _, p := range collected {
		if p.finding.Check != "email_filter_exfil" || p.dest == "" {
			continue
		}
		destKey := mailFilterDestinationKey(p.dest)
		if byDest[destKey] == nil {
			byDest[destKey] = map[string]bool{}
		}
		byDest[destKey][p.mailbox] = true
	}
	for i := range collected {
		if collected[i].finding.Check != "email_filter_exfil" {
			continue
		}
		dest := collected[i].dest
		boxes := byDest[mailFilterDestinationKey(dest)]
		if len(boxes) < 2 {
			continue
		}
		others := make([]string, 0, len(boxes))
		for b := range boxes {
			if b != collected[i].mailbox {
				others = append(others, b)
			}
		}
		sort.Strings(others)
		collected[i].finding.Severity = alert.Critical
		collected[i].finding.Details += fmt.Sprintf(
			"\nCross-account: the same destination %s is used by %d mailboxes (also %s). This indicates a coordinated campaign.",
			printableMailText(dest), len(boxes), strings.Join(others, ", "))
	}
}

func mailFilterDestinationKey(dest string) string {
	localPart, domain, ok := SplitMailAddress(dest)
	if !ok {
		return dest
	}
	return localPart + "@" + domain
}

func findingsFromPending(collected []mailFilterPending) []alert.Finding {
	out := make([]alert.Finding, 0, len(collected))
	for _, p := range collected {
		out = append(out, p.finding)
	}
	return out
}
