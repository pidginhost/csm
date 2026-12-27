package checks

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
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
}

// filterRule is one branch of an Exim filter: the condition that guards it and
// the actions it performs. The unconditional top level is represented as a rule
// with an empty condition.
type filterRule struct {
	condition  string
	matchesAll bool
	actions    []filterAction
}

// filterMailbox identifies the mailbox a filter file belongs to. localPart is
// "*" for a domain-wide /etc/vfilters file.
type filterMailbox struct {
	localPart string
	domain    string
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

// tokenizeExim splits Exim filter source into tokens. Quoted strings (with \"
// and \\ escapes) become a single string token with the quotes removed;
// parentheses are standalone tokens; everything else is a bareword. Comments
// (# to end of line, outside strings) are dropped.
func tokenizeExim(s string) []eximToken {
	var toks []eximToken
	runes := []rune(s)
	i := 0
	for i < len(runes) {
		c := runes[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			i++
		case '#':
			for i < len(runes) && runes[i] != '\n' {
				i++
			}
		case '(', ')':
			toks = append(toks, eximToken{text: string(c)})
			i++
		case '"':
			i++
			var b strings.Builder
			for i < len(runes) && runes[i] != '"' {
				if runes[i] == '\\' && i+1 < len(runes) {
					i++
				}
				b.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				i++ // closing quote
			}
			toks = append(toks, eximToken{text: b.String(), str: true})
		default:
			start := i
			for i < len(runes) {
				r := runes[i]
				if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '(' || r == ')' || r == '"' || r == '#' {
					break
				}
				i++
			}
			toks = append(toks, eximToken{text: string(runes[start:i])})
		}
	}
	return toks
}

var quoteCondition = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func renderCondition(toks []eximToken) string {
	var parts []string
	for _, t := range toks {
		if t.str {
			parts = append(parts, `"`+quoteCondition.Replace(t.text)+`"`)
		} else {
			parts = append(parts, t.text)
		}
	}
	return strings.Join(parts, " ")
}

var actionVerbs = map[string]bool{
	"deliver":  true,
	"save":     true,
	"pipe":     true,
	"finish":   true,
	"mail":     true,
	"vacation": true,
}

var actionArgs = map[string]bool{
	"deliver":  true,
	"save":     true,
	"pipe":     true,
	"mail":     true,
	"vacation": true,
}

var controlWords = map[string]bool{
	"if":     true,
	"elif":   true,
	"else":   true,
	"endif":  true,
	"then":   true,
	"unseen": true,
}

type filterRuleNode struct {
	rule   filterRule
	parent *filterRuleNode
}

// Both grammars tokenize the whole script before visiting the rules.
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

// parseEximFilter parses Exim filter source into a flat list of rules, one per
// if/elif/else branch plus one for any unconditional top-level actions. Nested
// branches include ancestor actions so split deliver/save patterns still score
// as one executed branch.
func parseEximFilter(content string) ([]filterRule, error) {
	if len(content) > maxFilterScriptBytes {
		return nil, errAccountFileTooLarge
	}
	toks := tokenizeExim(content)
	budget := newFilterBudget()

	top := &filterRuleNode{rule: filterRule{matchesAll: true}}
	stack := []*filterRuleNode{top}
	rules := []*filterRuleNode{top}

	pendingUnseen := false
	i := 0
	for i < len(toks) {
		t := toks[i]
		if t.str {
			i++
			continue
		}
		kw := strings.ToLower(t.text)
		switch kw {
		case "if", "elif":
			if kw == "elif" && len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			parent := stack[len(stack)-1]
			i++
			condStart, depth := i, 0
			for i < len(toks) && !tokenIs(toks[i], "then") {
				// Each enclosing expression scans its operands again.
				if tokenIs(toks[i], "(") {
					depth++
				} else if tokenIs(toks[i], ")") && depth > 0 {
					depth--
				}
				if !budget.take(1+depth, 0) {
					return nil, errAccountFileTooLarge
				}
				i++
			}
			cond := toks[condStart:i]
			if i < len(toks) {
				i++ // consume "then"
			}
			r := &filterRuleNode{
				rule:   filterRule{condition: renderCondition(cond), matchesAll: conditionMatchesAll(cond)},
				parent: parent,
			}
			rules = append(rules, r)
			stack = append(stack, r)
			pendingUnseen = false
		case "else":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			parent := stack[len(stack)-1]
			i++
			r := &filterRuleNode{
				rule:   filterRule{condition: "else"},
				parent: parent,
			}
			rules = append(rules, r)
			stack = append(stack, r)
			pendingUnseen = false
		case "endif":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			i++
			pendingUnseen = false
		case "unseen":
			pendingUnseen = true
			i++
		default:
			if !actionVerbs[kw] {
				i++
				continue
			}
			verb := kw
			i++
			arg := ""
			if actionArgs[verb] && i < len(toks) {
				if toks[i].str || isBareActionArg(toks[i]) {
					arg = toks[i].text
					i++
				}
			}
			cur := stack[len(stack)-1]
			cur.rule.actions = append(cur.rule.actions, filterAction{verb: verb, arg: arg, unseen: pendingUnseen})
			pendingUnseen = false
		}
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
	return out, nil
}

func tokenIs(t eximToken, word string) bool {
	return !t.str && strings.EqualFold(t.text, word)
}

func isBareActionArg(t eximToken) bool {
	if t.str {
		return true
	}
	lower := strings.ToLower(t.text)
	return !controlWords[lower] && !actionVerbs[lower]
}

func flattenRuleNode(node *filterRuleNode, budget *filterBudget) (filterRule, bool) {
	var chain []*filterRuleNode
	for n := node; n != nil; n = n.parent {
		if !budget.take(1, len(n.rule.condition)) {
			return filterRule{}, false
		}
		for _, action := range n.rule.actions {
			if !budget.take(1, len(action.arg)) {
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
		out.actions = append(out.actions, r.actions...)
	}
	out.condition = strings.Join(conditions, " && ")
	return out, true
}

// conditionMatchesAll reports whether a filter condition fires on effectively
// all mail: an unconditional rule, or one that only tests that an address or
// header comparison is true for every normal email address.
func conditionMatchesAll(cond []eximToken) bool {
	return len(cond) == 0 || tokenExpressionMatchesAll(cond)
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
	v := strings.ToLower(strings.TrimSpace(value))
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

// destIsExternal reports whether an Exim deliver destination leaves the local
// mail system. Exim variables ($domain etc.) and same-domain/local-domain
// addresses are not external.
func destIsExternal(dest string, mb filterMailbox, localDomains map[string]bool) bool {
	_, dom, ok := splitDeliverDest(dest)
	if !ok {
		return false
	}
	if deliverDomainIsLocal(dom, mb, localDomains) {
		return false
	}
	return true
}

// destIsLocalSelf reports whether a deliver destination routes back into the
// local mail system (a self re-delivery that keeps a copy for the victim).
func destIsLocalSelf(dest string, mb filterMailbox, localDomains map[string]bool) bool {
	_, dom, ok := splitDeliverDest(dest)
	if !ok {
		return false
	}
	return deliverDomainIsLocal(dom, mb, localDomains)
}

func splitDeliverDest(dest string) (string, string, bool) {
	clean := strings.Trim(strings.TrimSpace(dest), `"`)
	at := strings.LastIndexByte(clean, '@')
	if at < 0 || at == len(clean)-1 {
		return "", "", false
	}
	local := strings.Trim(strings.TrimSpace(clean[:at]), `"`)
	dom := strings.ToLower(strings.Trim(strings.TrimSpace(clean[at+1:]), `"`))
	if local == "" || dom == "" {
		return "", "", false
	}
	return local, dom, true
}

func deliverDomainIsLocal(dom string, mb filterMailbox, localDomains map[string]bool) bool {
	d := strings.ToLower(strings.TrimSpace(dom))
	if d == "$domain" || d == "${domain}" {
		return true
	}
	if d == strings.ToLower(mb.domain) {
		return true
	}
	return localDomains[d]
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
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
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
			if f.kind == "exfil" && !f.retainsLocalCopy {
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
	}

	for _, r := range rules {
		var external []externalDelivery
		hasLocalCopy := false
		hasDevNull := false
		hasMatchAllDevNull := false

		for _, a := range r.actions {
			switch a.verb {
			case "deliver":
				switch {
				case destIsExternal(a.arg, mb, localDomains):
					external = append(external, externalDelivery{
						dest:              a.arg,
						unseen:            a.unseen,
						knownSuppressible: a.knownSuppressible,
						matchesAll:        a.matchesAll,
					})
				case destIsLocalSelf(a.arg, mb, localDomains):
					hasLocalCopy = true
				}
			case "save":
				if strings.TrimSpace(a.arg) == "/dev/null" {
					hasDevNull = true
					hasMatchAllDevNull = hasMatchAllDevNull || a.matchesAll
				} else {
					hasLocalCopy = true
				}
			case "pipe":
				if !isSafePipe(a.arg) {
					add(filterFinding{
						severity: alert.Critical,
						check:    "email_filter_pipe",
						kind:     "pipe",
						dest:     a.arg,
						reason:   fmt.Sprintf("filter pipes mail to a command: %s", a.arg),
					})
				}
			}
		}

		if len(external) > 0 {
			for _, delivery := range external {
				matchesAll := r.matchesAll || delivery.matchesAll
				stealth := hasLocalCopy || hasDevNull || matchesAll || delivery.unseen
				// An explicit local delivery still happens alongside /dev/null.
				// Only an implicit keep created by unseen/:copy is canceled by a
				// destructive action in the same rule.
				retainsLocalCopy := hasLocalCopy || (delivery.unseen && !hasDevNull)
				knownAllowed := !stealth || (delivery.knownSuppressible && !hasDevNull)
				if knownAllowed && IsKnownForwarder(mb.localPart, mb.domain, delivery.dest, known) {
					continue
				}
				if stealth {
					add(filterFinding{
						severity:         alert.Critical,
						check:            "email_filter_exfil",
						kind:             "exfil",
						dest:             delivery.dest,
						reason:           stealthReason(retainsLocalCopy, hasDevNull, matchesAll),
						retainsLocalCopy: retainsLocalCopy,
					})
				} else {
					add(filterFinding{
						severity:  alert.High,
						check:     "email_filter_forwarder",
						kind:      "forwarder",
						dest:      delivery.dest,
						reason:    "filter forwards mail to an external address",
						onlyIfNew: true,
					})
				}
			}
			continue
		}

		if hasDevNull && (r.matchesAll || hasMatchAllDevNull) {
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
	parts := strings.Split(path, "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == "etc" && parts[i+1] != "" && parts[i+2] != "" {
			return filterMailbox{localPart: parts[i+2], domain: parts[i+1]}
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
			rules, err = parseEximFilter(string(data))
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
			dest:             ff.dest,
			mailbox:          mb.String(),
			mechanism:        mechanism,
			retainsLocalCopy: ff.retainsLocalCopy,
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
			dest, len(boxes), strings.Join(others, ", "))
	}
}

func mailFilterDestinationKey(dest string) string {
	localPart, domain, ok := splitDeliverDest(dest)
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
