package checks

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tdewolff/parse/v2"
	cssparser "github.com/tdewolff/parse/v2/css"
	"golang.org/x/net/html"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

// Hidden-container link injection stored in the database.
//
// The kit wraps outbound links in a container the reader never sees -- an
// absolutely positioned block pushed thousands of pixels off the canvas, a
// text-indent far outside the viewport, or a display:none wrapper -- so a
// visitor sees an ordinary page while crawlers follow the links. CSM already
// ships file-side rules for this shape, but these injections live in
// post_content and option rows, where no file scanner ever looks.
//
// A hidden container on its own is ordinary: themes hide screen-reader text,
// mobile menus and collapsed panels. What has no benign reading is a hidden
// container wrapping links to somebody else's domain.

const (
	// maxHiddenLinkRows bounds the rows pulled per table.
	maxHiddenLinkRows = 200
	// maxHiddenLinkValueBytes bounds one row's markup. Injected blocks sit at
	// the top or bottom of the content, so half is read from each end rather
	// than letting padding at the front hide a trailing block.
	maxHiddenLinkValueBytes  = 128 * 1024
	maxHiddenLinkSampleBytes = maxHiddenLinkValueBytes / 2
	// maxHiddenLinkSiteURLBytes prevents a poisoned site address from making
	// the otherwise bounded candidate query return an attacker-sized value.
	maxHiddenLinkSiteURLBytes = 4 * 1024
	// A value above maxHiddenLinkValueBytes is read whole, one at a time.
	// maxHiddenLinkFullBytes bounds one such value and maxHiddenLinkFullTotal
	// all of them in one table, because each scan transfers them again.
	maxHiddenLinkFullBytes = 8 << 20
	maxHiddenLinkFullTotal = 2 * maxHiddenLinkFullBytes
	maxHiddenLinkLargeRows = maxHiddenLinkFullTotal / maxHiddenLinkValueBytes
	// maxHiddenLinkNodes bounds one row's parsed markup. The walk is iterative
	// so nesting cannot exhaust the stack, but a hostile row must not be able
	// to spend unbounded time either. Dense ordinary markup of the largest
	// value read stays below it. maxHiddenLinkDepth bounds the memory spent on
	// elements left open.
	maxHiddenLinkNodes = 1000000
	maxHiddenLinkDepth = 200000
	// maxHiddenLinkHostsShown bounds the hosts named in the finding.
	maxHiddenLinkHostsShown = 12
	// maxHiddenLinkRowsShown bounds the rows named in the finding.
	maxHiddenLinkRowsShown = 10
	// offScreenPixels is how far outside the canvas an offset must sit before
	// it is cloaking rather than layout. Real layouts nudge elements by a few
	// pixels; the kits observed used four- and five-digit offsets.
	offScreenPixels = 1000
	// Font-relative offsets reach the same distance with smaller numbers. The
	// threshold remains high enough to exclude ordinary indentation.
	offScreenFontUnits = 100
)

// hiddenLinkCandidateCondition selects rows whose sampled markup may hide a
// link. The Go parser joins the samples when they cover the whole value, so
// SQL must examine that value together too. Larger values use separate end
// windows. Character windows cover every sampled byte, with bounded work.
//
// commented adds matching for declarations split by CSS comments. That can
// exhaust the server's regex work limit on dense content. The selection
// without it stays well inside that limit for a sampled window, so callers
// retry without it after a regex timeout.
func hiddenLinkCandidateCondition(column string, commented bool) string {
	head := fmt.Sprintf("LEFT(%s, CASE WHEN OCTET_LENGTH(%s) <= %d THEN %d ELSE %d END)",
		column, column, maxHiddenLinkValueBytes, maxHiddenLinkValueBytes, maxHiddenLinkSampleBytes)
	return fmt.Sprintf("(%s OR (OCTET_LENGTH(%s) > %d AND %s))",
		hiddenLinkWindowCondition(head, commented), column, maxHiddenLinkValueBytes,
		hiddenLinkWindowCondition(fmt.Sprintf("RIGHT(%s, %d)", column, maxHiddenLinkSampleBytes), commented))
}

// hiddenLinkPlainDeclarations are the declaration prefixes the parser can
// hide or move off-screen, after whitespace and calc( are removed. Longer
// property names such as margin-left end in one of these.
var hiddenLinkPlainDeclarations = []string{
	"display:none", "visibility:hidden", "visibility:collapse",
	"opacity:0", "opacity:+0", "opacity:.0", "opacity:+.0", "opacity:-",
	"text-indent:-", "left:-", "top:-", "right:-", "bottom:-",
}

// hiddenLinkRegexPattern is matched against the reversed, normalized window.
// Encodings there are backslashes, and each plain declaration has become
// style= followed by a backslash. From each backslash the pattern searches
// back to style=, stopping at the preceding tag delimiter or backslash, so no
// stretch of text is traversed twice and encoded page text outside a style
// attribute is not selected. A single alternative keeps the cost of each
// backslash low enough for dense content.
func hiddenLinkRegexPattern() string {
	return `\\[^>\\]*=elyts`
}

// hiddenLinkCommentPattern reads the unmodified ASCII-converted window.
// Removing whitespace or calc( inside a comment can manufacture a closing
// delimiter and lose a declaration that the CSS parser recognizes as hidden.
func hiddenLinkCommentPattern() string {
	// Reverse the whole comment grammar: a comment can contain /*, so its
	// reversed body can contain */. A comment fallback must keep the
	// declaration's tokens adjacent, or a visible declaration could join
	// unrelated page text and exhaust the candidate limit.
	// ASCII conversion maps Unicode whitespace to ?, without joining comment
	// body characters. Keep gaps outside the comment repetition unambiguous.
	space := `[[:space:]?]*`
	gap := space + `(/[*]+([^*]*[^*/][*]+)*[^*]*[*]/` + space + `)*`
	return strings.Join([]string{
		"enon" + gap + ":" + gap + "yalpsid",
		"(neddih|espalloc)" + gap + ":" + gap + "ytilibisiv",
		// Positive values with negative exponents can underflow to zero.
		"(-|0[.]?[+]?|-e[0-9_.]+[+]?)" + gap + ":" + gap + "yticapo",
		"-" + gap + "([(]" + gap + "clac" + gap + ")?:" + gap + "(tnedni-txet|tfel|pot|thgir|mottob)",
	}, "|")
}

// hiddenLinkWindowCondition selects one sample window. Literal replacements
// do the bulk of the work because they carry no regex budget. The chain is
// written in both branches of one CASE, so the server evaluates it once.
func hiddenLinkWindowCondition(window string, commented bool) string {
	ascii := func(code int) string { return fmt.Sprintf("CHAR(%d USING ascii)", code) }
	lower := "CAST(LOWER(" + window + ") AS BINARY)"
	// Conversion turns every other character into a question mark. Removing
	// those and ASCII whitespace joins each declaration's tokens; the value
	// parser trims Unicode whitespace, so every parsed form stays adjacent.
	normalized := "CONVERT(LOWER(" + window + ") USING ascii)"
	for _, code := range []int{'\t', '\n', '\v', '\f', '\r', ' ', '?'} {
		normalized = fmt.Sprintf("REPLACE(%s, %s, '')", normalized, ascii(code))
	}
	normalized = fmt.Sprintf("REPLACE(%s, 'calc(', '')", normalized)
	// A plain declaration becomes a match the regex finds without searching.
	matched := "CONCAT('style=', " + ascii(92) + ")"
	for _, declaration := range hiddenLinkPlainDeclarations {
		normalized = fmt.Sprintf("REPLACE(%s, '%s', %s)", normalized, declaration, matched)
	}
	// Numeric entities only need their first digit, as in the old prefix match.
	normalized = fmt.Sprintf("REPLACE(REPLACE(%s, '&#x', '&#'), '&colon', %s)", normalized, ascii(92))
	for _, digit := range "0123456789abcdef" {
		normalized = fmt.Sprintf("REPLACE(%s, '&#%c', %s)", normalized, digit, ascii(92))
	}

	// Only rows carrying an encoding or comment need a regex. Hex literals
	// and CHAR keep backslashes independent of SQL escape modes.
	encoded := fmt.Sprintf("LOCATE('&#', %[1]s) > 0 OR LOCATE('&colon', %[1]s) > 0 OR LOCATE(CHAR(92), %[1]s) > 0", lower)
	pattern := fmt.Sprintf("CONVERT(0x%x USING ascii)", hiddenLinkRegexPattern())
	selection := fmt.Sprintf("(CASE WHEN %s THEN REVERSE(%s) REGEXP %s ELSE LOCATE(%s, %s) > 0 END)",
		encoded, normalized, pattern, ascii(92), normalized)
	if commented {
		selection = fmt.Sprintf("(CASE WHEN %s THEN 1 WHEN LOCATE('/*', %s) > 0 "+
			"THEN REVERSE(CONVERT(LOWER(%s) USING ascii)) REGEXP CONVERT(0x%x USING ascii) ELSE 0 END)",
			selection, lower, window, hiddenLinkCommentPattern())
	}
	return fmt.Sprintf("(LOCATE('style', %s) > 0 AND %s)", lower, selection)
}

// hiddenLinkHit is what one row's markup revealed.
type hiddenLinkHit struct {
	// offScreen records the strong signal: a container moved outside the
	// canvas. Nothing legitimate positions readable content there.
	offScreen bool
	// hosts are the distinct off-site hosts linked from inside hidden
	// containers, sorted.
	hosts []string
	// domains are the distinct registrable domains behind hosts. Severity is
	// based on these so subdomains of one target do not look like a link farm.
	domains []string
	// multiDomain records that one hidden container, rather than merely one
	// database row, links to at least two registrable domains.
	multiDomain bool
	// spammy records gambling or pharmacy vocabulary in the hidden anchors.
	spammy bool
	// truncated records markup past a parser limit, which was not examined.
	truncated bool
}

// hiddenLinkLargeCondition selects values too large for the sampled windows
// that could hold a hidden link anywhere. A link needs an href and hiding it
// needs a style, and HTML cannot encode either attribute name.
func hiddenLinkLargeCondition(column string) string {
	return fmt.Sprintf("OCTET_LENGTH(%[1]s) > %[2]d AND "+
		"LOCATE('href', CAST(LOWER(%[1]s) AS BINARY)) > 0 AND LOCATE('style', CAST(LOWER(%[1]s) AS BINARY)) > 0",
		column, maxHiddenLinkValueBytes)
}

// hiddenLinkRowCondition selects the rows whose samples are worth parsing. A
// large value without any link would only spend the budget for full reads.
func hiddenLinkRowCondition(column string, commented bool) string {
	return fmt.Sprintf("(OCTET_LENGTH(%s) <= %d OR (%s)) AND %s",
		column, maxHiddenLinkValueBytes, hiddenLinkLargeCondition(column), hiddenLinkCandidateCondition(column, commented))
}

// hiddenOffsiteLinks reports the off-site hosts linked from inside a container
// the page hides from readers. siteHost is the site's own address; links back
// to it are ordinary navigation whatever their styling.
//
// This tokenizes rather than building a tree. x/net/html refuses markup nested
// deeper than 512 elements, and returning nothing for those rows would hand
// every kit a one-line evasion. The tokenizer has no depth limit, and tracking
// open elements on an explicit heap stack keeps attacker-controlled nesting off
// the goroutine stack, where an overflow is fatal and unrecoverable.
func hiddenOffsiteLinks(markup, siteHost string) hiddenLinkHit {
	return hiddenOffsiteLinksForSites(markup, []string{siteHost})
}

func hiddenOffsiteLinksForSites(markup string, siteHosts []string) hiddenLinkHit {
	siteDomains := make(map[string]bool, len(siteHosts))
	for _, host := range siteHosts {
		if domain := registrableDomain(host); domain != "" {
			siteDomains[domain] = true
		}
	}
	if len(siteDomains) == 0 {
		return hiddenLinkHit{}
	}

	type openElement struct {
		name             string
		hidden           bool
		hiddenGroup      int
		visibilityHidden bool
		visibilityGroup  int
		offScreen        bool
	}
	var stack []openElement
	// open counts the stacked names, so an end tag without a match does not
	// search the whole stack.
	open := make(map[string]int)
	inherited := func() openElement {
		if len(stack) == 0 {
			return openElement{}
		}
		return stack[len(stack)-1]
	}

	var hit hiddenLinkHit
	seenHosts := make(map[string]bool)
	seenDomains := make(map[string]bool)
	nextHiddenGroup := 1
	groupDomains := make(map[int]map[string]bool)
	newHiddenGroup := func() int {
		group := nextHiddenGroup
		nextHiddenGroup++
		return group
	}
	recordGroupDomain := func(group int, domain string) {
		if group == 0 {
			return
		}
		domains := groupDomains[group]
		if domains == nil {
			domains = make(map[string]bool)
			groupDomains[group] = domains
		}
		domains[domain] = true
		if len(domains) >= 2 {
			hit.multiDomain = true
		}
	}
	// anchorHost is the host of the hidden anchor currently open, so its link
	// text can be graded when the anchor closes.
	anchorHost, anchorText := "", strings.Builder{}
	anchorDepth := -1
	closeAnchor := func() {
		if anchorHost == "" {
			return
		}
		if termNameSpamVocabulary.MatchString(anchorText.String()) || termNameSpamVocabulary.MatchString(anchorHost) {
			hit.spammy = true
		}
		anchorHost, anchorText = "", strings.Builder{}
		anchorDepth = -1
	}
	popOpenElement := func(name string) {
		if open[name] == 0 {
			return
		}
		for i := len(stack) - 1; i >= 0; i-- {
			open[stack[i].name]--
			if stack[i].name != name {
				continue
			}
			if anchorDepth >= i {
				closeAnchor()
			}
			stack = stack[:i]
			return
		}
	}

	z := html.NewTokenizer(strings.NewReader(markup))
	for tokens := 0; tokens < maxHiddenLinkNodes && len(stack) < maxHiddenLinkDepth; tokens++ {
		switch z.Next() {
		case html.ErrorToken:
			closeAnchor()
			sort.Strings(hit.hosts)
			sort.Strings(hit.domains)
			return hit
		case html.TextToken:
			if anchorHost != "" && anchorText.Len() < 512 &&
				(len(stack) == 0 || !rawTextHTMLElements[stack[len(stack)-1].name]) {
				text := z.Text()
				remaining := 512 - anchorText.Len()
				if len(text) > remaining {
					text = text[:remaining]
				}
				anchorText.Write(text)
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, style, href := tokenAttrs(z)
			if name == "a" {
				popOpenElement("a")
				closeAnchor()
			}
			state := inherited()
			if style != "" {
				styleState := parseHiddenCSSState(style)
				if styleState.hidden {
					if !state.hidden {
						state.hiddenGroup = newHiddenGroup()
					}
					state.hidden = true
				}
				if styleState.visibilitySet {
					if styleState.visibilityHidden {
						if !state.visibilityHidden {
							state.visibilityGroup = newHiddenGroup()
						}
					} else {
						state.visibilityGroup = 0
					}
					state.visibilityHidden = styleState.visibilityHidden
				}
				if styleState.offScreen {
					state.offScreen = true
				}
			}
			if name == "a" && (state.hidden || state.visibilityHidden) && href != "" {
				if host, ok := absoluteLinkHost(href); ok {
					domain := registrableDomain(host)
					if domain != "" && !siteDomains[domain] {
						if !seenHosts[host] {
							seenHosts[host] = true
							hit.hosts = append(hit.hosts, host)
						}
						if !seenDomains[domain] {
							seenDomains[domain] = true
							hit.domains = append(hit.domains, domain)
						}
						recordGroupDomain(state.hiddenGroup, domain)
						recordGroupDomain(state.visibilityGroup, domain)
						if state.offScreen {
							hit.offScreen = true
						}
						anchorHost = host
						anchorDepth = len(stack)
					}
				}
			}
			if !voidHTMLElements[name] {
				state.name = name
				stack = append(stack, state)
				open[name]++
			}
		case html.EndTagToken:
			name, _, _ := tokenAttrs(z)
			// Unclosed tags are ordinary in real content, so pop back to the
			// nearest matching element rather than assuming balance.
			popOpenElement(name)
			if name == "a" {
				closeAnchor()
			}
		}
	}
	closeAnchor()
	hit.truncated = true
	sort.Strings(hit.hosts)
	sort.Strings(hit.domains)
	return hit
}

// voidHTMLElements never have an end tag, so they must not be pushed onto the
// open-element stack.
var voidHTMLElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

var rawTextHTMLElements = map[string]bool{
	"script": true, "style": true, "textarea": true, "title": true,
}

// tokenAttrs returns the current token's lowercased tag name plus the two
// attributes this check reads.
func tokenAttrs(z *html.Tokenizer) (name, style, href string) {
	raw, hasAttr := z.TagName()
	name = strings.ToLower(string(raw))
	for hasAttr {
		var key, val []byte
		key, val, hasAttr = z.TagAttr()
		switch strings.ToLower(string(key)) {
		case "style":
			style = string(val)
		case "href":
			href = strings.TrimSpace(string(val))
		}
	}
	return name, style, href
}

// absoluteLinkHost returns the host of a link that leaves the current page. A
// relative link cannot leave the site and is not one.
func absoluteLinkHost(href string) (string, bool) {
	parsed, err := url.Parse(href)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "":
		return normalizeHost(parsed.Hostname()), true
	default:
		return "", false
	}
}

// registrableDomain canonicalizes a host to the public suffix plus one. IP and
// single-label hosts remain their own identity so sites served on either can
// still distinguish their own links from external ones.
func registrableDomain(host string) string {
	host = normalizeHost(host)
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return domain
}

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return ""
	}
	return strings.ToLower(ascii)
}

type cssDeclaration struct {
	value     string
	important bool
}

type hiddenCSSState struct {
	hidden           bool
	visibilitySet    bool
	visibilityHidden bool
	offScreen        bool
}

func parseHiddenCSSState(declarations string) hiddenCSSState {
	effective := make(map[string]cssDeclaration)
	parser := cssparser.NewParser(parse.NewInputString(declarations), true)
	for {
		grammar, _, propertyBytes := parser.Next()
		if grammar == cssparser.ErrorGrammar {
			break
		}
		if grammar != cssparser.DeclarationGrammar {
			continue
		}
		property := strings.ToLower(cssUnescape(string(propertyBytes)))
		var rawValue strings.Builder
		for _, token := range parser.Values() {
			rawValue.Write(token.Data)
		}
		value, important := cssDeclarationValue(strings.ToLower(cssUnescape(rawValue.String())))
		previous, exists := effective[property]
		if exists && previous.important && !important {
			continue
		}
		effective[property] = cssDeclaration{value: value, important: important}
	}

	var state hiddenCSSState
	if declaration, ok := effective["display"]; ok && declaration.value == "none" {
		state.hidden = true
	}
	if declaration, ok := effective["visibility"]; ok {
		switch declaration.value {
		case "hidden", "collapse":
			state.visibilitySet = true
			state.visibilityHidden = true
		case "visible", "initial":
			state.visibilitySet = true
		}
	}
	if declaration, ok := effective["opacity"]; ok && cssOpacityIsHidden(declaration.value) {
		state.hidden = true
	}
	for _, property := range []string{
		"text-indent", "left", "top", "right", "bottom", "margin-left", "margin-top",
	} {
		if declaration, ok := effective[property]; ok && cssLengthIsOffScreen(declaration.value) {
			state.hidden = true
			state.offScreen = true
			break
		}
	}
	return state
}

func cssUnescape(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			out.WriteByte(value[i])
			continue
		}
		i++
		if i >= len(value) {
			break
		}
		if isCSSHex(value[i]) {
			codePoint := uint32(0)
			digits := 0
			for i < len(value) && digits < 6 && isCSSHex(value[i]) {
				codePoint = codePoint*16 + uint32(cssHexValue(value[i]))
				i++
				digits++
			}
			if codePoint == 0 || codePoint > utf8.MaxRune || 0xD800 <= codePoint && codePoint <= 0xDFFF {
				out.WriteRune(utf8.RuneError)
			} else {
				out.WriteRune(rune(codePoint))
			}
			if i < len(value) && isCSSWhitespace(value[i]) {
				if value[i] == '\r' && i+1 < len(value) && value[i+1] == '\n' {
					i++
				}
			} else {
				i--
			}
			continue
		}
		if value[i] == '\r' && i+1 < len(value) && value[i+1] == '\n' {
			i++
			continue
		}
		if value[i] == '\n' || value[i] == '\r' || value[i] == '\f' {
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		out.WriteRune(r)
		i += size - 1
	}
	return out.String()
}

func isCSSHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func cssHexValue(value byte) byte {
	switch {
	case value >= '0' && value <= '9':
		return value - '0'
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10
	default:
		return value - 'A' + 10
	}
}

func isCSSWhitespace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\n' || value == '\r' || value == '\f'
}

func cssOpacityIsHidden(value string) bool {
	value = strings.TrimSpace(value)
	value = strings.TrimSpace(strings.TrimSuffix(value, "%"))
	number, err := strconv.ParseFloat(value, 64)
	return err == nil && number <= 0 || math.IsInf(number, -1)
}

func cssDeclarationValue(value string) (string, bool) {
	value = strings.TrimSpace(value)
	marker := strings.LastIndexByte(value, '!')
	if marker < 0 || strings.TrimSpace(value[marker+1:]) != "important" {
		return value, false
	}
	return strings.TrimSpace(value[:marker]), true
}

func cssLengthIsOffScreen(value string) bool {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "calc(") && strings.HasSuffix(value, ")") {
		value = strings.TrimSpace(value[len("calc(") : len(value)-1])
	}

	unit := ""
	for _, candidate := range []string{"vmin", "vmax", "rem", "px", "em", "vw", "vh", "%"} {
		if strings.HasSuffix(value, candidate) {
			unit = candidate
			value = strings.TrimSpace(strings.TrimSuffix(value, candidate))
			break
		}
	}
	number, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return math.IsInf(number, -1)
	}

	threshold := float64(offScreenPixels)
	if unit == "em" || unit == "rem" {
		threshold = offScreenFontUnits
	}
	return number <= -threshold
}

// hiddenLinkRow is one database row that carried a hidden link block.
type hiddenLinkRow struct {
	label string
	hit   hiddenLinkHit
}

// checkWPHiddenLinks reports link blocks the page hides from its readers.
func checkWPHiddenLinks(user string, creds wpDBCreds, prefix string) []alert.Finding {
	siteHosts, optionRows := hiddenLinkOptionRows(creds, prefix)
	if len(siteHosts) == 0 {
		// Every absolute link would look external. Report nothing rather than
		// flood, and let the incomplete marker say why.
		markCheckIncomplete(creds.queryCtx, "db_content")
		return nil
	}

	rows := make([]hiddenLinkRow, 0, len(optionRows))
	inspect := func(kind string, row hiddenLinkSource) {
		hit := hiddenOffsiteLinkSamples(row, siteHosts)
		if hit.truncated {
			markCheckIncomplete(creds.queryCtx, "db_content")
		}
		if len(hit.hosts) > 0 {
			rows = append(rows, hiddenLinkRow{label: kind + " " + strconv.Quote(row.label), hit: hit})
		}
	}
	for _, row := range optionRows {
		inspect("option", row)
	}
	for _, row := range hiddenLinkPostRows(creds, prefix) {
		inspect("post", row)
	}
	return buildHiddenLinkFindings(user, creds, prefix, rows)
}

type hiddenLinkSource struct {
	label      string
	markup     string
	tailMarkup string
	valueBytes int
}

// hiddenLinkLargeRows replaces the samples of large values with the whole
// value. A value it cannot read keeps its samples and leaves the scan
// incomplete.
type hiddenLinkLargeRows struct {
	creds  wpDBCreds
	table  string
	column string
	budget int
	seen   map[string]bool
}

func newHiddenLinkLargeRows(creds wpDBCreds, table, column string) *hiddenLinkLargeRows {
	return &hiddenLinkLargeRows{creds: creds, table: table, column: column, budget: maxHiddenLinkFullTotal, seen: make(map[string]bool)}
}

// read returns source with its whole value. where selects the row by its key.
// A row the candidate query returned twice reports false the second time.
func (l *hiddenLinkLargeRows) read(source hiddenLinkSource, where string) (hiddenLinkSource, bool) {
	if l.seen[where] {
		return source, false
	}
	l.seen[where] = true
	if source.valueBytes <= maxHiddenLinkFullBytes && source.valueBytes <= l.budget {
		l.budget -= source.valueBytes
		rows := runMySQLQuery(l.creds, fmt.Sprintf(
			"SELECT OCTET_LENGTH(%[1]s), CAST(%[1]s AS BINARY), 'full' FROM %[2]s WHERE %[3]s AND OCTET_LENGTH(%[1]s) <= %[4]d LIMIT 1",
			l.column, l.table, where, source.valueBytes))
		if len(rows) == 1 {
			parts := strings.SplitN(rows[0], "\t", 3)
			if len(parts) == 3 {
				value := mysqlclient.BatchUnescape(parts[1])
				if size, err := strconv.Atoi(parts[0]); err == nil && size == len(value) {
					source.markup, source.tailMarkup, source.valueBytes = value, "", size
					return source, true
				}
			}
		}
	}
	markCheckIncomplete(l.creds.queryCtx, "db_content")
	return source, true
}

func hiddenOffsiteLinkSamples(source hiddenLinkSource, siteHosts []string) hiddenLinkHit {
	if source.valueBytes > 0 && source.valueBytes <= maxHiddenLinkValueBytes && source.tailMarkup != "" {
		overlap := len(source.markup) + len(source.tailMarkup) - source.valueBytes
		if overlap >= 0 && overlap <= len(source.markup) && overlap <= len(source.tailMarkup) &&
			source.markup[len(source.markup)-overlap:] == source.tailMarkup[:overlap] {
			source.markup += source.tailMarkup[overlap:]
			source.tailMarkup = ""
		}
	}
	// Treat the two samples as separate fragments. Concatenating them could
	// carry an unclosed hidden container across the omitted middle and turn a
	// visible trailing link into a false positive.
	hit := hiddenOffsiteLinksForSites(source.markup, siteHosts)
	if source.tailMarkup == "" || source.tailMarkup == source.markup {
		return hit
	}
	return mergeHiddenLinkHits(hit, hiddenOffsiteLinksForSites(source.tailMarkup, siteHosts))
}

func mergeHiddenLinkHits(left, right hiddenLinkHit) hiddenLinkHit {
	merged := hiddenLinkHit{
		offScreen:   left.offScreen || right.offScreen,
		multiDomain: left.multiDomain || right.multiDomain,
		spammy:      left.spammy || right.spammy,
		truncated:   left.truncated || right.truncated,
	}
	for _, values := range [][]string{left.hosts, right.hosts} {
		for _, value := range values {
			if len(merged.hosts) == 0 || merged.hosts[len(merged.hosts)-1] != value {
				merged.hosts = append(merged.hosts, value)
			}
		}
	}
	for _, values := range [][]string{left.domains, right.domains} {
		for _, value := range values {
			if len(merged.domains) == 0 || merged.domains[len(merged.domains)-1] != value {
				merged.domains = append(merged.domains, value)
			}
		}
	}
	sort.Strings(merged.hosts)
	merged.hosts = compactSortedStrings(merged.hosts)
	sort.Strings(merged.domains)
	merged.domains = compactSortedStrings(merged.domains)
	return merged
}

func compactSortedStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

// runHiddenLinkCandidateQuery runs the statement built around a candidate
// condition. A regex timeout stops only commented-style matching: the failure
// stays recorded, so coverage remains incomplete, and the retry keeps plain
// and encoded styles covered.
func runHiddenLinkCandidateQuery(creds wpDBCreds, query func(commented bool) string) []string {
	timeouts := creds.queryState.regexTimeoutCount()
	rows := runMySQLQuery(creds, query(true))
	if creds.queryState.regexTimeoutCount() == timeouts {
		return rows
	}
	return runMySQLQuery(creds, query(false))
}

// hiddenLinkOptionRows reads the site address and the option rows worth
// parsing in one round trip.
func hiddenLinkOptionRows(creds wpDBCreds, prefix string) ([]string, []hiddenLinkSource) {
	query := func(commented bool) string {
		return fmt.Sprintf(
			"(SELECT 'site' AS kind, option_name, LEFT(CAST(option_value AS BINARY), %d), "+
				"'', OCTET_LENGTH(option_value), 'site' FROM %soptions "+
				"WHERE option_name IN ('siteurl', 'home') LIMIT 4) UNION ALL "+
				"(SELECT 'opt', option_name, LEFT(CAST(option_value AS BINARY), %d), "+
				"RIGHT(CAST(option_value AS BINARY), %d), OCTET_LENGTH(option_value), 'opt' FROM %soptions "+
				"WHERE %s LIMIT %d) UNION ALL "+
				"(SELECT 'big', option_name, '', '', OCTET_LENGTH(option_value), 'big' FROM %soptions "+
				"WHERE %s LIMIT %d)",
			maxHiddenLinkSiteURLBytes, prefix, maxHiddenLinkSampleBytes, maxHiddenLinkSampleBytes, prefix,
			hiddenLinkRowCondition("option_value", commented), maxHiddenLinkRows+1,
			prefix, hiddenLinkLargeCondition("option_value"), maxHiddenLinkLargeRows+1)
	}
	large := newHiddenLinkLargeRows(creds, prefix+"options", "option_value")

	var siteHosts []string
	seenSiteHosts := make(map[string]bool)
	var out []hiddenLinkSource
	rows := runHiddenLinkCandidateQuery(creds, query)
	optionRowsSeen, largeRowsSeen := 0, 0
	truncated := false
	for _, line := range rows {
		// Column separators are literal tabs while tabs and newlines inside a
		// value remain batch escapes. Split that transport form before decoding
		// individual columns or an embedded tab becomes indistinguishable from
		// a separator.
		parts := strings.SplitN(strings.TrimRight(line, "\r\n"), "\t", 6)
		if len(parts) != 6 {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		kind := strings.TrimSpace(parts[0])
		if kind == "big" {
			largeRowsSeen++
			if largeRowsSeen > maxHiddenLinkLargeRows {
				markCheckIncomplete(creds.queryCtx, "db_content")
				continue
			}
		} else if kind != "site" {
			optionRowsSeen++
			if optionRowsSeen > maxHiddenLinkRows {
				if !truncated {
					markCheckIncomplete(creds.queryCtx, "db_content")
					truncated = true
				}
				continue
			}
		}
		name := strings.TrimSpace(mysqlclient.BatchUnescape(parts[1]))
		encodedValue := parts[2]
		value := mysqlclient.BatchUnescape(encodedValue)
		valueBytes, err := strconv.Atoi(strings.TrimSpace(parts[4]))
		if err != nil || valueBytes < 0 {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		if kind == "site" {
			if valueBytes > maxHiddenLinkSiteURLBytes || len(value) != valueBytes {
				markCheckIncomplete(creds.queryCtx, "db_content")
				continue
			}
			if reason, _ := siteURLPoisonReason(encodedValue); reason != "" {
				continue
			}
			if parsed, err := url.Parse(strings.TrimSpace(value)); err == nil {
				host := normalizeHost(parsed.Hostname())
				if registrableDomain(host) != "" && !seenSiteHosts[host] {
					seenSiteHosts[host] = true
					siteHosts = append(siteHosts, host)
				}
			}
			continue
		}
		tailMarkup := mysqlclient.BatchUnescape(parts[3])
		source := hiddenLinkSource{label: name, markup: value, tailMarkup: tailMarkup, valueBytes: valueBytes}
		where := fmt.Sprintf("option_name = _utf8mb4 X'%x'", mysqlclient.BatchUnescape(parts[1]))
		if kind == "big" {
			if whole, ok := large.read(source, where); ok {
				out = append(out, whole)
			}
			continue
		}
		expectedSampleBytes := valueBytes
		if expectedSampleBytes > maxHiddenLinkSampleBytes {
			expectedSampleBytes = maxHiddenLinkSampleBytes
		}
		if len(value) != expectedSampleBytes || len(tailMarkup) != expectedSampleBytes {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		if valueBytes > maxHiddenLinkValueBytes {
			source, _ = large.read(source, where)
		}
		out = append(out, source)
	}
	return siteHosts, out
}

func hiddenLinkPostRows(creds wpDBCreds, prefix string) []hiddenLinkSource {
	query := func(commented bool) string {
		return fmt.Sprintf(
			"(SELECT ID, LEFT(CAST(post_content AS BINARY), %d), "+
				"RIGHT(CAST(post_content AS BINARY), %d), OCTET_LENGTH(post_content), 'post' "+
				"FROM %sposts WHERE post_status = 'publish' "+
				"AND post_type NOT IN (%s) AND %s LIMIT %d) UNION ALL "+
				"(SELECT ID, '', '', OCTET_LENGTH(post_content), 'big' "+
				"FROM %sposts WHERE post_status = 'publish' "+
				"AND post_type NOT IN (%s) AND %s LIMIT %d)",
			maxHiddenLinkSampleBytes, maxHiddenLinkSampleBytes, prefix,
			nonScannablePostTypesSQLList(), hiddenLinkRowCondition("post_content", commented), maxHiddenLinkRows+1,
			prefix, nonScannablePostTypesSQLList(), hiddenLinkLargeCondition("post_content"), maxHiddenLinkLargeRows+1)
	}

	rows := runHiddenLinkCandidateQuery(creds, query)
	large := newHiddenLinkLargeRows(creds, prefix+"posts", "post_content")
	sampledRows, largeRows := 0, 0
	out := make([]hiddenLinkSource, 0, len(rows))
	for _, line := range rows {
		parts := strings.SplitN(strings.TrimRight(line, "\r\n"), "\t", 5)
		if len(parts) != 5 {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		big := parts[4] == "big"
		seen, limit := &sampledRows, maxHiddenLinkRows
		if big {
			seen, limit = &largeRows, maxHiddenLinkLargeRows
		}
		*seen++
		if *seen > limit {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		markup := mysqlclient.BatchUnescape(parts[1])
		tailMarkup := mysqlclient.BatchUnescape(parts[2])
		valueBytes, err := strconv.Atoi(strings.TrimSpace(parts[3]))
		if err != nil || valueBytes < 0 {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		source := hiddenLinkSource{
			label:      strings.TrimSpace(mysqlclient.BatchUnescape(parts[0])),
			markup:     markup,
			tailMarkup: tailMarkup,
			valueBytes: valueBytes,
		}
		if big || valueBytes > maxHiddenLinkValueBytes {
			if _, err = strconv.ParseUint(source.label, 10, 64); err != nil {
				markCheckIncomplete(creds.queryCtx, "db_content")
				continue
			}
		}
		where := "ID = " + source.label
		if big {
			if whole, ok := large.read(source, where); ok {
				out = append(out, whole)
			}
			continue
		}
		expectedSampleBytes := valueBytes
		if expectedSampleBytes > maxHiddenLinkSampleBytes {
			expectedSampleBytes = maxHiddenLinkSampleBytes
		}
		if len(markup) != expectedSampleBytes || len(tailMarkup) != expectedSampleBytes {
			markCheckIncomplete(creds.queryCtx, "db_content")
			continue
		}
		if valueBytes > maxHiddenLinkValueBytes {
			source, _ = large.read(source, where)
		}
		out = append(out, source)
	}
	return out
}

// buildHiddenLinkFindings grades the rows. An off-canvas container has no
// benign reading and is reported on its own. display:none does have one --
// themes hide panels that link out -- so it is reported only once the block
// points at several unrelated domains or carries spam vocabulary.
func buildHiddenLinkFindings(user string, creds wpDBCreds, prefix string, rows []hiddenLinkRow) []alert.Finding {
	var reported []hiddenLinkRow
	offScreen := false
	hosts := make(map[string]bool)
	domains := make(map[string]bool)
	for _, row := range rows {
		if !row.hit.offScreen && !row.hit.multiDomain && !row.hit.spammy {
			continue
		}
		reported = append(reported, row)
		if row.hit.offScreen {
			offScreen = true
		}
		for _, host := range row.hit.hosts {
			hosts[host] = true
		}
		for _, domain := range row.hit.domains {
			domains[domain] = true
		}
	}
	if len(reported) == 0 {
		return nil
	}

	named := make([]string, 0, len(hosts))
	for host := range hosts {
		named = append(named, host)
	}
	sort.Strings(named)
	shownHosts := named
	if len(shownHosts) > maxHiddenLinkHostsShown {
		shownHosts = shownHosts[:maxHiddenLinkHostsShown]
	}

	labels := make([]string, 0, len(reported))
	for _, row := range reported {
		if len(labels) >= maxHiddenLinkRowsShown {
			break
		}
		labels = append(labels, row.label)
	}

	details := []string{
		"A container the page hides from readers wraps links to other domains. " +
			"Crawlers still follow them, which is the point: the site's ranking " +
			"is lent to the linked domains without a visitor ever seeing it.",
		hiddenLinkSample("Linked hosts", shownHosts, len(named)),
		hiddenLinkSample("Rows", labels, len(reported)),
	}

	// An off-canvas container is cloaking by construction; a merely hidden one
	// needed corroboration to be reported at all, which is a weaker claim.
	severity := alert.Warning
	if offScreen {
		severity = alert.High
	}
	// Concealment strength and the complete destination set identify this
	// site's finding. Row growth and display samples must not re-alert, while
	// stronger concealment must survive a prior baseline or dismissal.
	identity := append([]string{fmt.Sprintf("off-screen=%t", offScreen)}, named...)

	return []alert.Finding{{
		Severity: severity,
		Check:    "db_hidden_link_injection",
		Message: fmt.Sprintf("%d WordPress rows hide outbound links to %d hosts across %d domains (account: %s)",
			len(reported), len(named), len(domains), user),
		Details:  dbContentFindingDetails(creds, prefix, details...),
		DedupKey: dbContentDedupKey(user, creds, prefix, identity...),
	}}
}

func hiddenLinkSample(label string, shown []string, total int) string {
	if total > len(shown) {
		label += fmt.Sprintf(" (showing %d of %d)", len(shown), total)
	}
	return label + ": " + strings.Join(shown, ", ")
}
