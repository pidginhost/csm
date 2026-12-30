package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/processctx"
)

// Anonymizer rewrites a finding stream so it can leave the host: every
// identity is replaced by a pseudonym derived from an HMAC of the value under
// a private salt. The same salt gives the same pseudonym on every host, so
// streams can be joined on accounts and addresses without knowing either.
// Everything else that calibration needs (timestamps, check names,
// severities, path structure, plugin names, process names) is kept.
type Anonymizer struct {
	salt         []byte
	accounts     map[string]struct{}
	hosts        map[string]string // lower-cased name or alias -> canonical hostname
	domains      map[string]struct{}
	emails       map[string]struct{}
	counts       map[string]int
	pseudonyms   map[string]struct{}
	ids          map[string]idKind   // emitted salted id -> its domain
	rawIDs       map[string]struct{} // learned raw ids made of id token bytes
	rawIDLengths map[int]struct{}    // distinct lengths, not one text scan per id
	rawIDText    map[string]struct{} // learned raw ids with other bytes
	dropped      map[string]int      // discarded nonempty values per input field
	// Raw address -> pseudonym, per family. The raw side never leaves the
	// process; only the counts do.
	ipv4Seen map[string]string
	ipv6Seen map[string]string
	// Learned names the token pass cannot see whole, indexed by prefix.
	irregular nameIndex
}

// NewAnonymizer returns an anonymizer keyed on salt.
func NewAnonymizer(salt []byte) *Anonymizer {
	return &Anonymizer{
		salt:         append([]byte(nil), salt...),
		accounts:     make(map[string]struct{}),
		hosts:        make(map[string]string),
		domains:      make(map[string]struct{}),
		emails:       make(map[string]struct{}),
		counts:       make(map[string]int),
		pseudonyms:   make(map[string]struct{}),
		ids:          make(map[string]idKind),
		rawIDs:       make(map[string]struct{}),
		rawIDLengths: make(map[int]struct{}),
		rawIDText:    make(map[string]struct{}),
		dropped:      make(map[string]int),
		ipv4Seen:     make(map[string]string),
		ipv6Seen:     make(map[string]string),
	}
}

// systemUsers never identify a customer; replacing them would destroy the
// meaning of a finding that says "root" or "nobody".
var systemUsers = map[string]bool{
	"root": true, "nobody": true, "mailnull": true, "cpanel": true, "apache": true, "nginx": true,
	"www-data": true, "daemon": true, "mysql": true, "mail": true, "exim": true, "dovecot": true,
	"cpanelsolr": true, "cpanelphpmyadmin": true, "cpanelroundcube": true, "lsadm": true,
}

// None of these carry \b: an underscore is a word character to a regexp, and
// LiteSpeed vhost tokens (APVH_<ip>:443_<ip>:443_<account>_<domain>) glue
// identities together with underscores. Boundaries are checked by hand.
var (
	emailRe           = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	localPartRe       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@`)
	ipv6Re            = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
	homePathRe        = regexp.MustCompile(`(/home\d*/)([^/\s"',;:]+)`)
	accountRe         = regexp.MustCompile(`Account: ([A-Za-z0-9._-]+)`)
	secretRe          = regexp.MustCompile(`(?is)(["']?(?:passw(?:or)?d|secret|token|api[_-]?key)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|\\?$)|'(?:\\.|[^'\\])*(?:'|\\?$)|\S+)`)
	domainCandidateRe = regexp.MustCompile(`(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}`)
	emittedNameRe     = regexp.MustCompile(`(?:acct|host|dom|user)-[0-9a-f]{6}(?:\.example)?|(?:fid|aid|iid|tid)-[0-9a-f]{32}`)
	// Only complete address pseudonyms emitted by this run mask a login name.
	emittedAddressRe = regexp.MustCompile(`(?:198\.(?:18|19)(?:\.[0-9]+){2}|2001:db8:[0-9a-f]+:[0-9a-f]+::[0-9a-f]+:[0-9a-f]+)(?:/[0-9]{1,3})?`)
	ipv4Re           = regexp.MustCompile(`(?:[0-9]+\.){3}[0-9]+`)
	techniqueRe      = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)
)

// fileExtensions keeps dotted file names out of the domain replacement.
var fileExtensions = map[string]bool{
	"php": true, "phtml": true, "inc": true, "js": true, "html": true, "htm": true, "txt": true, "log": true,
	"gz": true, "zip": true, "tar": true, "tgz": true, "bz2": true, "xz": true, "css": true, "json": true,
	"xml": true, "yml": true, "yaml": true, "sh": true, "pl": true, "py": true, "ini": true, "conf": true,
	"so": true, "md": true, "sql": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true,
	"ico": true, "pdf": true, "bak": true, "old": true, "tmp": true, "cgi": true, "lock": true, "key": true,
	"pem": true, "crt": true, "csv": true, "map": true, "min": true, "phar": true, "jsonl": true, "mmdb": true,
	"service": true, "timer": true, "socket": true, "cnf": true, "htaccess": true, "orig": true, "dist": true,
	"woff": true, "woff2": true, "ttf": true, "eot": true, "mp4": true, "mp3": true, "webp": true, "swp": true,
}

func (a *Anonymizer) label(kind, value string) string {
	mac := hmac.New(sha256.New, a.salt)
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(strings.ToLower(value)))
	return hex.EncodeToString(mac.Sum(nil)[:3])
}

// Account maps a hosting account name; system users and bare uids (a
// process whose owner has no name) pass through.
func (a *Anonymizer) Account(raw string) string {
	_, login := a.accounts[strings.ToLower(raw)]
	if systemUsers[raw] || raw == "" || !login && strings.Trim(raw, "0123456789") == "" {
		return raw
	}
	return a.remember("acct-" + a.label("account", raw))
}

// Host maps a server hostname. A learned alias (the first label of a
// hostname) maps to the pseudonym of the full name.
func (a *Anonymizer) Host(raw string) string {
	if raw == "" {
		return raw
	}
	if canonical, ok := a.hosts[strings.ToLower(raw)]; ok {
		raw = canonical
	}
	return a.remember("host-" + a.label("host", raw))
}

// Domain maps a domain name; the pseudonym is a reserved name that can
// never resolve.
func (a *Anonymizer) Domain(raw string) string {
	if raw == "" {
		return raw
	}
	return a.remember("dom-" + a.label("domain", raw) + ".example")
}

// Email maps a mailbox, keeping the mapped domain so a mailbox and its
// domain agree across fields. A mailbox field holding a bare local part or
// account name (no "@") is still a mailbox identity and maps like one.
func (a *Anonymizer) Email(raw string) string {
	if raw == "" {
		return raw
	}
	at := strings.LastIndexByte(raw, '@')
	if at < 0 {
		return a.remember("user-" + a.label("mailbox", raw))
	}
	return a.remember("user-"+a.label("mailbox", raw[:at])) + "@" + a.Domain(raw[at+1:])
}

// IPv4 maps an address into 198.18.0.0/15 (RFC 2544 benchmarking space,
// never routed), one address per raw value under a salt.
func (a *Anonymizer) IPv4(raw string) string {
	mac := hmac.New(sha256.New, a.salt)
	mac.Write([]byte("ipv4\x00" + raw))
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) & 0x1ffff // 17 bits: 198.18.0.0/15
	out := a.remember(fmt.Sprintf("198.%d.%d.%d", 18+(n>>16), (n>>8)&0xff, n&0xff))
	a.ipv4Seen[raw] = out
	return out
}

// IPv6 maps an address into 2001:db8::/32 (RFC 3849 documentation prefix).
func (a *Anonymizer) IPv6(raw string) string {
	if addr, err := netip.ParseAddr(raw); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return a.IPv4(addr.String())
		}
		raw = addr.String()
	}
	mac := hmac.New(sha256.New, a.salt)
	mac.Write([]byte("ipv6\x00" + strings.ToLower(raw)))
	sum := mac.Sum(nil)
	out := a.remember(fmt.Sprintf("2001:db8:%x:%x::%x:%x",
		binary.BigEndian.Uint16(sum[0:2]), binary.BigEndian.Uint16(sum[2:4]),
		binary.BigEndian.Uint16(sum[4:6]), binary.BigEndian.Uint16(sum[6:8])))
	a.ipv6Seen[strings.ToLower(raw)] = out
	return out
}

// Learn collects the identities the events carry in structured fields and
// in the account-shaped parts of paths and details, so free text can be
// scrubbed of them and Verify can prove they are gone.
func (a *Anonymizer) Learn(events []alert.AuditEvent) {
	for i := range events {
		e := &events[i]
		a.learnAccount(e.TenantID)
		a.learnLogin(e.CPUser)
		a.learnHost(e.Hostname)
		a.learnDomain(e.Domain)
		a.learnEmail(e.Mailbox)
		for _, target := range e.SprayTargets {
			if strings.Contains(target, "@") {
				a.learnEmail(target)
				a.learnIrregular(strings.ToLower(target))
			} else {
				a.learnLogin(target)
			}
		}
		a.learnText(eventText(*e))
		for p := e.Process; p != nil; p = p.Parent {
			a.learnAccount(p.Account)
			a.learnAccount(p.User)
		}
	}
}

func (a *Anonymizer) learnText(text string) {
	for _, m := range homePathRe.FindAllStringSubmatch(text, -1) {
		a.learnAccount(m[2])
	}
	for _, m := range accountRe.FindAllStringSubmatch(text, -1) {
		a.learnAccount(m[1])
	}
	for _, m := range emailRe.FindAllString(text, -1) {
		a.learnEmail(m)
	}
}

// learnAccount keeps names that can be a hosting account: not a system
// user, not a number (a uid or pid would then scrub every count in the
// stream) and not a file name that happened to sit under a /home/ segment.
func (a *Anonymizer) learnAccount(name string) {
	lower := strings.ToLower(name)
	if strings.ContainsAny(lower, "/\\") || strings.Trim(lower, "0123456789") == "" {
		return
	}
	if i := strings.LastIndexByte(lower, '.'); i >= 0 && fileExtensions[lower[i+1:]] {
		return
	}
	a.learnLogin(lower)
}

// A submitted login is an identity even when it looks like a uid or filename.
func (a *Anonymizer) learnLogin(name string) {
	lower := strings.ToLower(name)
	if lower == "" || systemUsers[lower] {
		return
	}
	a.accounts[lower] = struct{}{}
	a.learnIrregular(lower)
}

// learnHost records the full hostname and, when its first label looks like
// a machine name rather than a word (it carries a digit), that label as an
// alias: "web1" identifies the host as much as its full name does.
func (a *Anonymizer) learnHost(name string) {
	if name == "" {
		return
	}
	lower := strings.ToLower(name)
	a.hosts[lower] = name
	a.learnIrregular(lower)
	if short, _, ok := strings.Cut(lower, "."); ok && strings.ContainsAny(short, "0123456789") {
		a.hosts[short] = name
		a.learnIrregular(short)
	}
}

func (a *Anonymizer) learnDomain(name string) {
	if name != "" {
		lower := strings.ToLower(name)
		a.domains[lower] = struct{}{}
		a.learnIrregular(lower)
	}
}

func (a *Anonymizer) learnEmail(addr string) {
	if at := strings.LastIndexByte(addr, '@'); at >= 0 {
		a.emails[strings.ToLower(addr)] = struct{}{}
		a.learnDomain(addr[at+1:])
	}
}

// Event returns the anonymized copy of e.
func (a *Anonymizer) Event(e alert.AuditEvent) alert.AuditEvent {
	out := e
	out.FindingID = a.ID(idFinding, e.FindingID)
	out.AttackTechniques = slices.Clone(e.AttackTechniques)
	out.Hostname = a.Host(e.Hostname)
	out.TenantID = a.Account(e.TenantID)
	out.Domain = a.Domain(e.Domain)
	out.Mailbox = a.Email(e.Mailbox)
	out.FilePath = a.Text(e.FilePath)
	out.Message = a.Text(e.Message)
	if e.Check == "email_credential_leak" {
		// The subject line is the leaked credential itself.
		out.Details = "[redacted]"
	} else {
		out.Details = a.Text(e.Details)
	}
	out.Context = a.Text(e.Context)
	out.Process = a.process(e.Process)
	if e.CIDRs != nil {
		out.CIDRs = make([]string, len(e.CIDRs))
		for i, cidr := range e.CIDRs {
			out.CIDRs[i] = a.Text(cidr)
		}
	}
	out.SourceIP = a.Text(e.SourceIP)
	out.CPUser = a.Account(e.CPUser)
	if e.SprayTargets != nil {
		out.SprayTargets = make([]string, len(e.SprayTargets))
		for i, target := range e.SprayTargets {
			if strings.Contains(target, "@") {
				out.SprayTargets[i] = a.Email(target)
			} else {
				out.SprayTargets[i] = a.Account(target)
			}
		}
	}
	return out
}

func (a *Anonymizer) process(p *processctx.ProcessContext) *processctx.ProcessContext {
	if p == nil {
		return nil
	}
	out := *p
	out.User = a.Account(p.User)
	out.Account = a.Account(p.Account)
	out.Comm = a.Text(p.Comm)
	out.Exe = a.Text(p.Exe)
	if p.Cmdline != nil {
		out.Cmdline = make([]string, len(p.Cmdline))
		for i, arg := range p.Cmdline {
			out.Cmdline[i] = a.Text(arg)
		}
	}
	out.Parent = a.process(p.Parent)
	return &out
}

// Text removes secrets before identity substitutions can obscure their
// keys. Identity replacements use original spans so no later pass can
// consume part of a name or reinterpret an emitted pseudonym.
func (a *Anonymizer) Text(s string) string {
	if s == "" {
		return s
	}
	s = secretRe.ReplaceAllString(s, "${1}[redacted]")
	return a.scrubNames(s)
}

// A field separator or a hex letter at the end of its key can be part of
// the regex match, and so can a colon that belongs to the sentence after
// the address. Try every start after a colon and every end at a group
// boundary, longest first, before rejecting the match.
func longestIPv6(s string, lo, hi int) (int, int, bool) {
	for start := lo; start < hi; start++ {
		if start != lo && s[start-1] != ':' {
			continue
		}
		if start > 0 && isAlnum(s[start-1]) {
			continue
		}
		for end := hi; end > start; end-- {
			if end < len(s) && isAlnum(s[end]) {
				continue
			}
			if looksLikeIPv6(s[start:end]) {
				return start, end, true
			}
		}
	}
	return 0, 0, false
}

// token rewrites one name-shaped token (letters, digits, dots, hyphens).
func (a *Anonymizer) token(core string) string {
	lower := strings.ToLower(core)
	if a.isPseudonym(lower) {
		return core
	}
	if ip := parseIPv4(core); ip != nil {
		if ip.IsLoopback() {
			return core
		}
		a.counts["ipv4"]++
		return a.IPv4(core)
	}
	if _, ok := a.hosts[lower]; ok {
		a.counts["hosts"]++
		return a.Host(core)
	}
	if a.isDomainName(lower) {
		a.counts["domains"]++
		return a.Domain(core)
	}
	return a.embedded(core)
}

// labelBounds returns the offsets at which a label of tok starts or ends:
// the token edges and every dot or hyphen. A learned name inside a longer
// token ("example.com-ssl", "host3.log", "1.2.3.4-5.6.7.8") spans two of
// them.
func labelBounds(tok string) []int {
	bounds := []int{0}
	for i := 0; i < len(tok); i++ {
		if tok[i] == '.' || tok[i] == '-' {
			bounds = append(bounds, i, i+1)
		}
	}
	return append(bounds, len(tok))
}

// embedded replaces hosts, domains, accounts and addresses that sit
// between label boundaries of a longer token, longest span first.
func (a *Anonymizer) embedded(core string) string {
	lower := strings.ToLower(core)
	bounds := labelBounds(lower)
	var b strings.Builder
	last := 0
	for i := 0; i < len(bounds)-1; i++ {
		if bounds[i] < last {
			continue
		}
		for j := len(bounds) - 1; j > i; j-- {
			if bounds[i] == bounds[j] {
				continue
			}
			sub := lower[bounds[i]:bounds[j]]
			r, ok := a.embeddedName(sub, core[bounds[i]:bounds[j]])
			if !ok {
				continue
			}
			b.WriteString(core[last:bounds[i]])
			b.WriteString(r)
			last = bounds[j]
			break
		}
	}
	if last == 0 {
		return core
	}
	b.WriteString(core[last:])
	return b.String()
}

func (a *Anonymizer) embeddedName(lower, raw string) (string, bool) {
	// A punctuation-only learned value must not turn separators inside a
	// token into identities either; leave ambiguity to the refusal check.
	if strings.Trim(lower, ".-") == "" {
		return "", false
	}
	if a.isPseudonym(lower) {
		return raw, true
	}
	if _, ok := a.hosts[lower]; ok {
		a.counts["hosts"]++
		return a.Host(raw), true
	}
	if a.isDomainName(lower) {
		a.counts["domains"]++
		return a.Domain(raw), true
	}
	if ip := parseIPv4(lower); ip != nil && !ip.IsLoopback() {
		a.counts["ipv4"]++
		return a.IPv4(raw), true
	}
	if _, ok := a.accounts[lower]; ok {
		a.counts["accounts"]++
		return a.Account(raw), true
	}
	return "", false
}

// Only values actually emitted under this salt are exempt from rewriting.
// A raw name that merely starts with "host-" is still an identity.
func (a *Anonymizer) remember(value string) string {
	a.pseudonyms[value] = struct{}{}
	return value
}

func (a *Anonymizer) isPseudonym(value string) bool {
	_, ok := a.pseudonyms[strings.ToLower(value)]
	return ok
}

func parseIPv4(s string) net.IP {
	if strings.Count(s, ".") != 3 {
		return nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '.' && (s[i] < '0' || s[i] > '9') {
			return nil
		}
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return nil
	}
	return ip
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isNameByte(c byte) bool { return isAlnum(c) || c == '.' || c == '-' }

// scrubTokens passes every maximal run of name bytes through fn, without
// the dots and hyphens at its edges (sentence punctuation, ranges), and
// splices the replacement back in place.
func scrubTokens(s string, fn func(core string) string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if !isNameByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isNameByte(s[j]) {
			j++
		}
		start, end := i, j
		for start < end && !isAlnum(s[start]) {
			start++
		}
		for end > start && !isAlnum(s[end-1]) {
			end--
		}
		if start < end {
			if r := fn(s[start:end]); r != s[start:end] {
				b.WriteString(s[last:start])
				b.WriteString(r)
				last = end
			}
		}
		i = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// irregularName maps one such name with the precedence token uses: host,
// then domain, then account.
func (a *Anonymizer) irregularName(raw string) string {
	lower := strings.ToLower(raw)
	if _, ok := a.emails[lower]; ok {
		return a.Email(raw)
	}
	if _, ok := a.hosts[lower]; ok {
		a.counts["hosts"]++
		return a.Host(raw)
	}
	if _, ok := a.domains[lower]; ok {
		a.counts["domains"]++
		return a.Domain(raw)
	}
	a.counts["accounts"]++
	return a.Account(raw)
}

// replaceBounded applies fn to every match of re that is not glued to
// letters or digits on either side.
func replaceBounded(s string, re *regexp.Regexp, fn func(m string) (string, bool)) string {
	var b strings.Builder
	last := 0
	for _, loc := range re.FindAllStringIndex(s, -1) {
		if !bounded(s, loc[0], loc[1]) {
			continue
		}
		r, ok := fn(s[loc[0]:loc[1]])
		if !ok {
			continue
		}
		b.WriteString(s[last:loc[0]])
		b.WriteString(r)
		last = loc[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// findBoundedMatches returns the matches of re that are not glued to a
// letter or digit on the left; the match itself ends at a separator.
func findBoundedMatches(s string, re *regexp.Regexp) []string {
	var out []string
	for _, loc := range re.FindAllStringIndex(s, -1) {
		if loc[0] == 0 || !isAlnum(s[loc[0]-1]) {
			out = append(out, s[loc[0]:loc[1]])
		}
	}
	return out
}

func bounded(s string, start, end int) bool {
	return (start == 0 || !isAlnum(s[start-1])) && (end == len(s) || !isAlnum(s[end]))
}

func looksLikeIPv6(m string) bool {
	if net.ParseIP(m) == nil || !strings.Contains(m, ":") {
		return false
	}
	// Times and durations carry two colons and no hex letters; an address
	// has a double colon, a letter, or more groups than a clock reading.
	return strings.Contains(m, "::") || strings.ContainsAny(m, "abcdefABCDEF") || strings.Count(m, ":") >= 5
}

// A dotted login is still an account. Only infer a domain when no
// structured field identified the name.
func (a *Anonymizer) isDomainName(lower string) bool {
	_, domain := a.domains[lower]
	_, account := a.accounts[lower]
	return domain || !account && domainShaped(lower)
}

// domainShaped reports whether a lower-cased token reads as a host name
// rather than a file name or version: at least two well-formed labels and
// an alphabetic last label that is not a file extension.
func domainShaped(lower string) bool {
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
	}
	last := labels[len(labels)-1]
	if fileExtensions[last] || len(last) < 2 {
		return false
	}
	for _, c := range last {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// Verify scans anonymized events for anything that still identifies a host,
// account, domain, mailbox or address and returns one problem per event. It
// looks at every span between label boundaries of every token, so a name
// glued to underscores, file extensions or hyphens is still found, while a
// name inside a longer label is not attributed to that learned identity.
func (a *Anonymizer) Verify(events []alert.AuditEvent) []string {
	var problems []string
	for i := range events {
		e := events[i]
		found := a.leaksIn(eventText(e))
		found = append(found, a.rawIDLeaks(e.Check+"\n"+e.Severity+"\n"+e.Producer)...)
		if e.Producer != "" {
			if _, ok := checkpolicy.ProducerParser(admission.ProducerID(e.Producer)); !ok {
				found = append(found, "unrecognized producer")
			}
		}
		// Other releases can use different techniques. Check the syntax
		// and still refuse a raw id that happens to fit it.
		if slices.ContainsFunc(e.AttackTechniques, func(id string) bool { return !techniqueRe.MatchString(id) }) {
			found = append(found, "unrecognized technique")
		} else if len(e.AttackTechniques) > 0 {
			found = append(found, a.rawIDLeaks(strings.Join(e.AttackTechniques, "\n"))...)
		}
		if !a.validFindingSource(e.SourceIP) {
			found = append(found, "unrecognized source address")
		}
		// An output id must be one this run emitted, not merely id-shaped.
		if id := e.FindingID; id != "" && !a.emittedID(id, idFinding) {
			found = append(found, "finding id not emitted")
		}
		if len(found) > 0 {
			sort.Strings(found)
			problems = append(problems, fmt.Sprintf("event %d (%s): %s", i, e.Check, strings.Join(found, ", ")))
		}
	}
	return problems
}

// Older subnet spray rows can carry a prefix in the source field.
func (a *Anonymizer) validFindingSource(source string) bool {
	if source == "" {
		return true
	}
	host, _, prefix := strings.Cut(source, "/")
	if prefix {
		if _, err := netip.ParsePrefix(source); err != nil {
			return false
		}
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Zone() == "" && (addr.Unmap().IsLoopback() || a.emittedAddress(host))
}

func (a *Anonymizer) leaksIn(text string) []string {
	found := map[string]struct{}{}
	lowerText := strings.ToLower(text)
	for name := range a.hosts {
		if strings.Contains(name, ".") && strings.Contains(lowerText, name) {
			found["host "+name] = struct{}{}
		}
	}
	// Pseudonyms this run emitted are blanked first, so a token that now
	// reads "kit-dom-xxxxxx.example" is not mistaken for a domain. Only
	// emitted values are blanked; a raw name shaped like one stays visible.
	masked := replaceBounded(lowerText, emittedNameRe, func(m string) (string, bool) {
		return " ", a.isPseudonym(m)
	})
	// This pass deliberately does not use Text, scrubTokens or labelBounds:
	// a replacement bug must not also disable the final refusal check.
	for _, loc := range domainCandidateRe.FindAllStringIndex(masked, -1) {
		// A candidate that stops inside a token ("el" of "el8") is a version
		// or a temp-file suffix, not a name.
		if !bounded(masked, loc[0], loc[1]) {
			continue
		}
		candidate := masked[loc[0]:loc[1]]
		for end := len(candidate); end > 0; end-- {
			if end != len(candidate) && candidate[end] != '.' && candidate[end] != '-' {
				continue
			}
			sub := candidate[:end]
			if domainShaped(sub) && !a.isPseudonym(sub) {
				found["domain "+sub] = struct{}{}
			}
		}
	}
	accountText := replaceBounded(masked, emittedAddressRe, func(m string) (string, bool) {
		return " ", a.validFindingSource(m)
	})
	for name := range a.accounts {
		if containsLabel(accountText, name) {
			found["account "+name] = struct{}{}
		}
	}
	for name := range a.hosts {
		if containsLabel(masked, name) {
			found["host "+name] = struct{}{}
		}
	}
	for name := range a.domains {
		if containsLabel(masked, name) {
			found["domain "+name] = struct{}{}
		}
	}
	for offset := 0; offset < len(lowerText); {
		loc := ipv4Re.FindStringIndex(lowerText[offset:])
		if loc == nil {
			break
		}
		loc[0], loc[1] = loc[0]+offset, loc[1]+offset
		// A filename's numeric suffix can begin an invalid overlapping
		// candidate (client4.203.0.113.9). Do not skip the address behind it.
		offset = loc[0] + 1
		sub := lowerText[loc[0]:loc[1]]
		if !bounded(lowerText, loc[0], loc[1]) {
			continue
		}
		if a.isPseudonym(sub) {
			// Do not reinterpret a generated address's suffix as another IP.
			offset = loc[1]
			continue
		}
		if ip := net.ParseIP(sub); ip != nil && !ip.IsLoopback() && !strings.HasPrefix(sub, "198.18.") && !strings.HasPrefix(sub, "198.19.") {
			found["ipv4 "+sub] = struct{}{}
		}
	}
	for _, m := range emailRe.FindAllString(text, -1) {
		local, domain, _ := strings.Cut(m, "@")
		if !a.isPseudonym(local) || !a.isPseudonym(domain) {
			found["mailbox "+m] = struct{}{}
		}
	}
	for _, m := range findBoundedMatches(text, localPartRe) {
		if local := m[:len(m)-1]; !systemUsers[local] && !a.isPseudonym(local) {
			found["mailbox "+m] = struct{}{}
		}
	}
	for _, raw := range unmaskedIPv6(text) {
		found["ipv6 "+raw] = struct{}{}
	}
	for _, problem := range a.rawIDLeaks(text) {
		found[problem] = struct{}{}
	}
	out := make([]string, 0, len(found))
	for f := range found {
		out = append(out, f)
	}
	return out
}

func (a *Anonymizer) rawIDLeaks(text string) []string {
	found := map[string]struct{}{}
	if len(a.rawIDs) > 0 {
		for _, tok := range idTokens(text) {
			// IDs also occur in prefixed tokens and filename components.
			// Index by length so cost does not grow with every recorded ID.
			for size := range a.rawIDLengths {
				for start := 0; start+size <= len(tok); start++ {
					candidate := tok[start : start+size]
					if _, ok := a.rawIDs[candidate]; ok {
						found["id "+candidate] = struct{}{}
					}
				}
			}
		}
	}
	for id := range a.rawIDText {
		if strings.Contains(text, id) {
			found["id "+id] = struct{}{}
		}
	}
	out := make([]string, 0, len(found))
	for f := range found {
		out = append(out, f)
	}
	return out
}

// Verify uses a bounded sliding scan and netip instead of the replacement
// regex. The longest IPv6 spelling, including a dotted IPv4 tail, is 45 bytes.
func unmaskedIPv6(text string) []string {
	var found []string
	documentation := netip.MustParsePrefix("2001:db8::/32")
	for start := 0; start < len(text); start++ {
		if start > 0 && isAlnum(text[start-1]) {
			continue
		}
		limit := start
		for limit < len(text) && limit-start < 45 {
			if !isIPByte(text[limit]) {
				break
			}
			limit++
		}
		for end := limit; end > start; end-- {
			if end < len(text) && isAlnum(text[end]) {
				continue
			}
			raw := text[start:end]
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ip.Is6() {
				continue
			}
			if !ip.IsLoopback() && !documentation.Contains(ip) {
				found = append(found, raw)
			}
			start = end - 1
			break
		}
	}
	return found
}

// idTokenBytes are the bytes raw ids are made of: hex digests, base32 text
// and prefixed forms such as inc_<hex>.
const idTokenBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

// idTokens splits text into maximal runs of id bytes, so a learned raw id is
// found by one set lookup per token instead of a scan per id.
func idTokens(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r > 0x7f || !idTokenByte[r] })
}

var idTokenByte = func() (table [0x80]bool) {
	for i := range len(idTokenBytes) {
		table[idTokenBytes[i]] = true
	}
	return table
}()

func isIPByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.'
}

func containsLabel(text, name string) bool {
	for offset := 0; offset < len(text); {
		i := strings.Index(text[offset:], name)
		if i < 0 {
			return false
		}
		start := offset + i
		end := start + len(name)
		if bounded(text, start, end) {
			return true
		}
		offset = start + 1
	}
	return false
}

// eventText joins every free-text and identity field of an event, raw, so
// the leak check sees the same bytes the fields hold rather than their
// JSON escapes. The check, severity, producer and techniques are metadata the
// scrubber never rewrites; an account that happens to be called "abuse"
// must not make every "xmlrpc_abuse" row a leak. The finding id is a hash
// and is scanned in case a producer ever puts a path in it.
func eventText(e alert.AuditEvent) string {
	parts := []string{e.FindingID, e.Message, e.Details, e.Context, e.FilePath, e.Hostname, e.TenantID, e.Domain, e.Mailbox, e.SourceIP, e.CPUser}
	parts = append(parts, e.CIDRs...)
	parts = append(parts, e.SprayTargets...)
	for p := e.Process; p != nil; p = p.Parent {
		parts = append(parts, p.User, p.Account, p.Comm, p.Exe)
		parts = append(parts, p.Cmdline...)
	}
	return strings.Join(parts, "\n")
}

// addressCounts says how many distinct addresses each family mapped and how
// many distinct pseudonyms they became. Fewer pseudonyms than addresses means
// some addresses were merged; the IPv4 map has only a 17-bit range.
type addressCounts struct {
	IPv4Addresses  int `json:"ipv4_addresses"`
	IPv4Pseudonyms int `json:"ipv4_pseudonyms"`
	IPv6Addresses  int `json:"ipv6_addresses"`
	IPv6Pseudonyms int `json:"ipv6_pseudonyms"`
}

// AddressCounts reports the address mapping's collisions so far.
func (a *Anonymizer) AddressCounts() addressCounts {
	distinct := func(m map[string]string) int {
		seen := map[string]bool{}
		for _, v := range m {
			seen[v] = true
		}
		return len(seen)
	}
	return addressCounts{
		IPv4Addresses: len(a.ipv4Seen), IPv4Pseudonyms: distinct(a.ipv4Seen),
		IPv6Addresses: len(a.ipv6Seen), IPv6Pseudonyms: distinct(a.ipv6Seen),
	}
}

// Counts reports how many replacements of each kind Text performed.
func (a *Anonymizer) Counts() map[string]int {
	out := make(map[string]int, len(a.counts))
	for k, v := range a.counts {
		out[k] = v
	}
	return out
}
