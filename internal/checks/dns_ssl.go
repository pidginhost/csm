package checks

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// CheckDNSZoneChanges monitors named zone files for tampering.
//
// A raw file-hash watch over /var/named is too coarse: every cPanel serial
// bump, AutoSSL DCV TXT record, DKIM rotation, and customer Zone Editor edit
// rewrites the file, so hashing the whole zone alerts on routine activity and
// buries real hijacks. This check instead compares only the security-relevant
// records and weighs the change against cPanel provenance:
//
//   - The "security fingerprint" covers delegation (NS), mail (MX), and apex/
//     wildcard address records -- the records an attacker rewrites to take over
//     a domain. Serial, TXT/DKIM/SPF/DCV, and ordinary subdomain A records are
//     ignored, so legitimate churn stays quiet.
//   - cPanel stamps each zone it writes with an "(update_time):" header. A
//     security change with no advance of that stamp means the file was edited
//     out of band (direct file write, or a non-cPanel path) -- the signature of
//     a hijack -- and is reported High. A security change that did go through
//     cPanel is trusted more: an NS/MX move still surfaces as a Warning (could
//     be a compromised account), while an apex/wildcard address repoint by the
//     authenticated owner is routine and stays quiet.
//
// There is deliberately no bulk-suppression gate: a mass out-of-band NS rewrite
// across every hosted domain is exactly the incident operators must see, and
// the per-record/provenance model already keeps benign mass operations quiet.
func CheckDNSZoneChanges(ctx context.Context, _ *config.Config, store *state.Store) []alert.Finding {
	// cPanel stores zone files in /var/named/
	zoneDir := "/var/named"
	zones, err := osFS.ReadDir(zoneDir)
	if err != nil {
		markScanReadError(ctx, "dns_zones", err)
		return nil
	}

	var findings []alert.Finding
	// A later zone read can outlive the runner. Do not consume a change
	// until the pass can return its findings.
	type update struct{ previous, next string }
	updates := make(map[string]update)
	for _, zone := range zones {
		if ctx.Err() != nil {
			return findings
		}
		if zone.IsDir() {
			continue
		}
		name := zone.Name()
		if !strings.HasSuffix(name, ".db") {
			continue
		}

		fullPath := filepath.Join(zoneDir, name)
		data, err := osFS.ReadFile(fullPath)
		if err != nil {
			markScanReadError(ctx, "dns_zones", err)
			continue
		}

		rawPrev, exists := store.GetRaw("_dns_zone:" + name)
		var prev dnsZoneState
		prevOK := false
		if exists {
			prev, prevOK = decodeDNSZoneState(rawPrev)
		}

		secHash, delegHash := parseZoneSecurity(data, zoneOrigin(name))
		cur := dnsZoneState{
			File:  hashBytes(data),
			Sec:   secHash,
			Deleg: delegHash,
			Prov:  zoneUpdateTime(data),
		}
		cur.Panel = cur.Prov > 0
		if exists && prevOK && !prev.Panel {
			cur.Panel = false
			cur.Prov = 0
		}
		if !cur.Panel {
			cur.Prov = 0
		} else if exists && prevOK && prev.Panel && cur.Prov < prev.Prov {
			cur.Prov = prev.Prov
		}
		if value := cur.encode(); value != rawPrev {
			updates[name] = update{rawPrev, value}
		}

		if !exists {
			continue // first sight: baseline only
		}
		if !prevOK {
			continue // legacy bare-hash state: re-baseline silently, no alert
		}
		if prev.File == cur.File {
			continue // file unchanged
		}
		if prev.Sec == cur.Sec {
			continue // only non-security content changed (serial, TXT, subdomain A)
		}

		// A security-relevant record changed. Weigh it against cPanel provenance.
		if !prev.Panel || !cur.Panel || cur.Prov <= prev.Prov {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "dns_zone_change",
				Message:  fmt.Sprintf("DNS records changed outside cPanel: %s", name),
				Details:  fmt.Sprintf("File: %s\nDelegation, mail, or apex address records changed with no matching cPanel zone edit. A direct edit to a zone file that bypasses cPanel is the signature of DNS hijacking.", fullPath),
			})
			continue
		}
		if prev.Deleg == cur.Deleg {
			continue // cPanel-applied apex/wildcard address repoint: routine owner action
		}
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "dns_zone_change",
			Message:  fmt.Sprintf("DNS delegation or mail records changed: %s", name),
			Details:  fmt.Sprintf("File: %s\nNS or MX records were changed through cPanel. Confirm this was an authorized account action and not a compromised login redirecting the domain or its mail.", fullPath),
		})
	}

	for name, value := range updates {
		recordScanReference(ctx, store, "_dns_zone:"+name, value.previous, value.next, len(findings) > 0)
	}
	return findings
}

// dnsZoneState is the per-zone watch state persisted under "_dns_zone:<name>".
// File is the whole-file hash (cheap "did anything change" gate); Sec is the
// hash of the security-relevant record set (NS, MX, apex/wildcard A/AAAA);
// Deleg is the hash of the delegation/mail subset (NS, MX). Panel records
// whether the zone was already known as cPanel-managed; manually managed zones
// cannot become trusted just by adding a cPanel-looking file header later. Prov
// is the cPanel "(update_time):" stamp, 0 when Panel is false.
type dnsZoneState struct {
	File  string `json:"f"`
	Sec   string `json:"s"`
	Deleg string `json:"d"`
	Prov  int64  `json:"p"`
	Panel bool   `json:"c,omitempty"`
}

func (z dnsZoneState) encode() string {
	b, _ := json.Marshal(z)
	return string(b)
}

// decodeDNSZoneState parses persisted state. It returns ok=false for the legacy
// bare-hash format (a 64-char hex string written by earlier versions) so the
// caller re-baselines instead of treating the upgrade as a zone change.
func decodeDNSZoneState(s string) (dnsZoneState, bool) {
	if !strings.HasPrefix(s, "{") {
		return dnsZoneState{}, false
	}
	var raw struct {
		File  string `json:"f"`
		Sec   string `json:"s"`
		Deleg string `json:"d"`
		Prov  int64  `json:"p"`
		Panel *bool  `json:"c"`
	}
	if err := json.Unmarshal([]byte(s), &raw); err != nil || raw.File == "" {
		return dnsZoneState{}, false
	}
	z := dnsZoneState{
		File:  raw.File,
		Sec:   raw.Sec,
		Deleg: raw.Deleg,
		Prov:  raw.Prov,
		Panel: raw.Prov > 0,
	}
	if raw.Panel != nil {
		z.Panel = *raw.Panel
	}
	if !z.Panel {
		z.Prov = 0
	}
	return z, true
}

// zoneOrigin derives the zone apex (FQDN, trailing dot) from a zone file name,
// e.g. "example.com.db" -> "example.com.".
func zoneOrigin(filename string) string {
	return canonicalZoneName(strings.TrimSuffix(filename, ".db"))
}

// zoneUpdateTime extracts the epoch from cPanel's "(update_time):<n>" zone
// header. Returns 0 when absent (manually managed or non-cPanel zone).
func zoneUpdateTime(data []byte) int64 {
	const marker = "(update_time):"
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, ";") {
			return 0
		}
		if !strings.HasPrefix(line, "; cPanel ") ||
			!strings.Contains(line, "Cpanel::ZoneFile::VERSION:") ||
			!strings.Contains(line, marker) {
			continue
		}
		rest := line[strings.Index(line, marker)+len(marker):]
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if j == 0 {
			return 0
		}
		n, err := strconv.ParseInt(rest[:j], 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}

// parseZoneSecurity parses a BIND zone file and returns two hashes: the
// security fingerprint (NS, MX, apex/wildcard A and AAAA) and the delegation
// subset (NS, MX only). Records are canonicalized and sorted so reordering or
// whitespace changes do not register as a difference. SOA, ordinary subdomain
// addresses, and all TXT/DKIM/SPF/DCV records are excluded by design.
func parseZoneSecurity(data []byte, origin string) (secHash, delegHash string) {
	var secRecs, delegRecs []string

	lastOwnerFQDN := ""
	zoneOrigin := canonicalZoneName(origin)
	curOrigin := zoneOrigin
	parenDepth := 0
	pendingRaw := ""
	pendingLine := ""

	processRecord := func(raw, line string) {
		fields := zoneRecordFields(line)
		if len(fields) == 0 {
			return
		}

		// A leading blank means "same owner as the previous record".
		fqdn := lastOwnerFQDN
		rest := fields
		if r := []rune(raw); len(r) > 0 && r[0] != ' ' && r[0] != '\t' {
			fqdn = toFQDN(fields[0], curOrigin)
			lastOwnerFQDN = fqdn
			rest = fields[1:]
		}

		typ, rdata := zoneRecordType(rest)
		if typ == "" || fqdn == "" {
			return
		}
		malformedParenSuffix := zoneMalformedParenSuffix(line)

		switch typ {
		case "NS":
			if len(rdata) >= 1 {
				rec := "NS " + fqdn + " " + toFQDN(rdata[0], curOrigin) + malformedParenSuffix
				delegRecs = append(delegRecs, rec)
				secRecs = append(secRecs, rec)
			}
		case "MX":
			if len(rdata) >= 2 {
				rec := "MX " + fqdn + " " + canonicalMXPreference(rdata[0]) + " " + toFQDN(rdata[1], curOrigin) + malformedParenSuffix
				delegRecs = append(delegRecs, rec)
				secRecs = append(secRecs, rec)
			}
		case "A", "AAAA":
			if len(rdata) >= 1 && isApexOrWildcard(fqdn, zoneOrigin) {
				rec := typ + " " + fqdn + " " + canonicalIPLiteral(typ, rdata[0]) + malformedParenSuffix
				secRecs = append(secRecs, rec)
			}
		}
	}

	lines := strings.Split(string(data), "\n")
	pendingCloses := false
	for i, raw := range lines {
		line := stripZoneComment(raw)
		trimmed := strings.TrimSpace(line)
		if parenDepth > 0 {
			if !pendingCloses && continuationStartsZoneEntry(raw, line) {
				processRecord(pendingRaw, pendingLine)
				pendingRaw = ""
				pendingLine = ""
				parenDepth = 0
			} else {
				if trimmed != "" {
					pendingLine += " " + trimmed
				}
				parenDepth += zoneParenDelta(line)
				if parenDepth > 0 {
					continue
				}
				parenDepth = 0
				processRecord(pendingRaw, pendingLine)
				pendingRaw = ""
				pendingLine = ""
				pendingCloses = false
				continue
			}
		}

		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "$") {
			f := strings.Fields(trimmed)
			if len(f) == 0 {
				continue
			}
			if len(f) >= 2 && strings.EqualFold(f[0], "$ORIGIN") {
				curOrigin = toFQDN(f[1], curOrigin)
				continue
			}
			if rec, ok := zoneDirectiveFingerprint(f); ok {
				delegRecs = append(delegRecs, rec)
				secRecs = append(secRecs, rec)
			}
			continue
		}

		parenDepth = zoneParenDelta(line)
		if parenDepth > 0 {
			pendingRaw = raw
			pendingLine = trimmed
			pendingCloses = zoneContinuationCloses(parenDepth, lines[i+1:])
			continue
		}
		if parenDepth < 0 {
			parenDepth = 0
		}
		processRecord(raw, line)
	}
	if pendingLine != "" {
		processRecord(pendingRaw, pendingLine)
	}

	return hashSortedRecords(secRecs), hashSortedRecords(delegRecs)
}

func zoneContinuationCloses(depth int, lines []string) bool {
	for _, raw := range lines {
		depth += zoneParenDelta(stripZoneComment(raw))
		if depth <= 0 {
			return true
		}
	}
	return false
}

// zoneRecordType skips leading TTL and class tokens and returns the record type
// (upper-cased) plus its rdata tokens. Returns "" when no type is present.
func zoneRecordType(tokens []string) (string, []string) {
	i := 0
	for i < len(tokens) && (isZoneTTL(tokens[i]) || isZoneClass(tokens[i])) {
		i++
	}
	if i >= len(tokens) {
		return "", nil
	}
	return strings.ToUpper(tokens[i]), tokens[i+1:]
}

func isZoneClass(t string) bool {
	switch strings.ToUpper(t) {
	case "IN", "CH", "HS", "CS":
		return true
	}
	return false
}

// isZoneTTL reports whether a token is a BIND TTL. BIND accepts plain seconds
// and compact unit sequences such as 1h30m.
func isZoneTTL(t string) bool {
	if t == "" {
		return false
	}
	i := 0
	for i < len(t) {
		start := i
		for i < len(t) && t[i] >= '0' && t[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
		if i == len(t) {
			return true
		}
		switch t[i] {
		case 's', 'S', 'm', 'M', 'h', 'H', 'd', 'D', 'w', 'W':
			i++
		default:
			return false
		}
	}
	return true
}

func zoneRecordFields(line string) []string {
	var b strings.Builder
	b.Grow(len(line))
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		if escaped {
			escaped = false
			b.WriteByte(line[i])
			continue
		}
		switch line[i] {
		case '\\':
			if inQuote {
				escaped = true
			}
			b.WriteByte(line[i])
		case '"':
			inQuote = !inQuote
			b.WriteByte(line[i])
		case '(', ')':
			if inQuote {
				b.WriteByte(line[i])
			} else {
				b.WriteByte(' ')
			}
		default:
			b.WriteByte(line[i])
		}
	}
	return strings.Fields(b.String())
}

func zoneDirectiveFingerprint(fields []string) (string, bool) {
	switch strings.ToUpper(fields[0]) {
	case "$INCLUDE", "$GENERATE":
		return "DIRECTIVE " + strings.ToUpper(fields[0]) + " " + strings.Join(fields[1:], " "), true
	}
	return "", false
}

func continuationStartsZoneEntry(raw, line string) bool {
	if raw == "" || raw[0] == ' ' || raw[0] == '\t' {
		return false
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "$") {
		return true
	}
	fields := zoneRecordFields(line)
	if len(fields) < 2 {
		return false
	}
	typ, _ := zoneRecordType(fields[1:])
	return isZoneRecordType(typ)
}

func isZoneRecordType(typ string) bool {
	switch typ {
	case "A", "AAAA", "CAA", "CNAME", "DNAME", "DNSKEY", "DS", "HTTPS",
		"LOC", "MX", "NAPTR", "NS", "PTR", "SOA", "SPF", "SRV", "SSHFP",
		"SVCB", "TLSA", "TXT":
		return true
	}
	if !strings.HasPrefix(typ, "TYPE") {
		return false
	}
	_, err := strconv.ParseUint(strings.TrimPrefix(typ, "TYPE"), 10, 16)
	return err == nil
}

func canonicalMXPreference(s string) string {
	if !isDecimalUint16(s) {
		return s
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return s
	}
	return strconv.FormatUint(n, 10)
}

func isDecimalUint16(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 16)
	return err == nil
}

func canonicalIPLiteral(typ, s string) string {
	if strings.Contains(s, "%") {
		return s
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	switch typ {
	case "A":
		if !addr.Is4() {
			return s
		}
	case "AAAA":
		if !addr.Is6() {
			return s
		}
	default:
		return s
	}
	return addr.String()
}

func isApexOrWildcard(fqdn, origin string) bool {
	return fqdn == origin || strings.HasPrefix(fqdn, "*.")
}

func toFQDN(name, origin string) string {
	name = strings.TrimSpace(name)
	origin = canonicalZoneName(origin)
	if name == "" || name == "@" {
		return origin
	}
	if strings.HasSuffix(name, ".") {
		return canonicalZoneName(name)
	}
	if origin == "." {
		return canonicalZoneName(name)
	}
	return canonicalZoneName(name + "." + origin)
}

func canonicalZoneName(s string) string {
	s = strings.TrimSpace(s)
	if s == "." {
		return "."
	}
	if strings.HasSuffix(s, ".") {
		s = strings.TrimSuffix(s, ".")
		if s == "" {
			return "."
		}
		return lowerASCII(s) + "."
	}
	if s == "" {
		return "."
	}
	return lowerASCII(s) + "."
}

func lowerASCII(s string) string {
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if !changed {
				b.Grow(len(s))
				b.WriteString(s[:i])
				changed = true
			}
			c += 'a' - 'A'
		}
		if changed {
			b.WriteByte(c)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func stripZoneComment(line string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		if escaped {
			escaped = false
			continue
		}
		switch line[i] {
		case '\\':
			if inQuote {
				escaped = true
			}
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				return line[:i]
			}
		}
	}
	return line
}

func zoneParenDelta(line string) int {
	inQuote := false
	escaped := false
	delta := 0
	for i := 0; i < len(line); i++ {
		if escaped {
			escaped = false
			continue
		}
		switch line[i] {
		case '\\':
			if inQuote {
				escaped = true
			}
		case '"':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				delta++
			}
		case ')':
			if !inQuote {
				delta--
			}
		}
	}
	return delta
}

func zoneMalformedParenSuffix(line string) string {
	if !zoneParensMalformed(line) {
		return ""
	}
	return " MALFORMED_PARENS " + strings.TrimSpace(line)
}

func zoneParensMalformed(line string) bool {
	inQuote := false
	escaped := false
	depth := 0
	for i := 0; i < len(line); i++ {
		if escaped {
			escaped = false
			continue
		}
		switch line[i] {
		case '\\':
			if inQuote {
				escaped = true
			}
		case '"':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				if zoneParenAttachedToToken(line, i) {
					return true
				}
				depth++
			}
		case ')':
			if !inQuote {
				if zoneParenAttachedToToken(line, i) {
					return true
				}
				depth--
				if depth < 0 {
					return true
				}
			}
		}
	}
	return depth != 0
}

func zoneParenAttachedToToken(line string, i int) bool {
	return (i > 0 && !isZoneSpace(line[i-1])) || (i+1 < len(line) && !isZoneSpace(line[i+1]))
}

func isZoneSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

func hashSortedRecords(recs []string) string {
	sort.Strings(recs)
	n := 0
	for _, rec := range recs {
		if n == 0 || rec != recs[n-1] {
			recs[n] = rec
			n++
		}
	}
	return hashBytes([]byte(strings.Join(recs[:n], "\n")))
}

const (
	autoSSLLogDir  = "/var/cpanel/logs/autossl"
	maxAutoSSLRuns = 10000
	// maxAutoSSLFindings is per account and scan; one more finding counts
	// the rest.
	maxAutoSSLFindings = 20
	// No AutoSSL certificate is valid for longer. A domain that has been away
	// for this long can only get a new one, never a renewal.
	autoSSLCertLifetime = 90 * 24 * time.Hour
	// maxAutoSSLNames bounds the new names a log keeps from its certificate
	// lines, and those from its list of names asked for.
	maxAutoSSLNames = 1000

	autoSSLName       = `[\p{L}\p{M}\p{N}.*_-]+`
	autoSSLQuotedName = `\x{201C}(` + autoSSLName + `)\x{201D}`
	autoSSLGroup      = `\((` + autoSSLName + `):((?: ` + autoSSLName + `)+)\)`
)

var (
	// autoSSLReadBudget bounds the log text one scan reads. The next scan
	// goes on from there.
	autoSSLReadBudget int64 = 32 << 20
	// maxAutoSSLDomains bounds the domains remembered per account.
	maxAutoSSLDomains = 10000

	autoSSLGroupRE       = regexp.MustCompile("^" + autoSSLGroup)
	autoSSLInstallingRE  = regexp.MustCompile(`^Installing ` + autoSSLQuotedName + `\x{2019}s new certificate(?: \x{2026})?$`)
	autoSSLCertificateRE = regexp.MustCompile(`^Certificate #\d+: ` + autoSSLQuotedName + `(?: only| and ` + autoSSLQuotedName + `| and ([\d,]+) other domains?)$`)
)

// autoSSLServiceNames are the names cPanel puts into the certificate of a
// domain beside the domain itself.
var autoSSLServiceNames = map[string]bool{
	"*": true, "www": true, "mail": true, "webmail": true, "cpanel": true, "whm": true, "webdisk": true,
	"cpcontacts": true, "cpcalendars": true, "autodiscover": true, "autoconfig": true,
}

// A certificate can be listed before the results of several websites. Match
// it to the request by name, never by the order of the installation results.
type autoSSLOrder struct {
	Asked  []string `json:"asked,omitempty"`
	Quoted []string `json:"quoted,omitempty"`
	Hidden int      `json:"hidden,omitempty"`
}

type autoSSLRun struct {
	Read int64 `json:"read"`
	// Baseline is the end of the historical text, even when reading that
	// history takes several scans. Skip drains a line that crossed the limit.
	Backlog  int64                    `json:"backlog,omitempty"`
	Baseline int64                    `json:"baseline,omitempty"`
	Skip     bool                     `json:"skip,omitempty"`
	Orders   map[string]*autoSSLOrder `json:"orders,omitempty"`
	Partial  bool                     `json:"partial,omitempty"`
	Site     string                   `json:"site,omitempty"`
	// Rebuilt only if another certificate line needs the index.
	byName map[string]*autoSSLOrder
	quoted int
}

func (r *autoSSLRun) pending() int {
	n := len(r.Orders)
	for _, order := range r.Orders {
		n += len(order.Asked) + len(order.Quoted)
	}
	return n
}

func (r *autoSSLRun) reset() {
	*r = autoSSLRun{Read: r.Read, Baseline: r.Baseline, Backlog: r.Backlog}
}

// A restore can bring names back in batches or under another account.
// Retain fingerprints of the dropped history and its replacement until
// renewal is no longer possible. Never let a full account suppress another
// account's unrelated names.
type autoSSLOverflow struct {
	Names []string `json:"names"`
	Until int64    `json:"until"`
	Full  bool     `json:"full,omitempty"`
}

func (s *autoSSLState) dropped(account, domain string) {
	o := s.Overflow[account]
	if o == nil {
		o = &autoSSLOverflow{}
		s.Overflow[account] = o
	}
	o.Until = s.until
	if o.Full {
		return
	}
	key := hashBytes([]byte(domain))[:32]
	if s.pruned[key] {
		return
	}
	if len(o.Names) >= 2*maxAutoSSLDomains {
		o.Full = true
		return
	}
	o.Names = append(o.Names, key)
	s.pruned[key] = true
}

func (s *autoSSLState) wasPruned(domain string) bool {
	return len(s.pruned) > 0 && s.pruned[hashBytes([]byte(domain))[:32]]
}

type autoSSLState struct {
	Overflow map[string]*autoSSLOverflow `json:"overflow,omitempty"`
	until    int64
	pruned   map[string]bool
	// Runs holds the logs still on disk.
	Runs map[string]*autoSSLRun `json:"runs"`
	// Domains lists by account the domains whose certificates are no longer
	// new: 0 while the domain is on this host, else when it was last seen. A
	// nil list means the account has too many to remember.
	Domains map[string]map[string]int64 `json:"domains"`
}

func (s *autoSSLState) remember(account, domain string, gone int64) {
	domains, ok := s.Domains[account]
	if ok && domains == nil {
		s.dropped(account, domain)
		return
	}
	if domains == nil {
		domains = make(map[string]int64)
		s.Domains[account] = domains
	}
	domains[domain] = gone
	if len(domains) > maxAutoSSLDomains {
		for name := range domains {
			s.dropped(account, name)
		}
		s.Domains[account] = nil
	}
}

// CheckSSLCertIssuance reports the first certificate AutoSSL installs for a
// domain. Attackers may issue certificates for phishing domains using
// compromised accounts. Renewals are routine and stay quiet.
func CheckSSLCertIssuance(ctx context.Context, _ *config.Config, store *state.Store) []alert.Finding {
	entries, err := osFS.ReadDir(autoSSLLogDir)
	if err != nil && !os.IsNotExist(err) {
		markCheckIncomplete(ctx, "ssl_certs")
		return nil
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() })
	if len(entries) > maxAutoSSLRuns {
		markCheckIncomplete(ctx, "ssl_certs")
		entries = entries[len(entries)-maxAutoSSLRuns:] // names are dates
	}

	key := "_ssl_autossl_count"
	raw, _ := store.GetRaw(key)
	var prev autoSSLState
	if json.Unmarshal([]byte(raw), &prev) != nil {
		prev = autoSSLState{}
	}
	// Older releases stored a count or the log names, without domains.
	first := prev.Domains == nil
	next := autoSSLState{Runs: make(map[string]*autoSSLRun), Domains: make(map[string]map[string]int64)}

	// Take the log sizes before the domain map: every domain named up to
	// there is in the map unless it was removed again.
	type unreadLog struct {
		name, path string
		size       int64
	}
	var unread, fresh []unreadLog
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil
		}
		name := entry.Name()
		path := filepath.Join(autoSSLLogDir, name, "txt")
		run := prev.Runs[name]
		if run == nil {
			run = &autoSSLRun{}
		}
		next.Runs[name] = run
		info, statErr := osFS.Stat(path)
		if statErr != nil {
			if first && !os.IsNotExist(statErr) {
				run.Baseline = -1
			}
			markCheckIncomplete(ctx, "ssl_certs")
			continue
		}
		if first || run.Baseline < 0 {
			run.Baseline = info.Size()
		}
		if info.Size() < run.Read {
			*run = autoSSLRun{}
		}
		if info.Size() > run.Read {
			log := unreadLog{name, path, info.Size()}
			if run.Backlog > run.Read {
				unread = append(unread, log)
			} else {
				fresh = append(fresh, log)
			}
		}
	}
	data, err := osFS.ReadFile("/etc/userdomains")
	if err != nil {
		if len(entries) > 0 || !os.IsNotExist(err) {
			markCheckIncomplete(ctx, "ssl_certs")
		}
		return nil
	}
	owners := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		domain, owner := parseUserDomain(line)
		if domain == "" || owner == "" || owner == "nobody" {
			continue
		}
		if name := autoSSLNameKey(domain); name != "" {
			owners[name] = owner
		}
	}
	present := make(map[string]int)
	for _, owner := range owners {
		present[owner]++
	}
	now := time.Now()
	next.carryAutoSSLDomains(prev, owners, present, now)
	accountOf := make(map[string]string)
	for account, domains := range next.Domains {
		for domain := range domains {
			accountOf[domain] = account
		}
	}

	var findings []alert.Finding
	listed, more := make(map[string]int), make(map[string][]string)
	record := func(site, domain string, historical bool) {
		account, gone := owners[domain], int64(0)
		if account == "" {
			account, gone = owners[site], now.Unix()
			if account == "" {
				account = accountOf[site]
			}
		}
		if known, ok := accountOf[domain]; ok {
			next.remember(known, domain, gone)
			return
		}
		if domains, ok := next.Domains[account]; ok && domains == nil {
			next.dropped(account, domain)
			markCheckIncomplete(ctx, "ssl_certs")
			return
		}
		uncertain := next.wasPruned(domain)
		next.remember(account, domain, gone)
		accountOf[domain] = account
		if historical {
			return
		}
		if uncertain {
			markCheckIncomplete(ctx, "ssl_certs")
			return
		}
		if listed[account] == maxAutoSSLFindings {
			more[account] = append(more[account], domain)
			return
		}
		listed[account]++
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "ssl_cert_issued",
			Message:  "First AutoSSL certificate for new domain " + domain,
			Details:  "AutoSSL installed the certificate on the website " + site + ".",
			TenantID: account,
			Domain:   domain,
		})
	}
	// Bound saved parser context across runs, not just within a line.
	room := maxAutoSSLRuns
	for _, run := range next.Runs {
		room -= run.pending()
	}
	budget := autoSSLReadBudget
	if first {
		// Months of logs are waiting. Leaving most of them would report an
		// incomplete check for many scans in a row.
		budget *= 16
	}
	// Finish the previous batch before following new appends. Otherwise an
	// earlier run growing by a full budget per scan can starve every later run.
	for _, log := range append(unread, fresh...) {
		if ctx.Err() != nil {
			return findings
		}
		run := next.Runs[log.name]
		end := log.size
		if run.Backlog > run.Read {
			end = min(end, run.Backlog)
		}
		size := min(end-run.Read, budget)
		run.Backlog = 0
		if size < end-run.Read {
			run.Backlog = end
		}
		room += run.pending()
		read, readErr := readAutoSSLLines(log.path, run.Read, size, func(line string, cut, ended bool, offset int64) {
			if run.Skip {
				run.Skip = !ended
				return
			}
			installed, complete := run.next(line, cut, owners, accountOf)
			run.Skip = !ended
			if !complete || !ended {
				markCheckIncomplete(ctx, "ssl_certs")
			}
			for _, name := range installed {
				record(autoSSLDomain(installed[0], owners, accountOf), autoSSLDomain(name, owners, accountOf), offset <= run.Baseline)
			}
		})
		run.Read += read
		if readErr != nil {
			run.Backlog = 0
		}
		if run.Read >= run.Baseline {
			run.Baseline = 0
		}
		if n := run.pending(); n > room {
			run.Orders = nil
			run.Partial = true
			markCheckIncomplete(ctx, "ssl_certs")
		} else {
			room -= n
		}
		run.byName = nil
		budget -= size
		if readErr != nil || run.Read < log.size {
			markCheckIncomplete(ctx, "ssl_certs")
		}
	}

	for _, account := range slices.Sorted(maps.Keys(more)) {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "ssl_cert_issued",
			Message:  fmt.Sprintf("First AutoSSL certificates for %d more new domains of %s", len(more[account]), autoSSLAccountLabel(account)),
			Details:  truncate(strings.Join(more[account], " "), 300),
			TenantID: account,
		})
	}
	for domain, account := range owners {
		if domains, ok := next.Domains[account]; ok && domains == nil && present[account] > maxAutoSSLDomains {
			next.dropped(account, domain)
		}
	}
	for _, account := range slices.Sorted(maps.Keys(next.Domains)) {
		if next.Domains[account] == nil && (account == "" || present[account] > 0) {
			findings = append(findings, alert.Finding{
				Severity: alert.Warning,
				Check:    "ssl_cert_issued",
				Message:  "AutoSSL certificates not checked: too many domains in " + autoSSLAccountLabel(account),
				Details:  "CSM cannot distinguish new domains from renewals while this account exceeds its history limit.",
				TenantID: account,
			})
		}
	}
	value, _ := json.Marshal(next)
	recordScanReference(ctx, store, key, raw, string(value), len(findings) > 0)
	return findings
}

func autoSSLAccountLabel(account string) string {
	if account == "" {
		return "an unknown account"
	}
	return "account " + account
}

// carryAutoSSLDomains fills s with the domains prev remembers, under their
// present owner. A domain that left the host is kept while its certificate
// can still be renewed: a restore takes an account away for a while. On the
// first scan every present domain counts as known.
func (s *autoSSLState) carryAutoSSLDomains(prev autoSSLState, owners map[string]string, present map[string]int, now time.Time) {
	s.until = now.Add(autoSSLCertLifetime).Unix()
	s.Overflow = make(map[string]*autoSSLOverflow)
	s.pruned = make(map[string]bool)
	for account, o := range prev.Overflow {
		if o != nil && o.Until > now.Unix() {
			s.Overflow[account] = o
			for _, key := range o.Names {
				s.pruned[key] = true
			}
		}
	}
	for account, domains := range prev.Domains {
		if o := s.Overflow[account]; domains == nil && o != nil && (o.Full || present[account] == 0 || present[account] > maxAutoSSLDomains) {
			s.Domains[account] = nil
		}
	}
	for account, domains := range prev.Domains {
		for domain, gone := range domains {
			if owner := owners[domain]; owner != "" {
				s.remember(owner, domain, 0)
				continue
			}
			if gone == 0 {
				gone = now.Unix()
			}
			if now.Sub(time.Unix(gone, 0)) < autoSSLCertLifetime {
				s.remember(account, domain, gone)
			}
		}
	}
	for domain, owner := range owners {
		domains, dropped := prev.Domains[owner]
		recovered := dropped && domains == nil && s.Overflow[owner] == nil
		if prev.Domains == nil || recovered || s.wasPruned(domain) {
			if current, ok := s.Domains[owner]; ok && current == nil {
				continue
			}
			s.remember(owner, domain, 0)
		}
	}
}

// readAutoSSLLines passes the complete lines in size bytes at offset to fn
// and returns how many bytes they take. A line still being written is left
// for the next scan. An overlong line is passed cut.
func readAutoSSLLines(path string, offset, size int64, fn func(line string, cut, ended bool, offset int64)) (int64, error) {
	if size <= 0 {
		return 0, nil
	}
	f, err := osFS.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	counter := &countingReader{r: io.LimitReader(f, size)}
	br := bufio.NewReaderSize(counter, 64*1024)
	var read int64
	for {
		line, truncated, err := readBoundedLineLog(br, maxLogLineBytes)
		if err == nil || truncated {
			read = counter.n - int64(br.Buffered())
			fn(line, truncated, err == nil, offset+read)
		}
		if errors.Is(err, io.EOF) {
			return read, nil
		}
		if err != nil {
			return read, err
		}
	}
}

// Only complete, timestamped messages count. Error text can itself contain
// quoted names, a request group, or an installation message.
func (r *autoSSLRun) next(line string, cut bool, owners, known map[string]string) ([]string, bool) {
	site := r.Site
	r.Site = ""
	var order *autoSSLOrder
	if site != "" {
		order = r.Orders[site]
		if order == nil {
			order = r.Orders[""]
		}
		delete(r.Orders, site)
		delete(r.Orders, "")
		if order != nil && r.byName != nil {
			delete(r.byName, site)
			for _, name := range order.Asked {
				delete(r.byName, name)
			}
			r.quoted -= len(order.Quoted)
		}
	}
	stamp, text, ok := strings.Cut(line, "]")
	if !ok || !strings.HasPrefix(stamp, "[") {
		return nil, site == ""
	}
	if _, err := time.Parse(time.RFC3339, stamp[1:]); err != nil {
		return nil, site == ""
	}
	text = strings.TrimSpace(text)
	if site != "" && !cut && text == "Success!" {
		names := []string{site}
		if order == nil {
			return names, false
		}
		names = append(names, order.Quoted...)
		if len(order.Quoted) > 0 && order.Hidden == 0 {
			return names, true
		}
		return append(names, order.Asked...), !r.Partial && len(order.Asked) >= len(order.Quoted)+order.Hidden && len(order.Asked) > 0
	}
	switch {
	case strings.HasPrefix(text, "The system has completed "):
		r.reset()
	case strings.HasPrefix(text, "The system will attempt to renew "):
		r.reset()
		r.request(text, owners, known)
		r.Partial = r.Partial || cut
	case strings.HasPrefix(text, "Certificate #"):
		if cut || !r.certificate(text) {
			r.Partial = true
			return nil, false
		}
	case strings.HasPrefix(text, "Installing “"):
		match := autoSSLInstallingRE.FindStringSubmatch(text)
		if cut || match == nil {
			return nil, false
		}
		r.Site = autoSSLNameKey(match[1])
		return nil, r.Site != ""
	}
	return nil, true
}

func (r *autoSSLRun) request(text string, owners, known map[string]string) {
	r.Orders = make(map[string]*autoSSLOrder)
	rest, ok := strings.CutPrefix(text, "The system will attempt to renew the SSL certificate")
	rest, _ = strings.CutPrefix(rest, "s")
	rest, forSites := strings.CutPrefix(rest, " for ")
	if !ok || !forSites {
		r.Partial = true
		return
	}
	room := maxAutoSSLNames
	for {
		group := autoSSLGroupRE.FindStringSubmatch(rest)
		if group == nil || len(r.Orders) >= maxAutoSSLNames {
			r.Partial = true
			return
		}
		site := autoSSLNameKey(group[1])
		if site == "" || r.Orders[site] != nil {
			r.Partial = true
			return
		}
		order := &autoSSLOrder{}
		r.Orders[site] = order
		for field := range strings.FieldsSeq(group[2]) {
			name := autoSSLNameKey(field)
			if name == "" {
				r.Partial = true
				continue
			}
			if _, ok := known[autoSSLDomain(name, owners, known)]; !ok {
				if room == 0 {
					r.Partial = true
					continue
				}
				room--
			}
			order.Asked = append(order.Asked, name)
		}
		rest = rest[len(group[0]):]
		if rest == "." {
			return
		}
		switch {
		case strings.HasPrefix(rest, ", and "):
			rest = rest[6:]
		case strings.HasPrefix(rest, " and "):
			rest = rest[5:]
		case strings.HasPrefix(rest, ", "):
			rest = rest[2:]
		default:
			r.Partial = true
			return
		}
	}
}

func (r *autoSSLRun) certificate(text string) bool {
	match := autoSSLCertificateRE.FindStringSubmatch(text)
	if match == nil {
		return false
	}
	if r.byName == nil {
		r.byName = make(map[string]*autoSSLOrder)
		r.quoted = 0
		for site, order := range r.Orders {
			r.quoted += len(order.Quoted)
			for _, name := range append([]string{site}, order.Asked...) {
				if prev, ok := r.byName[name]; ok && prev != order {
					r.byName[name] = nil
				} else {
					r.byName[name] = order
				}
			}
		}
	}
	var order *autoSSLOrder
	var quoted []string
	for _, field := range match[1:3] {
		if field == "" {
			continue
		}
		name := autoSSLNameKey(field)
		if name == "" || r.quoted >= maxAutoSSLNames {
			return false
		}
		if candidate, ok := r.byName[name]; ok {
			if candidate == nil || order != nil && order != candidate {
				return false
			}
			order = candidate
		}
		quoted = append(quoted, name)
		r.quoted++
	}
	if order == nil {
		if len(r.Orders) > 0 && r.Orders[""] == nil {
			return false
		}
		if r.Orders == nil {
			r.Orders = make(map[string]*autoSSLOrder)
		}
		if r.Orders[""] == nil {
			r.Orders[""] = &autoSSLOrder{}
		}
		order = r.Orders[""]
	}
	order.Quoted = append(order.Quoted, quoted...)
	if match[3] != "" {
		n, err := strconv.ParseUint(strings.ReplaceAll(match[3], ",", ""), 10, 32)
		if err != nil || n == 0 || n > maxLogLineBytes {
			return false
		}
		order.Hidden += int(n)
	}
	return true
}

// Keep the full name until the installation. A service name can become a
// separate website between scans. Never pin a whole log line for one name.
func autoSSLNameKey(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) > 4*253 {
		return ""
	}
	ascii, err := idna.ToASCII(name)
	if err != nil || len(ascii) > 253 || !strings.Contains(ascii, ".") {
		return ""
	}
	return strings.Clone(ascii)
}

func autoSSLDomain(name string, owners, known map[string]string) string {
	if _, ok := known[name]; !ok && owners[name] == "" {
		if label, domain, _ := strings.Cut(name, "."); autoSSLServiceNames[label] && strings.Contains(domain, ".") {
			return domain
		}
	}
	return name
}
