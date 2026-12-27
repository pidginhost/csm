// Package intel turns exim_mainlog deferral lines into operator-facing
// reputation signals: which outbound IPs are being throttled, by which mail
// providers, and for what stated reason. It answers "why is the queue backing
// up" without CSM sitting in the mail path -- it only reads the log the MTA
// already writes.
//
// The parser is deliberate about attacker-controlled content: a deferral line
// echoes a remote server's free-text error, so every parsed field is bounded
// and the line is rejected unless it has the exact exim deferral shape.
package intel

import (
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/mailfwd/inventory"
)

// eximTimeLayout is exim_mainlog's default timestamp ("2026-06-07 10:15:23").
const eximTimeLayout = "2006-01-02 15:04:05"

// maxTextLen bounds the stored remote error text so a hostile MTA cannot bloat
// the report with a multi-kilobyte error string.
const (
	maxAddressLen = 254
	maxDomainLen  = 253
	maxHostLen    = 253
	maxIPLen      = 45
	maxTextLen    = 240
)

// Deferral is one parsed exim "==" deferral event, or a "**" failure read
// by ParseOutcome.
type Deferral struct {
	Time       time.Time
	MessageID  string
	Recipient  string
	Domain     string
	Provider   inventory.ProviderClass
	RemoteHost string // the deferring MX (from H=)
	RemoteIP   string // the deferring MX address
	OutboundIP string // this server's sending IP, as echoed in the error, "" if absent
	SMTPCode   string // "421", "" if none
	ReasonCode string // bracketed code (TSS04) or a keyword label (spamhaus, rate_limit)
	Text       string // bounded remote error text
	// Reputation marks a provider refusing this server's address: a rate
	// limit, a Spamhaus listing or a block.
	Reputation bool
}

var (
	// Exim can put a port and connection fields such as X=, CV= and DN="..."
	// between the address and the colon that starts the error.
	hostBoundaryRe = regexp.MustCompile(`\bH=(\S{1,253})\s+\[([0-9a-fA-F:.]{1,45})\](?::\d{1,5})?(?:\s+[A-Z]{1,4}\*?(?:=(?:"(?:[^"\\]|\\.)*"|[^\s"]+))?){0,12}\s*:(?:\s+|$)`)
	smtpCodeRe     = regexp.MustCompile(`\b([45]\d{2})\b`)
	reasonRe       = regexp.MustCompile(`\[([A-Za-z][A-Za-z0-9]{1,7})\]`)
	ipv4Re         = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	whitespaceR    = regexp.MustCompile(`\s+`)
)

// parseDeferralLine parses one exim_mainlog line. ok is false for anything that
// is not a deferral (delivery "=>", arrival "<=", failure "**", blanks, junk).
func parseDeferralLine(line string) (Deferral, bool) {
	p, rest, ok := eximlog.SplitPrefix(line, time.Local)
	if !ok {
		return Deferral{}, false
	}
	return parseDeferral(line, p, rest)
}

// ParseOutcome parses a delivery deferral ("==") or failure ("**") line.
func ParseOutcome(line string) (Deferral, bool) {
	p, rest, ok := eximlog.SplitPrefix(line, time.Local)
	if !ok {
		return Deferral{}, false
	}
	if fields := strings.Fields(rest); len(fields) > 0 && fields[0] == "**" {
		return parseOutcome(line, p, rest, "**")
	}
	return parseDeferral(line, p, rest)
}

// parseDeferral is parseDeferralLine for a line whose prefix is already read.
func parseDeferral(line string, p eximlog.Prefix, rest string) (Deferral, bool) {
	return parseOutcome(line, p, rest, "==")
}

func parseOutcome(line string, p eximlog.Prefix, rest, marker string) (Deferral, bool) {
	// <msgid> == <recipient> ...
	fields := strings.Fields(rest)
	if p.MessageID == "" || len(fields) < 2 || fields[0] != marker {
		return Deferral{}, false
	}

	recipient := strings.Trim(fields[1], "<>")
	if recipient == "" || len(recipient) > maxAddressLen || !strings.Contains(recipient, "@") {
		return Deferral{}, false
	}

	d := Deferral{Recipient: recipient, MessageID: p.MessageID}
	if at := strings.LastIndexByte(recipient, '@'); at >= 0 && at < len(recipient)-1 {
		d.Domain = strings.ToLower(recipient[at+1:])
	}
	if d.Domain == "" || len(d.Domain) > maxDomainLen {
		return Deferral{}, false
	}
	d.Time = p.Time

	errText := fallbackDeferralText(line)
	canExtractOutboundIP := false
	if m := hostBoundaryRe.FindStringSubmatchIndex(line); m != nil {
		d.RemoteHost = line[m[2]:m[3]]
		d.RemoteIP = parseIPLiteral(line[m[4]:m[5]])
		errText = line[m[1]:]
		canExtractOutboundIP = true
	}

	d.Provider = classifyMX(d.RemoteHost)
	if d.Provider == "" {
		d.Provider = inventory.ClassifyAddress(recipient)
	}

	// Exim includes the submitted SMTP command before the provider reply.
	// Sender and recipient text cannot identify a blocked address.
	reply := smtpReply(errText)
	d.SMTPCode = firstSMTPCode(reply)
	if canExtractOutboundIP {
		d.OutboundIP = firstIP(reply)
	}
	d.ReasonCode = classifyReason(reply)
	switch keywordReason(reply) {
	case "rate_limit", "spamhaus", "blocked":
		d.Reputation = true
	}
	d.Text = boundText(errText)

	return d, true
}

// mxProviders maps provider MX host suffixes to the provider class. Google's
// aspmx hosts sit under google.com and googlemail.com, and Microsoft's under
// outlook.com, hosted business domains included
// (*.mail.protection.outlook.com).
var mxProviders = []struct {
	suffix   string
	provider inventory.ProviderClass
}{
	{"google.com", inventory.ProviderGmail},
	{"googlemail.com", inventory.ProviderGmail},
	{"outlook.com", inventory.ProviderOutlook},
	{"yahoodns.net", inventory.ProviderYahoo},
}

// classifyMX returns the provider whose MX host deferred, or "" when the
// host is absent or no known provider's. The suffix must start a label, so
// a look-alike such as google.com.example.net does not match.
func classifyMX(host string) inventory.ProviderClass {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, mx := range mxProviders {
		if host == mx.suffix || strings.HasSuffix(host, "."+mx.suffix) {
			return mx.provider
		}
	}
	return ""
}

func fallbackDeferralText(line string) string {
	if i := strings.Index(line, " defer ("); i >= 0 {
		if j := strings.Index(line[i:], "):"); j >= 0 {
			return strings.TrimSpace(line[i+j+2:])
		}
	}
	return line
}

func parseIPLiteral(s string) string {
	if len(s) > maxIPLen {
		return ""
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return s
}

func firstSMTPCode(s string) string {
	for _, m := range smtpCodeRe.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[2], m[3]
		if smtpCodeIsAddressFragment(s, start, end) {
			continue
		}
		return s[start:end]
	}
	return ""
}

func smtpCodeIsAddressFragment(s string, start, end int) bool {
	if start > 0 {
		switch s[start-1] {
		case '.', ':':
			return true
		}
	}
	if end < len(s) {
		switch s[end] {
		case '.', ':':
			return true
		}
	}
	return false
}

// smtpReply removes the SMTP command Exim prints before the remote text.
func smtpReply(text string) string {
	if !strings.HasPrefix(text, "SMTP error from remote mail server ") {
		return text
	}
	// A colon and space within a quoted local part belongs to the command.
	quoted := false
	for i := 0; i+1 < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case ':':
			if !quoted && text[i+1] == ' ' {
				return text[i+2:]
			}
		}
	}
	return ""
}

func firstIP(s string) string {
	for token := range strings.FieldsFuncSeq(s, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n[](){},;=<>", r)
	}) {
		if ip := net.ParseIP(strings.TrimSuffix(token, ".")); ip != nil {
			return ip.String()
		}
		// Some providers embed the IPv4 address in a lookup URL or append a port.
		if strings.Contains(token, ".") {
			for _, candidate := range ipv4Re.FindAllString(token, -1) {
				if ip := net.ParseIP(candidate); ip != nil {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// classifyReason resolves a stable reason token: a bracketed provider code
// (e.g. TSS04) when present, otherwise a keyword label derived from the error
// text. Returns "" when nothing recognizable is found.
func classifyReason(errText string) string {
	for _, m := range reasonRe.FindAllStringSubmatch(errText, -1) {
		if validReasonCode(m[1]) {
			return m[1]
		}
	}
	return keywordReason(errText)
}

// keywordReason labels error text by keyword, or returns "". The labels after
// "blocked" say why a queued message waits rather than what a provider
// objects to; they come last so text an earlier label matches keeps it.
func keywordReason(errText string) string {
	low := strings.ToLower(errText)
	switch {
	case strings.Contains(low, "spamhaus"):
		return "spamhaus"
	case strings.Contains(low, "unusual rate"), strings.Contains(low, "rate limit"),
		strings.Contains(low, "too many"), strings.Contains(low, "unexpected volume"):
		return "rate_limit"
	case strings.Contains(low, "complaint"):
		return "complaint"
	case strings.Contains(low, "greylist"), strings.Contains(low, "grey-list"),
		strings.Contains(low, "try again later"):
		return "greylist"
	case strings.Contains(low, "blocked"), strings.Contains(low, "blacklist"),
		strings.Contains(low, "listed"):
		return "blocked"
	case strings.Contains(low, "mailbox full"), strings.Contains(low, "mailbox is full"),
		strings.Contains(low, "over quota"), strings.Contains(low, "quota exceeded"):
		return "mailbox_full"
	case strings.Contains(low, "retry time not reached"):
		return "retry_wait"
	case strings.Contains(low, "no route to host"), strings.Contains(low, "network is unreachable"),
		strings.Contains(low, "connection timed out"), strings.Contains(low, "host lookup did not complete"),
		strings.Contains(low, "host not found"), strings.Contains(low, "non-existent host"),
		strings.Contains(low, "unrouteable"):
		return "host_not_found"
	case strings.Contains(low, "refused"), strings.Contains(low, "rejected"),
		strings.Contains(low, "denied"):
		return "refused"
	}
	return ""
}

func validReasonCode(code string) bool {
	upper := strings.ToUpper(code)
	if strings.HasPrefix(upper, "TLS") {
		return false
	}
	trailingDigits := 0
	for i := len(code) - 1; i >= 0; i-- {
		if code[i] < '0' || code[i] > '9' {
			break
		}
		trailingDigits++
	}
	return trailingDigits >= 2
}

func boundText(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.TrimSpace(whitespaceR.ReplaceAllString(s, " "))
	if len(s) <= maxTextLen {
		return s
	}
	// Truncate on a rune boundary: the deferral text is attacker-influenced,
	// so a byte-position cut could split a multi-byte rune and store invalid
	// UTF-8 that JSON would then mangle.
	cut := maxTextLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// ReasonCount is a reason token and how often it occurred.
type ReasonCount struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// ProviderCount is a provider class and how often it appeared.
type ProviderCount struct {
	Provider string `json:"provider"`
	Count    int    `json:"count"`
}

// ProviderRollup aggregates deferrals to one provider class.
type ProviderRollup struct {
	Provider  string        `json:"provider"`
	Deferrals int           `json:"deferrals"`
	Reasons   []ReasonCount `json:"reasons"`
	LastSeen  time.Time     `json:"last_seen,omitzero"`
	Sample    string        `json:"sample"`
}

// OutboundIPRollup aggregates deferrals affecting one of this server's sending
// IPs -- the reputation picture for that address.
type OutboundIPRollup struct {
	IP        string          `json:"ip"`
	Deferrals int             `json:"deferrals"`
	Providers []ProviderCount `json:"providers"`
	Reasons   []ReasonCount   `json:"reasons"`
	LastSeen  time.Time       `json:"last_seen,omitzero"`
}

// Report is the aggregated deferral picture over a window of log lines.
// Lines is how many lines were read. WindowStart and WindowEnd are the times
// of the first and last lines read that carry one, deferral or not; both are
// zero when none does.
type Report struct {
	Deferrals   int                `json:"deferrals"`
	Providers   []ProviderRollup   `json:"providers"`
	OutboundIPs []OutboundIPRollup `json:"outbound_ips"`
	Lines       int                `json:"lines"`
	WindowStart time.Time          `json:"window_start,omitzero"`
	WindowEnd   time.Time          `json:"window_end,omitzero"`
}

// emptyReport returns a zero report with non-nil slices so it serializes as []
// rather than null.
func emptyReport() Report {
	return Report{Providers: []ProviderRollup{}, OutboundIPs: []OutboundIPRollup{}}
}

// BuildReport parses every line and aggregates deferrals by provider and by
// outbound IP. Non-deferral lines are ignored.
func BuildReport(lines []string) Report {
	provAgg := map[string]*provAccum{}
	ipAgg := map[string]*ipAccum{}
	deferrals := 0

	var windowStart, windowEnd time.Time
	for _, line := range lines {
		p, rest, ok := eximlog.SplitPrefix(line, time.Local)
		if !ok {
			continue
		}
		if windowStart.IsZero() {
			windowStart = p.Time
		}
		windowEnd = p.Time
		d, ok := parseDeferral(line, p, rest)
		if !ok {
			continue
		}
		deferrals++

		prov := string(d.Provider)
		pa := provAgg[prov]
		if pa == nil {
			pa = &provAccum{reasons: map[string]int{}}
			provAgg[prov] = pa
		}
		pa.add(d)

		if d.OutboundIP != "" {
			ia := ipAgg[d.OutboundIP]
			if ia == nil {
				ia = &ipAccum{providers: map[string]int{}, reasons: map[string]int{}}
				ipAgg[d.OutboundIP] = ia
			}
			ia.add(d)
		}
	}

	rep := emptyReport()
	rep.Deferrals = deferrals
	rep.Lines = len(lines)
	rep.WindowStart, rep.WindowEnd = windowStart, windowEnd
	for prov, pa := range provAgg {
		rep.Providers = append(rep.Providers, ProviderRollup{
			Provider:  prov,
			Deferrals: pa.count,
			Reasons:   sortedReasons(pa.reasons),
			LastSeen:  pa.lastSeen,
			Sample:    pa.sample,
		})
	}
	for ip, ia := range ipAgg {
		rep.OutboundIPs = append(rep.OutboundIPs, OutboundIPRollup{
			IP:        ip,
			Deferrals: ia.count,
			Providers: sortedProviders(ia.providers),
			Reasons:   sortedReasons(ia.reasons),
			LastSeen:  ia.lastSeen,
		})
	}

	sort.Slice(rep.Providers, func(i, j int) bool {
		if rep.Providers[i].Deferrals != rep.Providers[j].Deferrals {
			return rep.Providers[i].Deferrals > rep.Providers[j].Deferrals
		}
		return rep.Providers[i].Provider < rep.Providers[j].Provider
	})
	sort.Slice(rep.OutboundIPs, func(i, j int) bool {
		if rep.OutboundIPs[i].Deferrals != rep.OutboundIPs[j].Deferrals {
			return rep.OutboundIPs[i].Deferrals > rep.OutboundIPs[j].Deferrals
		}
		return rep.OutboundIPs[i].IP < rep.OutboundIPs[j].IP
	})
	return rep
}

type provAccum struct {
	count    int
	reasons  map[string]int
	lastSeen time.Time
	sample   string
}

func (p *provAccum) add(d Deferral) {
	p.count++
	if d.ReasonCode != "" {
		p.reasons[d.ReasonCode]++
	}
	if d.Time.After(p.lastSeen) {
		p.lastSeen = d.Time
	}
	if p.sample == "" {
		p.sample = d.Text
	}
}

type ipAccum struct {
	count     int
	providers map[string]int
	reasons   map[string]int
	lastSeen  time.Time
}

func (a *ipAccum) add(d Deferral) {
	a.count++
	a.providers[string(d.Provider)]++
	if d.ReasonCode != "" {
		a.reasons[d.ReasonCode]++
	}
	if d.Time.After(a.lastSeen) {
		a.lastSeen = d.Time
	}
}

func sortedReasons(m map[string]int) []ReasonCount {
	out := make([]ReasonCount, 0, len(m))
	for code, n := range m {
		out = append(out, ReasonCount{Code: code, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Code < out[j].Code
	})
	return out
}

func sortedProviders(m map[string]int) []ProviderCount {
	out := make([]ProviderCount, 0, len(m))
	for prov, n := range m {
		out = append(out, ProviderCount{Provider: prov, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Provider < out[j].Provider
	})
	return out
}
