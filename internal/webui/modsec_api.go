package webui

import (
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/store"
)

func (s *Server) handleModSec(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, r, "modsec.html", map[string]string{
		"Hostname": s.cfg.Hostname,
	})
}

// modsecBlockView is an aggregated view of blocks per IP+rule. Phase 8.4
// extends the response with first_seen / last_seen_iso (RFC3339), top_uris,
// domain_count, and sample_events so the workbench can drive the detail
// panel without a second round trip. The extra fields are additive; legacy
// field names keep their JSON keys.
type modsecBlockView struct {
	IP           string              `json:"ip"`
	Country      string              `json:"country"`
	CountryName  string              `json:"country_name"`
	RuleID       string              `json:"rule_id"`
	Description  string              `json:"description"`
	Domains      string              `json:"domains"`
	DomainList   []string            `json:"domain_list,omitempty"`
	DomainCount  int                 `json:"domain_count"`
	Hits         int                 `json:"hits"`
	LastSeen     time.Time           `json:"last_seen,omitzero"`
	FirstSeen    time.Time           `json:"first_seen,omitzero"`
	TopURIs      []string            `json:"top_uris"`
	SampleEvents []modsecSampleEvent `json:"sample_events"`
	Escalated    bool                `json:"escalated"`
	// Denied records a request denial independently of any firewall escalation.
	Denied bool `json:"denied"`
}

// modsecSampleEvent is a compact per-IP event included in the grouped
// blocks response so the UI can show recent activity without a second
// call to /api/v1/modsec/events.
type modsecSampleEvent struct {
	Time     time.Time `json:"time"`
	RuleID   string    `json:"rule_id"`
	Hostname string    `json:"hostname"`
	URI      string    `json:"uri"`
	Severity string    `json:"severity"`
}

// modsecEventView is a single ModSecurity event. The UI renders Time in the
// operator's time zone and sorts on it.
type modsecEventView struct {
	Time     time.Time `json:"time"`
	IP       string    `json:"ip"`
	Country  string    `json:"country"`
	RuleID   string    `json:"rule_id"`
	Hostname string    `json:"hostname"`
	URI      string    `json:"uri"`
	Severity string    `json:"severity"`
}

// apiModSecStats returns 24h summary stats for ModSecurity blocks.
func (s *Server) apiModSecStats(w http.ResponseWriter, r *http.Request) {
	findings, truncated := s.modsecFindingsWithTruncation(r)
	findings = deduplicateModSecFindings(findings)

	uniqueIPs := make(map[string]bool)
	ruleCounts := make(map[string]int)
	escalated := 0

	total := 0
	for _, f := range findings {
		// The blocks table lists escalated IPs, so they count as IPs, but
		// not as events or rule hits.
		if ip := extractModSecIP(f); ip != "" {
			uniqueIPs[ip] = true
		}
		if isModSecEscalation(f.Check) {
			escalated++
			continue
		}
		total++
		rule := extractModSecRule(f)
		if rule != "" {
			ruleCounts[rule]++
		}
	}

	topRule := "--"
	topCount := 0
	for rule, count := range ruleCounts {
		if count > topCount {
			topCount = count
			topRule = rule
		}
	}

	if truncated {
		w.Header().Set("X-CSM-Truncated", "1")
	}
	writeJSON(w, map[string]interface{}{
		"truncated":  truncated,
		"total":      total,
		"unique_ips": len(uniqueIPs),
		"escalated":  escalated,
		"top_rule":   topRule,
	})
}

const (
	// modsecFindingsScanCap bounds the 24h history read before per-IP
	// aggregation starts. The aggregate map has its own cap below, but
	// the handler still needs a findings cap for hosts seeing one or two
	// hot IP+rule pairs millions of times.
	modsecFindingsScanCap = 10000

	// modsecBlocksMaxAggregates caps the IP+rule aggregation map so a host
	// with millions of unique ModSec rule hits cannot OOM the daemon by
	// asking for /api/v1/modsec/blocks. Existing aggregates keep updating
	// after the cap is reached; new IP+rule keys past the cap are dropped
	// silently with the X-CSM-Truncated response header set so monitoring
	// can flag the condition. Default sized for ~50 MB peak: 50000 entries
	// times a few hundred bytes per aggregate.
	modsecBlocksMaxAggregates = 50000
)

// apiModSecBlocks returns aggregated blocks per IP+rule for the last 24h.
func (s *Server) apiModSecBlocks(w http.ResponseWriter, r *http.Request) {
	findings, truncated := s.modsecFindingsWithTruncation(r)
	findings = deduplicateModSecFindings(findings)

	type blockAgg struct {
		ip          string
		ruleID      string
		description string
		domains     map[string]bool
		uriCounts   map[string]int
		hits        int
		firstSeen   time.Time
		lastSeen    time.Time
		escalated   bool
		denied      bool
		samples     []modsecSampleEvent // newest-first, capped at 3
	}

	byBlock := make(map[string]*blockAgg)
	// byIP indexes the aggregates per address, so marking escalated
	// addresses does not scan every aggregate once per address.
	byIP := make(map[string][]*blockAgg)
	escalatedIPs := make(map[string]bool)

	blockKey := func(ip, rule string) string {
		return ip + "\x00" + rule
	}

	for _, f := range findings {
		if isModSecEscalation(f.Check) {
			ip := extractModSecIP(f)
			if ip != "" {
				escalatedIPs[ip] = true
			}
			continue
		}

		ip := extractModSecIP(f)
		if ip == "" {
			continue
		}

		rule := extractModSecRule(f)
		desc := extractModSecDescription(f)
		domain := extractModSecHostname(f)
		uri := extractModSecURI(f)

		key := blockKey(ip, rule)
		agg, ok := byBlock[key]
		if !ok {
			if len(byBlock) >= modsecBlocksMaxAggregates {
				truncated = true
				continue
			}
			agg = &blockAgg{
				ip:          ip,
				ruleID:      rule,
				description: desc,
				domains:     make(map[string]bool),
				uriCounts:   make(map[string]int),
				firstSeen:   f.Timestamp,
			}
			byBlock[key] = agg
			byIP[ip] = append(byIP[ip], agg)
		}
		agg.hits++
		if f.Check != "modsec_warning_realtime" {
			agg.denied = true
		}
		if agg.firstSeen.IsZero() || f.Timestamp.Before(agg.firstSeen) {
			agg.firstSeen = f.Timestamp
		}
		if f.Timestamp.After(agg.lastSeen) {
			agg.lastSeen = f.Timestamp
			if rule != "" {
				agg.ruleID = rule
			}
			if desc != "" {
				agg.description = desc
			}
		}
		if agg.description == "" && desc != "" {
			agg.description = desc
		}
		// Skip server IPs and empty hostnames - only show actual domain names.
		// ModSecurity logs the server IP as hostname when the request doesn't
		// match a specific vhost (e.g. direct IP access, SNI mismatch).
		if domain != "" && !looksLikeIP(domain) {
			agg.domains[domain] = true
		}
		if uri != "" {
			agg.uriCounts[uri]++
		}
		if len(agg.samples) < 3 {
			agg.samples = append(agg.samples, modsecSampleEvent{
				Time:     f.Timestamp.UTC(),
				RuleID:   rule,
				Hostname: domain,
				URI:      uri,
				Severity: f.Severity.String(),
			})
		}
	}

	for ip := range escalatedIPs {
		for _, agg := range byIP[ip] {
			agg.escalated = true
		}
		if len(byIP[ip]) == 0 {
			if len(byBlock) >= modsecBlocksMaxAggregates {
				truncated = true
				continue
			}
			byBlock[blockKey(ip, "")] = &blockAgg{
				ip:        ip,
				escalated: true,
				domains:   make(map[string]bool),
				uriCounts: make(map[string]int),
			}
		}
	}

	var result []modsecBlockView
	for _, agg := range byBlock {
		if agg.hits == 0 && !agg.escalated {
			continue
		}
		var domainList []string
		for d := range agg.domains {
			domainList = append(domainList, d)
		}
		sort.Strings(domainList)
		domains := strings.Join(domainList, ", ")
		if len(domains) > 80 {
			domains = domains[:77] + "..."
		}

		topURIs := topKeysByCount(agg.uriCounts, 5)
		country, countryName := s.modsecCountryOf(agg.ip)

		result = append(result, modsecBlockView{
			IP:           agg.ip,
			Country:      country,
			CountryName:  countryName,
			RuleID:       agg.ruleID,
			Description:  agg.description,
			Domains:      domains,
			DomainList:   domainList,
			DomainCount:  len(agg.domains),
			Hits:         agg.hits,
			LastSeen:     agg.lastSeen.UTC(),
			FirstSeen:    agg.firstSeen.UTC(),
			TopURIs:      topURIs,
			SampleEvents: agg.samples,
			Escalated:    agg.escalated,
			Denied:       agg.denied,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Hits != result[j].Hits {
			return result[i].Hits > result[j].Hits
		}
		if result[i].Escalated != result[j].Escalated {
			return result[i].Escalated
		}
		if !result[i].LastSeen.Equal(result[j].LastSeen) {
			return result[i].LastSeen.After(result[j].LastSeen)
		}
		if result[i].IP != result[j].IP {
			return result[i].IP < result[j].IP
		}
		return result[i].RuleID < result[j].RuleID
	})

	if truncated {
		w.Header().Set("X-CSM-Truncated", "1")
	}
	writeItems(w, result, map[string]interface{}{
		"total": len(result), "offset": 0, "limit": modsecBlocksMaxAggregates, "truncated": truncated,
	})
}

// apiModSecEvents returns the most recent individual ModSecurity events.
func (s *Server) apiModSecEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}

	findings, truncated := s.modsecFindingsWithTruncation(r)
	findings = deduplicateModSecFindings(findings)

	result := make([]modsecEventView, 0, limit)
	total := 0
	for _, f := range findings {
		if isModSecEscalation(f.Check) {
			continue
		}
		total++
		if len(result) >= limit {
			continue
		}
		ip := extractModSecIP(f)
		country, _ := s.modsecCountryOf(ip)
		result = append(result, modsecEventView{
			Time:     f.Timestamp.UTC(),
			IP:       ip,
			Country:  country,
			RuleID:   extractModSecRule(f),
			Hostname: extractModSecHostname(f),
			URI:      extractModSecURI(f),
			Severity: f.Severity.String(),
		})
	}

	writeCapped(w, result, total, limit, map[string]interface{}{"truncated": truncated})
}

// deduplicateModSecFindings merges Apache + LiteSpeed duplicate events.
// Both log the same block within the same second - keep one with merged fields.
func deduplicateModSecFindings(findings []alert.Finding) []alert.Finding {
	type dedupKey struct {
		second     time.Time
		ip         string
		rule       string
		escalation bool
	}
	seen := make(map[dedupKey]int) // key → index in result
	var result []alert.Finding

	for _, f := range findings {
		ip := extractModSecIP(f)
		rule := extractModSecRule(f)
		ts := f.Timestamp.UTC().Truncate(time.Second)
		// An escalation and its HTTP event share fields but both must survive:
		// the blocks view uses one for ban status and the other for hit counts.
		key := dedupKey{second: ts, ip: ip, rule: rule, escalation: isModSecEscalation(f.Check)}

		if idx, ok := seen[key]; ok {
			// Either log can supply the deny, regardless of arrival order:
			// keep the denying finding and take the richer details.
			kept, other := result[idx], f
			if kept.Check == "modsec_warning_realtime" && other.Check != kept.Check {
				kept, other = other, kept
			}
			if extractModSecHostname(other) != "" && extractModSecHostname(kept) == "" {
				kept.Details = other.Details
			}
			result[idx] = kept
		} else {
			seen[key] = len(result)
			result = append(result, f)
		}
	}
	return result
}

// isModSecRequestCheck admits one finding per logged request plus the
// escalations. Burst and classifier-gap findings repeat a request already
// counted, and posture findings carry no request.
func isModSecRequestCheck(check string) bool {
	switch check {
	case "modsec_block", "modsec_block_realtime", "modsec_warning_realtime":
		return true
	}
	return isModSecEscalation(check)
}

func isModSecEscalation(check string) bool {
	return check == "modsec_block_escalation" || check == "modsec_csm_block_escalation"
}

// modsecWindow maps the optional window query param to a lookback duration.
// Missing or unrecognized values fall back to 24h, which also bounds the read
// since history retention and the scan cap assume roughly a day.
func modsecWindow(r *http.Request) time.Duration {
	switch r.URL.Query().Get("window") {
	case "1h":
		return time.Hour
	case "6h":
		return 6 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// modsecSeverityFilter maps the optional severity query param to a minimum
// severity. ok is false when no (or an unrecognized) filter is requested, in
// which case all severities pass.
func modsecSeverityFilter(r *http.Request) (alert.Severity, bool) {
	return parseSeverity(r.URL.Query().Get("severity"))
}

// modsecCountryOf resolves an IP to its ISO country code and full name via the
// loaded GeoIP database. Returns empty strings when the IP is empty or no
// GeoIP database is loaded.
func (s *Server) modsecCountryOf(ip string) (string, string) {
	if ip == "" {
		return "", ""
	}
	db := s.geoIPDB.Load()
	if db == nil {
		return "", ""
	}
	info := db.Lookup(ip)
	return info.Country, info.CountryName
}

func (s *Server) modsecFindingsWithTruncation(r *http.Request) ([]alert.Finding, bool) {
	db := store.Global()
	if db == nil {
		return nil, false
	}

	cutoff := time.Now().Add(-modsecWindow(r))
	minSev, hasSev := modsecSeverityFilter(r)
	findings := db.SearchHistorySince(cutoff, modsecFindingsScanCap+1, func(f alert.Finding) bool {
		if !isModSecRequestCheck(f.Check) {
			return false
		}
		if hasSev && f.Severity < minSev {
			return false
		}
		return true
	})
	if len(findings) > modsecFindingsScanCap {
		return findings[:modsecFindingsScanCap], true
	}
	return findings, false
}

// --- Field extraction from finding Details ---
// Details format: "Rule: NNNN\nMessage: ...\nHostname: ...\nURI: ..."

func extractModSecIP(f alert.Finding) string {
	if f.SourceIP != "" {
		if ip := net.ParseIP(f.SourceIP); ip != nil {
			return ip.String()
		}
		return ""
	}
	// Older findings may carry only the raw log. Display text includes
	// request data, so it cannot supply an address when the source is unknown.
	raw := f.Details
	if strings.HasPrefix(raw, "Rule: ") {
		raw = extractDetailField(raw, "Raw: ")
	}
	return modsec.ErrorLogClientIP(raw)
}

// extractModSecRule returns the rule number a finding names, a CSM rule under
// its current number so findings from before and after renumbering group.
func extractModSecRule(f alert.Finding) string {
	rule := modsecDetailField(f, "Rule: ", func(r modsec.LogRule) string { return r.ID })
	if id, err := strconv.Atoi(rule); err == nil && modsec.IsCSMRule(id) {
		return strconv.Itoa(modsec.CanonicalRuleID(id))
	}
	return rule
}

// modsecDetailField reads a field the realtime handler stored. Structured
// details keep the raw line too, whose request text can imitate any field, so
// only complete raw-line details from older findings are parsed. A truncated
// prefix can lose the duplicate fields that reveal an imitation.
func modsecDetailField(f alert.Finding, prefix string, field func(modsec.LogRule) string) string {
	if v := extractDetailField(f.Details, prefix); v != "" || strings.HasPrefix(f.Details, "Rule: ") {
		return v
	}
	if strings.HasSuffix(f.Details, "...") {
		return ""
	}
	rule, _ := modsec.ErrorLogRule(f.Details)
	return field(rule)
}

// csmRuleDescriptions provides fallback descriptions for known ModSecurity
// rules.
// LiteSpeed error logs omit the [msg "..."] field, so the log-extracted
// description is often empty. This map ensures the UI always shows a
// meaningful description for rules we define ourselves and common vendor rules.
var csmRuleDescriptions = map[string]string{
	"9900001": "Blocked LEVIATHAN CGI extension access",
	"9900002": "Blocked LEVIATHAN directory access",
	"9900003": "Blocked PHP execution in uploads directory",
	"9900004": "Blocked PHP execution in languages directory",
	"9900005": "Blocked direct wp-config.php access",
	"9900007": "XML-RPC rate limit exceeded",
	"9900008": "Blocked known webshell filename access",
	"9900009": "Blocked GSocket User-Agent",
	"9900100": "WP-Automatic SQLi (CVE-2024-27956)",
	"9900101": "LayerSlider SQLi (CVE-2024-2879)",
	"9900102": "Really Simple Security auth bypass (CVE-2024-10924)",
	"9900103": "LiteSpeed Cache directory traversal (CVE-2024-4345)",
	"9900104": "Ultimate Member SQLi (CVE-2024-1071)",
	"9900105": "Backup Migration RCE (CVE-2023-6553)",
	"9900106": "GiveWP object injection (CVE-2024-5932)",
	"9900107": "WP File Manager arbitrary upload (CVE-2024-3400)",
	"9900110": "PHP object injection attempt",
	"9900111": "Blocked PHP in wp-content/upgrade",
	"9900112": "WordPress user enumeration blocked",
	"9900113": "wp-login brute force rate limit",
	"9900114": "wp-login brute force rate limit",
	"9900115": "Blocked .env file access",
	"9900116": "Blocked scanner probe",
	"9900120": "Blocked wp-coder preview endpoint",
	"9900121": "Blocked wp-coder attributes endpoint",
	"9900122": "Blocked wp2shell exploit tool User-Agent",
	"9900123": "REST batch request counter",
	"9900124": "REST batch endpoint rate limit",
	"9900125": "Blocked wp2shell tool fingerprint",
	"9900126": "Blocked wp2shell tool fingerprint (encoded)",
	"9900127": "Ultimate Member privilege escalation (CVE-2023-3460)",
	// Comodo WAF (CWAF) common rules. Rule IDs in the 21xxxx range are
	// from the Comodo vendor ruleset (e.g. /etc/apache2/conf.d/
	// modsec_vendor_configs/comodo_litespeed/), NOT from OWASP CRS.
	// They were previously mislabeled as "OWASP:" here.
	"210710": "Comodo WAF: Request content type is not allowed by policy",
	"210381": "Comodo WAF: URL encoding abuse attack attempt",
	"214930": "Comodo WAF: Inbound anomaly score threshold exceeded",
	"214940": "Comodo WAF: Outbound anomaly score threshold exceeded",
	"218420": "Comodo WAF: Request content type restriction",
	// OWASP CRS common rules. IDs in the 9xxxxx range are the standard
	// OWASP CRS 3.x schema (920xxx protocol, 930xxx LFI, 941xxx XSS,
	// 942xxx SQLi).
	"920170": "OWASP: Validate GET/HEAD request",
	"920420": "OWASP: Request content type is not allowed by policy",
	"920600": "OWASP: Illegal Accept header",
	"930100": "OWASP: Path traversal attack",
	"930110": "OWASP: Path traversal attack",
	"930120": "OWASP: OS file access attempt",
	"941100": "OWASP: XSS attack detected via libinjection",
	"941160": "OWASP: XSS Filter - Category 1",
	"942100": "OWASP: SQL injection attack detected via libinjection",
}

func extractModSecDescription(f alert.Finding) string {
	if v := modsecDetailField(f, "Message: ", func(r modsec.LogRule) string { return r.Msg }); v != "" {
		return v
	}
	// Fallback: use static description for CSM custom rules when the log
	// format (e.g. LiteSpeed) doesn't include the [msg "..."] field.
	rule := extractModSecRule(f)
	if desc, ok := csmRuleDescriptions[rule]; ok {
		return desc
	}
	return ""
}

func extractModSecHostname(f alert.Finding) string {
	return modsecDetailField(f, "Hostname: ", func(r modsec.LogRule) string { return r.Hostname })
}

func extractModSecURI(f alert.Finding) string {
	return modsecDetailField(f, "URI: ", func(r modsec.LogRule) string { return r.URI })
}

func extractDetailField(details, prefix string) string {
	for _, line := range strings.Split(details, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return ""
}

// looksLikeIP returns true if the string looks like an IP address (not a domain).
func looksLikeIP(s string) bool {
	if len(s) < 7 {
		return false
	}
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return strings.Count(s, ".") == 3
}
