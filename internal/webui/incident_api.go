package webui

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/incident"
)

type timelineEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`               // "finding", "action", "block"
	Severity  string    `json:"severity,omitempty"` // a finding's label; actions have none
	Summary   string    `json:"summary"`
	Details   string    `json:"details,omitempty"`
	Source    string    `json:"source"` // "history", "audit", "firewall"
}

const incidentTimelineEventLimit = 200

// incidentSnapshotScanCap bounds how many incidents the timeline walk
// will inspect from the correlator snapshot per request. Correlators on
// hot hosts can hold thousands of open + recently-closed incidents and
// each one carries a full event timeline; without this cap a single
// /api/v1/incident call can walk hundreds of thousands of timeline
// events before paginating down to incidentTimelineEventLimit. The cap
// is generous (most timelines hit the 200-event ceiling well before the
// 1000-incident ceiling) but bounds worst-case wall time and memory.
const incidentSnapshotScanCap = 1000

func (s *Server) handleIncident(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, r, "incident.html", map[string]string{
		"Hostname": s.cfg.Hostname,
	})
}

func (s *Server) apiIncident(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	account := r.URL.Query().Get("account")
	if ip == "" && account == "" {
		writeJSONError(w, "ip or account parameter is required", http.StatusBadRequest)
		return
	}

	hours := queryInt(r, "hours", 72)
	if hours > 720 {
		hours = 720
	} // max 30 days
	cutoff := time.Now().Add(-time.Duration(hours) * time.Hour)

	var events []timelineEvent

	query := newTimelineQuery(ip, account, s.accountRootDirs())

	dedup := make(map[string]struct{})
	dedupKey := func(t time.Time, summary string) string {
		return t.UTC().Format(time.RFC3339Nano) + "|" + summary
	}
	matchesHistoryQuery := func(f alert.Finding) bool {
		var matched bool
		if alert.IsModSecLogFinding(f.Check) {
			matched = (account != "" && f.TenantID == account) || (ip != "" && query.sameIP(extractModSecIP(f)))
		} else {
			matched = query.matches(f)
		}
		if !matched {
			return false
		}

		summary := f.Check + ": " + f.Message
		key := dedupKey(f.Timestamp, summary)
		if _, seen := dedup[key]; seen {
			return false
		}
		dedup[key] = struct{}{}
		return true
	}

	// Search newest-first and stop once the timeline has enough matching
	// history rows. Busy hosts can retain large 30-day windows, so response
	// size alone is not a safe bound for the read path.
	allHistory := s.store.SearchHistorySince(cutoff, incidentTimelineEventLimit+1, matchesHistoryQuery)
	historyCapped := len(allHistory) > incidentTimelineEventLimit
	if historyCapped {
		// The extra row only tells that more exist; forget it so an
		// incident event it duplicates is still listed.
		dropped := allHistory[incidentTimelineEventLimit]
		delete(dedup, dedupKey(dropped.Timestamp, dropped.Check+": "+dropped.Message))
		allHistory = allHistory[:incidentTimelineEventLimit]
	}
	for _, f := range allHistory {
		summary := f.Check + ": " + f.Message
		events = append(events, timelineEvent{
			Timestamp: f.Timestamp.UTC(),
			Type:      "finding",
			Severity:  f.Severity.String(),
			Summary:   summary,
			Details:   f.Details,
			Source:    "history",
		})
	}

	// Fold in events from the incident correlator. The finding history
	// bucket rotates aggressively on busy hosts so a Critical incident
	// from two days ago may have no surviving history row, but the
	// incident object still carries the full timeline. Walk every
	// incident, match by RemoteIP for IP queries or by Account / Mailbox /
	// Domain for account queries, and emit each matching timeline event.
	truncated := historyCapped
	if s.incidentCorrelator != nil {
		snap, totalIncidents := s.incidentCorrelator.SnapshotPageStatuses(nil, 0, incidentSnapshotScanCap)
		truncated = truncated || totalIncidents > len(snap)
		for _, inc := range snap {
			incMatches := incidentMatchesAccount(inc, account)
			for _, ev := range inc.Timeline {
				if ev.Time.Before(cutoff) {
					continue
				}
				match := false
				if ip != "" && query.sameIP(ev.RemoteIP) {
					match = true
				}
				if !match && incMatches {
					match = true
				}
				if !match {
					continue
				}
				summary := ev.Check
				if ev.Message != "" {
					if summary != "" {
						summary += ": "
					}
					summary += ev.Message
				}
				key := dedupKey(ev.Time, summary)
				if _, seen := dedup[key]; seen {
					continue
				}
				dedup[key] = struct{}{}
				events = append(events, timelineEvent{
					Timestamp: ev.Time.UTC(),
					Type:      "finding",
					Severity:  inc.Severity.String(),
					Summary:   summary,
					Details:   "From incident " + inc.ID + " (" + string(inc.Kind) + ", " + string(inc.Status) + ")",
					Source:    "incident:" + inc.ID,
				})
			}
		}
	}

	// Search UI audit log
	const auditScanLimit = 500
	auditEntries, err := loadUIAuditLog(s.cfg.StatePath, auditScanLimit+1)
	if err != nil {
		log.Printf("webui: audit log not read in full: %v", err)
		truncated = true
	}
	if len(auditEntries) > auditScanLimit {
		truncated = true
		auditEntries = auditEntries[:auditScanLimit]
	}
	for _, a := range auditEntries {
		if a.Timestamp.Before(cutoff) {
			continue
		}
		if !query.matches(alert.Finding{Message: a.Target, Details: a.Details}) {
			continue
		}
		events = append(events, timelineEvent{
			Timestamp: a.Timestamp.UTC(),
			Type:      "action",
			Summary:   a.Action + ": " + a.Target,
			Details:   a.Details,
			Source:    "audit",
		})
	}

	// Newest first, compared as instants.
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Timestamp.After(events[j].Timestamp)
	})

	total := len(events)
	if total > incidentTimelineEventLimit {
		events = events[:incidentTimelineEventLimit]
		truncated = true
	}

	if truncated {
		w.Header().Set("X-CSM-Truncated", "1")
	}
	writeItems(w, events, map[string]interface{}{
		"total":          total,
		"offset":         0,
		"limit":          incidentTimelineEventLimit,
		"query_ip":       ip,
		"query_account":  account,
		"window_seconds": hours * 3600,
		"truncated":      truncated,
	})
}

// timelineQuery matches findings and audit entries that name one address or
// one account. A longer address or name that starts the same is another
// attacker or another customer.
type timelineQuery struct {
	ip      string
	addr    netip.Addr
	account string
	// homes are the account's directories under every account root; nil when
	// the search term is a mailbox or a domain.
	homes []string
}

func newTimelineQuery(ip, account string, roots []string) timelineQuery {
	q := timelineQuery{ip: ip, account: account}
	if addr, err := netip.ParseAddr(ip); err == nil {
		q.addr = addr.Unmap()
		q.ip = q.addr.String()
	}
	if validateAccountName(account) == nil {
		for _, prefix := range accountPathPrefixes(roots, account) {
			q.homes = append(q.homes, strings.TrimSuffix(prefix, "/"))
		}
	}
	return q
}

func (q timelineQuery) matches(f alert.Finding) bool {
	return q.matchesIP(f) || q.matchesAccount(f)
}

func (q timelineQuery) matchesIP(f alert.Finding) bool {
	if q.ip == "" {
		return false
	}
	return q.sameIP(f.SourceIP) || q.textNamesIP(f.Message) || q.textNamesIP(f.Details)
}

func (q timelineQuery) sameIP(ip string) bool {
	if ip == "" {
		return false
	}
	if ip == q.ip {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Unmap() == q.addr
}

func (q timelineQuery) textNamesIP(text string) bool {
	if !q.addr.IsValid() {
		return containsWholeName(text, q.ip)
	}
	if !strings.Contains(text, ":") && (!q.addr.Is4() || !strings.Contains(text, q.ip)) {
		return false
	}
	// IPv6 spelling varies. Scan one token at a time so long log messages
	// do not need a second copy of the word list.
	for token := range strings.FieldsFuncSeq(text, func(r rune) bool {
		return r != '.' && r != ':' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		token = strings.TrimSuffix(token, ".")
		if token == q.ip {
			return true
		}
		if !strings.Contains(token, ":") || !strings.Contains(token, ".") && strings.Count(token, ":") < 2 {
			continue
		}
		if !strings.HasSuffix(token, "::") {
			token = strings.TrimSuffix(token, ":")
		}
		// A label can be glued to the address, as in "source:192.0.2.1".
		_, labeled, _ := strings.Cut(token, ":")
		for _, candidate := range []string{token, labeled} {
			addr, err := netip.ParseAddr(candidate)
			if err != nil {
				var withPort netip.AddrPort
				if withPort, err = netip.ParseAddrPort(candidate); err != nil {
					continue
				}
				addr = withPort.Addr()
			}
			if addr.Unmap() == q.addr {
				return true
			}
			break
		}
	}
	return false
}

func (q timelineQuery) matchesAccount(f alert.Finding) bool {
	if q.account == "" {
		return false
	}
	for _, field := range []string{f.TenantID, f.CPUser, f.Mailbox, f.Domain} {
		if field == q.account {
			return true
		}
	}
	if !strings.Contains(f.Message, q.account) && !strings.Contains(f.Details, q.account) {
		return false
	}
	names := []string{q.account}
	// Another customer's event concerns this account only where it names this
	// account's home. The bare name there is an ordinary word or directory.
	if owner := extractAccountFromFinding(f); q.homes != nil && owner != "" && owner != q.account {
		names = q.homes
	}
	return slices.ContainsFunc(names, func(name string) bool {
		return containsWholeName(f.Message, name) || containsWholeName(f.Details, name)
	})
}

// containsWholeName reports whether text holds name where no letter, digit,
// '_' or '-' extends it, and where it is not the start of a mailbox or host
// name.
func containsWholeName(text, name string) bool {
	domain := strings.Contains(name, ".") && !strings.Contains(name, "@")
	for start := 0; ; {
		i := strings.Index(text[start:], name)
		if i < 0 {
			return false
		}
		i += start
		rest := text[i+len(name):]
		// A domain can follow @ in a mailbox. A bare account name cannot.
		extended := i > 0 && isNameByte(name[0]) && (isNameByte(text[i-1]) ||
			text[i-1] == '.' || text[i-1] == '+' || text[i-1] == '@' && !domain) ||
			rest != "" && (isNameByte(rest[0]) || rest[0] == '@' || rest[0] == '+') ||
			len(rest) > 1 && rest[0] == '.' && isNameByte(rest[1])
		if !extended {
			return true
		}
		start = i + 1
	}
}

func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

// incidentMatchesAccount reports whether an incident's identity fields
// match the account search term. Empty account never matches so an
// IP-only query does not pull in unrelated incidents.
func incidentMatchesAccount(inc incident.Incident, account string) bool {
	if account == "" {
		return false
	}
	return inc.Account == account || inc.Mailbox == account || inc.Domain == account
}

// maxIncidentPageSize caps the page size a client may request so a
// misbehaving consumer cannot OOM the daemon by asking for the whole
// world in one round-trip. The web UI's default page size is well
// below this; the ceiling exists for defense in depth.
const maxIncidentPageSize = 500

// defaultIncidentPageSize is the page size when the client passes no
// limit. Tuned to fit comfortably on one screen.
const defaultIncidentPageSize = 50

// apiIncidentList serves GET /api/v1/incidents as one page:
// {"items":[...], "total":N, "offset":N, "limit":N, "status":"..."}.
// limit defaults to defaultIncidentPageSize; total counts every incident
// the status filter matches, so a client pages on through offset.
//
// status accepts the four incident statuses (open/contained/resolved/dismissed)
// plus the UI-only convenience "active" that means
// open+contained. An empty string means all statuses. Anything else is
// rejected with 400 Bad Request rather than silently widening to all,
// which would hide a typo like ?status=opn.
func (s *Server) apiIncidentList(w http.ResponseWriter, r *http.Request) {
	statusParam := r.URL.Query().Get("status")
	statuses, err := parseIncidentStatusFilter(statusParam)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}

	limit := queryInt(r, "limit", defaultIncidentPageSize)
	if limit <= 0 {
		limit = defaultIncidentPageSize
	}
	if limit > maxIncidentPageSize {
		limit = maxIncidentPageSize
	}
	offset := queryInt(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}

	var items []incident.Incident
	total := 0
	if s.incidentCorrelator != nil {
		items, total = s.incidentPage(statuses, offset, limit)
	}
	writeItems(w, items, map[string]any{
		"total":     total,
		"offset":    offset,
		"limit":     limit,
		"status":    statusParam,
		"truncated": historyPageTruncated(total, offset, len(items)),
	})
}

// parseIncidentStatusFilter validates the status query parameter and
// returns the set of statuses it expands to. Empty input means "all";
// "active" is the UI-only convenience for open+contained.
func parseIncidentStatusFilter(s string) ([]incident.Status, error) {
	switch s {
	case "":
		return nil, nil
	case "active":
		return []incident.Status{incident.StatusOpen, incident.StatusContained}, nil
	case string(incident.StatusOpen),
		string(incident.StatusContained),
		string(incident.StatusResolved),
		string(incident.StatusDismissed):
		return []incident.Status{incident.Status(s)}, nil
	}
	return nil, fmt.Errorf("invalid status %q", s)
}

// incidentPage returns a status-filtered page. The "active" filter
// expands to open+contained and is handled by the correlator in one
// sorted pass so pagination stays stable across statuses.
func (s *Server) incidentPage(statuses []incident.Status, offset, limit int) ([]incident.Incident, int) {
	return s.incidentCorrelator.SnapshotPageStatuses(statuses, offset, limit)
}

// apiIncidentShow serves GET /api/v1/incidents/<id>. 404 if not found.
func (s *Server) apiIncidentShow(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/incidents/")
	id = strings.TrimSuffix(id, "/")
	if id == "" || s.incidentCorrelator == nil {
		writeJSONError(w, "Incident not found", http.StatusNotFound)
		return
	}
	inc, ok := s.incidentCorrelator.Get(id)
	if !ok {
		writeJSONError(w, "Incident not found", http.StatusNotFound)
		return
	}
	writeJSON(w, inc)
}

// apiIncidentStatus serves POST /api/v1/incidents/<id>/status. Body
// {"status": "resolved", "details": "..."}.
func (s *Server) apiIncidentStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/incidents/")
	id = strings.TrimSuffix(id, "/status")
	id = strings.Trim(id, "/")
	var body struct {
		Status  string `json:"status"`
		Details string `json:"details"`
	}
	// Cap the request body like every other mutating handler; a bare
	// json.NewDecoder(r.Body) would buffer an unbounded body into memory.
	if err := decodeJSONBodyLimited(w, r, 16*1024, &body); err != nil {
		writeJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if s.incidentCorrelator == nil {
		writeJSONError(w, "Incidents are not enabled", http.StatusServiceUnavailable)
		return
	}
	if err := s.incidentCorrelator.SetStatus(id, incident.Status(body.Status), body.Details); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, incident.ErrIncidentNotFound) {
			code = http.StatusNotFound
		}
		writeJSONError(w, err.Error(), code)
		return
	}
	s.auditLog(r, "incident_status", id, strings.TrimSpace(body.Status+" "+body.Details))
	writeJSON(w, map[string]interface{}{"ok": true})
}

// apiIncidentRouter dispatches /api/v1/incidents/<id>[...] sub-paths.
// POST .../status -> apiIncidentStatus; GET .../<id> -> apiIncidentShow.
func (s *Server) apiIncidentRouter(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/status") {
		s.apiIncidentStatus(w, r)
		return
	}
	s.apiIncidentShow(w, r)
}
