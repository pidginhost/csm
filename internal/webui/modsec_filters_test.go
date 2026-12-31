package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

func modsecBlockSev(ip, host, rule string, sev alert.Severity, ts time.Time) alert.Finding {
	return alert.Finding{
		Check:     "modsec_block",
		SourceIP:  ip,
		Severity:  sev,
		Message:   "ModSecurity block from " + ip + " on " + host,
		Details:   "Rule: " + rule + "\nMessage: Test rule\nHostname: " + host + "\nURI: /x",
		Timestamp: ts,
	}
}

func TestModsecWindowParsing(t *testing.T) {
	cases := map[string]time.Duration{
		"1h":    time.Hour,
		"6h":    6 * time.Hour,
		"24h":   24 * time.Hour,
		"":      24 * time.Hour,
		"bogus": 24 * time.Hour,
	}
	for q, want := range cases {
		r := httptest.NewRequest("GET", "/?window="+q, nil)
		if got := modsecWindow(r); got != want {
			t.Errorf("modsecWindow(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestModsecSeverityFilterParsing(t *testing.T) {
	cases := []struct {
		q   string
		sev alert.Severity
		ok  bool
	}{
		{"warning", alert.Warning, true},
		{"high", alert.High, true},
		{"critical", alert.Critical, true},
		{"CRITICAL", alert.Critical, true},
		{"", 0, false},
		{"bogus", 0, false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("GET", "/?severity="+tc.q, nil)
		sev, ok := modsecSeverityFilter(r)
		if ok != tc.ok || (ok && sev != tc.sev) {
			t.Errorf("modsecSeverityFilter(%q) = (%v,%v), want (%v,%v)", tc.q, sev, ok, tc.sev, tc.ok)
		}
	}
}

func TestAPIModSecBlocksWindowFilter(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	now := time.Now()
	if err := sdb.AppendHistory([]alert.Finding{
		modsecBlockSev("203.0.113.10", "a.example.com", "9900113", alert.Warning, now.Add(-2*time.Hour)),
		modsecBlockSev("203.0.113.11", "b.example.com", "9900116", alert.Warning, now.Add(-30*time.Minute)),
	}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecBlocks(w, httptest.NewRequest("GET", "/?window=1h", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	var resp []modsecBlockView
	decodeItems(t, w.Body.Bytes(), &resp)
	if len(resp) != 1 || resp[0].IP != "203.0.113.11" {
		t.Fatalf("window=1h got %d rows %+v, want only the 30m-old IP", len(resp), resp)
	}
}

func TestAPIModSecBlocksSeverityFilter(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	now := time.Now()
	if err := sdb.AppendHistory([]alert.Finding{
		modsecBlockSev("203.0.113.20", "a.example.com", "9900113", alert.Warning, now.Add(-10*time.Minute)),
		modsecBlockSev("203.0.113.21", "b.example.com", "9900116", alert.Critical, now.Add(-5*time.Minute)),
	}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecBlocks(w, httptest.NewRequest("GET", "/?severity=critical", nil))
	var resp []modsecBlockView
	decodeItems(t, w.Body.Bytes(), &resp)
	if len(resp) != 1 || resp[0].IP != "203.0.113.21" {
		t.Fatalf("severity=critical got %+v, want only the critical IP", resp)
	}
}

func TestAPIModSecStatsWindowAndSeverityFilters(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	now := time.Now()
	if err := sdb.AppendHistory([]alert.Finding{
		modsecBlockSev("203.0.113.31", "a.example.com", "9900113", alert.Warning, now.Add(-10*time.Minute)),
		modsecBlockSev("203.0.113.32", "b.example.com", "9900116", alert.Critical, now.Add(-5*time.Minute)),
		modsecBlockSev("203.0.113.33", "c.example.com", "9900117", alert.Critical, now.Add(-2*time.Hour)),
	}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecStats(w, httptest.NewRequest("GET", "/?window=1h&severity=critical", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	var resp struct {
		Total     int    `json:"total"`
		UniqueIPs int    `json:"unique_ips"`
		TopRule   string `json:"top_rule"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 1 || resp.UniqueIPs != 1 || resp.TopRule != "9900116" {
		t.Fatalf("filtered stats = %+v, want one recent critical 9900116 block", resp)
	}
}

func TestAPIModSecBlocksIncludesCountryField(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	if err := sdb.AppendHistory([]alert.Finding{
		modsecBlockSev("203.0.113.30", "a.example.com", "9900113", alert.Warning, time.Now()),
	}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecBlocks(w, httptest.NewRequest("GET", "/", nil))
	var raw []map[string]json.RawMessage
	decodeItems(t, w.Body.Bytes(), &raw)
	if len(raw) != 1 {
		t.Fatalf("got %d rows", len(raw))
	}
	if _, ok := raw[0]["country"]; !ok {
		t.Errorf("block view missing country field: %v", raw[0])
	}
}

func TestAPIModSecEventsWindowAndSeverity(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	now := time.Now()
	if err := sdb.AppendHistory([]alert.Finding{
		modsecBlockSev("203.0.113.40", "a.example.com", "9900113", alert.Warning, now.Add(-2*time.Hour)),
		modsecBlockSev("203.0.113.41", "b.example.com", "9900116", alert.Critical, now.Add(-10*time.Minute)),
	}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecEvents(w, httptest.NewRequest("GET", "/?window=1h&severity=critical", nil))
	var resp []modsecEventView
	decodeItems(t, w.Body.Bytes(), &resp)
	if len(resp) != 1 || resp[0].IP != "203.0.113.41" {
		t.Fatalf("events window+severity got %+v, want only critical recent", resp)
	}
}

func TestModsecCountryOfNilDBReturnsEmpty(t *testing.T) {
	s := &Server{}
	if c := s.geoIPDB.Load().LookupAll([]string{"203.0.113.1"}); len(c) != 1 || c[0].Country != "" {
		t.Errorf("country with nil geoip = %+v, want one empty answer", c)
	}
}

// One denied request also raises a burst and a classifier-gap finding that
// copy its details, and posture findings share the modsec_ prefix. Only the
// request findings count.
func TestModSecViewsCountOnlyRequestFindings(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	now := time.Now()
	deny := modsecBlockSev("203.0.113.50", "a.example.com", "9900112", alert.High, now.Add(-time.Minute))
	deny.Check = "modsec_block_realtime"
	burst, gap, vhost := deny, deny, deny
	burst.Check = "modsec_low_confidence_burst"
	gap.Check = "modsec_classifier_gap"
	vhost.Check = "modsec_disabled_vhost"
	vhost.SourceIP = ""
	vhost.Details = "ModSecurity is disabled for a.example.com"
	if err := store.Global().AppendHistory([]alert.Finding{deny, burst, gap, vhost}); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.apiModSecBlocks(w, httptest.NewRequest("GET", "/", nil))
	var blocks []modsecBlockView
	decodeItems(t, w.Body.Bytes(), &blocks)
	if len(blocks) != 1 || blocks[0].Hits != 1 {
		t.Fatalf("blocks = %+v, want one group with one hit", blocks)
	}

	w = httptest.NewRecorder()
	s.apiModSecEvents(w, httptest.NewRequest("GET", "/", nil))
	var events []modsecEventView
	decodeItems(t, w.Body.Bytes(), &events)
	if len(events) != 1 {
		t.Fatalf("events = %+v, want one", events)
	}

	w = httptest.NewRecorder()
	s.apiModSecStats(w, httptest.NewRequest("GET", "/", nil))
	var stats struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Total != 1 {
		t.Fatalf("stats total = %d, want 1", stats.Total)
	}
}

// The strip total sits next to the blocks table and the events list, which
// both leave escalations out.
func TestModSecStatsTotalLeavesOutEscalations(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	now := time.Now()
	var seed []alert.Finding
	for i := 1; i <= 3; i++ {
		f := modsecBlockSev("203.0.113.51", "a.example.com", "9900112", alert.High, now.Add(-time.Duration(i)*time.Minute))
		f.Check = "modsec_block_realtime"
		seed = append(seed, f)
	}
	esc := modsecBlockSev("203.0.113.51", "a.example.com", "9900112", alert.Critical, now)
	esc.Check = "modsec_csm_block_escalation"
	seed = append(seed, esc)
	if err := store.Global().AppendHistory(seed); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecStats(w, httptest.NewRequest("GET", "/", nil))
	var stats struct {
		Total     int    `json:"total"`
		Escalated int    `json:"escalated"`
		UniqueIPs int    `json:"unique_ips"`
		TopRule   string `json:"top_rule"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Total != 3 || stats.Escalated != 1 || stats.UniqueIPs != 1 || stats.TopRule != "9900112" {
		t.Fatalf("stats = %+v, want total 3, escalated 1", stats)
	}

	// With only escalations left, nothing counts as an event, but the
	// escalated IP still shows in the blocks table and counts as an IP.
	w = httptest.NewRecorder()
	s.apiModSecStats(w, httptest.NewRequest("GET", "/?severity=critical", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Total != 0 || stats.Escalated != 1 || stats.UniqueIPs != 1 {
		t.Fatalf("critical-only stats = %+v, want total 0, escalated 1, unique IPs 1", stats)
	}
}

// Pass-action rule matches stay on the page, but a group made only of them
// was never denied.
func TestModSecBlocksMarkWarningOnlyGroupsNotDenied(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	now := time.Now()
	warn := modsecBlockSev("203.0.113.52", "a.example.com", "9900123", alert.Warning, now.Add(-2*time.Minute))
	warn.Check = "modsec_warning_realtime"
	mixedWarn := modsecBlockSev("203.0.113.53", "a.example.com", "9900112", alert.Warning, now.Add(-2*time.Minute))
	mixedWarn.Check = "modsec_warning_realtime"
	mixedDeny := modsecBlockSev("203.0.113.53", "a.example.com", "9900112", alert.High, now.Add(-time.Minute))
	mixedDeny.Check = "modsec_block_realtime"
	if err := store.Global().AppendHistory([]alert.Finding{warn, mixedWarn, mixedDeny}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecBlocks(w, httptest.NewRequest("GET", "/", nil))
	var blocks []modsecBlockView
	decodeItems(t, w.Body.Bytes(), &blocks)
	denied := map[string]bool{}
	for _, b := range blocks {
		denied[b.IP] = b.Denied
	}
	if len(denied) != 2 || denied["203.0.113.52"] || !denied["203.0.113.53"] {
		t.Fatalf("denied by IP = %v, want .52 false and .53 true", denied)
	}
}

// The two web server logs can disagree on the action for the same hit.
func TestModSecDuplicateWarningKeepsObservedDeny(t *testing.T) {
	s := newTestServerWithBbolt(t, "")
	now := time.Now().UTC().Truncate(time.Second)
	deny := modsecBlockSev("192.0.2.10", "", "9900112", alert.High, now)
	deny.Check = "modsec_block_realtime"
	warning := deny
	warning.Check = "modsec_warning_realtime"
	warning.Timestamp = now.Add(time.Millisecond)
	if err := store.Global().AppendHistory([]alert.Finding{deny, warning}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiModSecBlocks(w, httptest.NewRequest("GET", "/", nil))
	var blocks []modsecBlockView
	decodeItems(t, w.Body.Bytes(), &blocks)
	if len(blocks) != 1 || blocks[0].Hits != 1 || !blocks[0].Denied {
		t.Fatalf("duplicate logs must report one denied hit, got %+v", blocks)
	}
}
